'use strict';

import { access, basename, glob, popen, readfile, readlink, rename, stat, writefile } from 'fs';
import { cursor } from 'uci';
import { init_enabled } from 'luci.sys';
import { probe_readiness, read_cached_probes } from '/usr/lib/cert/probe.uc';

const CLIENT_DIR = '/usr/lib/cert/client';
const DNSAPI_DIR = CLIENT_DIR + '/dnsapi';
const DNSINFO_CACHE = '/tmp/cert-dnsinfo.cache';
const CERT_DIR = '/etc/ssl/cert';
const ACME_DIR = '/etc/cert/acme';
const RUN_DIR = '/var/run/cert';
const CERT_LOG_FILE = RUN_DIR + '/cert.log';

const MONTHS = {
	Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06',
	Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12'
};

const ALLOWED_ACTIONS = {
	start: true,
	stop: true,
	enable: true,
	disable: true,
	renew: true,
	force_renew: true,
	abort: true,
	deploy: true,
	nginx_bind: true,
	proxy_enable: true,
	uhttpd_bind: true,
	service_tls_enable: true,
	update_client: true
};

function shellquote(s) {
	return `'${replace(s, "'", "'\\''")}'`;
}

function hasProcComm(targetName) {
	for (let p in glob('/proc/[0-9]*/comm')) {
		let name = trim(readfile(p) || '');
		if (name == targetName)
			return true;
	}
	return false;
}

function checkListeningPorts() {
	let p80 = false;
	let p443 = false;
	let seen = {};
	let allPorts = [];
	for (let path in ['/proc/net/tcp', '/proc/net/tcp6']) {
		let raw = readfile(path);
		if (!raw) continue;
		for (let line in split(raw, '\n')) {
			let cols = split(trim(line), /[ \t]+/);
			if (length(cols) < 4 || cols[3] != '0A') continue;
			let colon = rindex(cols[1], ':');
			if (colon < 0) continue;
			let port = hex(substr(cols[1], colon + 1));
			if (port == 80) p80 = true;
			else if (port == 443) p443 = true;
			if (port > 0 && port <= 65535 && !seen[port]) {
				seen[port] = true;
				push(allPorts, port);
			}
		}
	}
	return { '80': p80, '443': p443, all: allPorts };
}

function readKeyValStatuses(pattern, prefix) {
	let out = {};
	for (let f in glob(pattern)) {
		let st = stat(f);
		if (!st || st.type != 'file') continue;
		let b = basename(f);
		let sec = replace(b, prefix, '');
		let raw = readfile(f) || '';
		let entry = { state: '', time: '', message: '' };
		for (let line in split(raw, '\n')) {
			let eq = index(line, '=');
			if (eq <= 0) continue;
			let k = substr(line, 0, eq);
			let v = substr(line, eq + 1);
			if (k == 'state' || k == 'time' || k == 'message')
				entry[k] = v;
		}
		out[sec] = entry;
	}
	return out;
}

const X509_CACHE = {};
const ACMESH_VER_CACHE = { key: '', value: null };

function getAcmeshVersion() {
	let acmePath = CLIENT_DIR + '/acme.sh';
	if (!access(acmePath, 'x'))
		return { present: false, version: '' };

	let st = stat(acmePath);
	let key = `${acmePath}|${st?.mtime || 0}|${st?.size || 0}`;
	if (ACMESH_VER_CACHE.key == key && ACMESH_VER_CACHE.value)
		return ACMESH_VER_CACHE.value;

	let head = readfile(acmePath, 4096) || '';
	let m = match(head, /\nVER=([^\r\n'"]+)/) || match(head, /^VER=([^\r\n'"]+)/);
	if (m && m[1]) {
		let res = { present: true, version: replace(trim(m[1]), /^[vV]/, '') };
		ACMESH_VER_CACHE.key = key;
		ACMESH_VER_CACHE.value = res;
		return res;
	}

	let fd = popen(shellquote(acmePath) + ' --version 2>/dev/null');
	let ver = '';
	if (fd) {
		let lines = split(trim(fd.read('all') || ''), '\n');
		fd.close();
		if (length(lines) > 0)
			ver = replace(trim(lines[length(lines) - 1]), /^[vV]/, '');
	}
	let res = { present: true, version: ver };
	ACMESH_VER_CACHE.key = key;
	ACMESH_VER_CACHE.value = res;
	return res;
}

function getExternalCerts() {
	let out = [];
	let skip = { ca: true, dnsapi: true, deploy: true, notify: true, 'http.header': true };
	for (let d in glob('/root/.acme.sh/*')) {
		let st = stat(d);
		if (!st || st.type != 'directory') continue;
		let name = basename(d);
		if (skip[name]) continue;
		let base = replace(name, /_ecc$/, '');
		if (stat(`${d}/${base}.cer`)?.type == 'file' || stat(`${d}/${base}.conf`)?.type == 'file')
			push(out, d);
	}
	return out;
}

function parentDir(p) {
	let idx = rindex(p, '/');
	if (idx <= 0)
		return '/';
	return substr(p, 0, idx);
}

function resolveSymlinkChain(path) {
	let cur = path;
	for (let i = 0; i < 6; i++) {
		let target = readlink(cur);
		if (!target)
			break;
		if (substr(target, 0, 1) == '/')
			cur = target;
		else
			cur = `${parentDir(cur)}/${target}`;
	}
	return cur;
}

function getX509Meta(certPath, resolvedPath) {
	let target = resolvedPath || resolveSymlinkChain(certPath);
	let st = stat(target);
	if (!st || st.type != 'file')
		return null;

	let key = `${target}|${st.mtime || 0}|${st.size || 0}|${st.ino || 0}`;
	if (X509_CACHE[key])
		return X509_CACHE[key];

	let meta = {
		subj: '',
		subject_cn: '',
		issuer: '',
		not_before: '',
		not_after: ''
	};
	let fd = popen(`openssl x509 -in ${shellquote(target)} -noout -subject -issuer -startdate -enddate 2>/dev/null`);
	if (fd) {
		let raw = fd.read('all') || '';
		fd.close();
		for (let line in split(raw, '\n')) {
			if (index(line, 'subject=') == 0) meta.subj = trim(substr(line, 8));
			else if (index(line, 'issuer=') == 0) meta.issuer = trim(substr(line, 7));
			else if (index(line, 'notBefore=') == 0) meta.not_before = trim(substr(line, 10));
			else if (index(line, 'notAfter=') == 0) meta.not_after = trim(substr(line, 9));
		}
	}
	let mcn = match(meta.subj, /CN\s*=\s*([^,\/\n]+)/);
	if (mcn)
		meta.subject_cn = trim(mcn[1]);

	if (length(keys(X509_CACHE)) > 64) {
		for (let k in keys(X509_CACHE))
			delete X509_CACHE[k];
	}
	X509_CACHE[key] = meta;
	return meta;
}

function getIssuedCerts() {
	let out = [];
	for (let f in glob(`${CERT_DIR}/*.fullchain.crt`)) {
		let st = stat(f);
		if (!st || st.type != 'file') continue;
		let domain = replace(basename(f), /\.fullchain\.crt$/, '');
		let meta = getX509Meta(f, null);
		let not_before = meta ? meta.not_before : '';
		let not_after = meta ? meta.not_after : '';
		let issuer = meta ? meta.issuer : '';

		let is_staging = match(issuer, /Staging|STAGING|Fake LE|Test/) != null;
		if (!is_staging) {
			for (let c in [`${ACME_DIR}/${domain}/${domain}.conf`, `${ACME_DIR}/${domain}_ecc/${domain}.conf`]) {
				let craw = readfile(c);
				if (craw && index(craw, 'acme-staging') >= 0) {
					is_staging = true;
					break;
				}
			}
		}

		push(out, {
			domain,
			key_path: `${CERT_DIR}/${domain}.key`,
			cert_path: f,
			not_before,
			not_after,
			issuer,
			is_staging
		});
	}
	return out;
}

function getNginxServers() {
	let out = [];
	if (stat('/etc/config/nginx')?.type != 'file')
		return out;

	let ctx = null;
	try {
		ctx = cursor();
		if (ctx && ctx.load('nginx')) {
			ctx.foreach('nginx', 'server', (s) => {
				let srv = s['.name'];
				let mgr = s.uci_manage_ssl || '';
				let cert_f = s.ssl_certificate || '';
				let listen = type(s.listen) == 'array' ? join(' ', s.listen) : (s.listen || '');
				let combined = `${listen} ${mgr} ${cert_f}`;
				if (!match(combined, /ssl|self-signed|acme|\.crt|\.pem/))
					return;

				let bound_dom = '';
				if (index(cert_f, `${CERT_DIR}/`) == 0) {
					let rel = substr(cert_f, length(CERT_DIR) + 1);
					if (match(rel, /\.fullchain\.crt$/))
						bound_dom = replace(rel, /\.fullchain\.crt$/, '');
					else if (match(rel, /\.crt$/))
						bound_dom = replace(rel, /\.crt$/, '');
				}

				push(out, {
					name: srv,
					manager: mgr,
					cert: cert_f,
					bound_domain: bound_dom
				});
			});
		}
	} catch (e) {
		// ignore uci read error
	}
	if (ctx) {
		try { ctx.unload(); } catch (e2) {}
	}
	return out;
}

function extractDnsInfo(src, id) {
	for (let q in ["'", '"']) {
		let prefix = id + '_info=' + q;
		let pos = index(src, '\n' + prefix);
		if (pos >= 0) {
			pos += 1 + length(prefix);
		} else if (substr(src, 0, length(prefix)) == prefix) {
			pos = length(prefix);
		} else {
			continue;
		}
		let end = index(src, q + '\n', pos);
		if (end < 0)
			end = index(src, q, pos);
		if (end > pos)
			return substr(src, pos, end - pos);
	}
	return null;
}

function getWebPorts() {
	let seen = {};
	let ports = [];
	let ctx = null;

	let addListen = (val) => {
		let items = type(val) == 'array' ? val : (val ? [val] : []);
		for (let item in items) {
			let s = trim('' + item);
			let m = match(s, /:([0-9]+)\b/) || match(s, /^([0-9]+)\b/);
			if (!m) continue;
			let p = +m[1];
			if (p > 0 && p <= 65535 && !seen[p]) {
				seen[p] = true;
				push(ports, p);
			}
		}
	};

	try {
		ctx = cursor();
		if (ctx) {
			if (stat('/etc/config/nginx')?.type == 'file' && ctx.load('nginx')) {
				ctx.foreach('nginx', 'server', (s) => {
					addListen(s.listen);
				});
				ctx.unload();
			}
			if (stat('/etc/config/uhttpd')?.type == 'file' && ctx.load('uhttpd')) {
				ctx.foreach('uhttpd', 'uhttpd', (s) => {
					addListen(s.listen_http);
					addListen(s.listen_https);
				});
				ctx.unload();
			}
		}
	} catch (e) {}
	if (ctx) {
		try { ctx.unload(); } catch (e2) {}
	}
	sort(ports, (a, b) => a - b);
	return ports;
}

function extractDomainFromPath(p) {
	if (!p)
		return '';
	if (index(p, `${CERT_DIR}/`) == 0) {
		let rel = substr(p, length(CERT_DIR) + 1);
		if (match(rel, /\.fullchain\.crt$/))
			return replace(rel, /\.fullchain\.crt$/, '');
		if (match(rel, /\.combined\.crt$/))
			return replace(rel, /\.combined\.crt$/, '');
		if (match(rel, /\.crt$/))
			return replace(rel, /\.crt$/, '');
	}
	let m = match(p, /^\/etc\/cert\/acme\/([^\/]+)\/(fullchain\.cer|combined\.cer|[^\/]+\.cer)$/);
	if (m)
		return replace(m[1], /_ecc$/, '');
	return '';
}

function readDeployTargets() {
	let list = [];
	let ctx = null;
	try {
		ctx = cursor();
		if (ctx && ctx.load('cert')) {
			ctx.foreach('cert', 'deploy', (s) => {
				push(list, {
					id: s['.name'],
					name: s.name || s['.name'],
					domain: s.domain || '',
					enabled: s.enabled != '0',
					method: s.method || 'copy',
					nginx_server: s.nginx_server || '',
					fullchain_path: s.fullchain_path || '',
					cert_path: s.cert_path || '',
					combined_path: s.combined_path || '',
					key_path: s.key_path || '',
					reload_cmd: s.reload_cmd || ''
				});
			});
		}
	} catch (e) {}
	if (ctx) {
		try { ctx.unload(); } catch (e2) {}
	}
	return list;
}

function inspectCertBinding(certPath, issuedCerts, deployTargets) {
	let info = {
		resolved_path: '',
		cert_exists: false,
		cert_state: 'missing',
		bound_domain: '',
		subject_cn: '',
		issuer: '',
		not_after: '',
		deploy_id: '',
		deploy_domain: '',
		deploy_enabled: false
	};
	if (!certPath)
		return info;

	let resolved = resolveSymlinkChain(certPath);
	info.resolved_path = (resolved && resolved != certPath) ? resolved : '';
	info.cert_exists = access(certPath, 'r') ? true : false;

	let pathDom = extractDomainFromPath(certPath) || extractDomainFromPath(resolved);
	if (pathDom)
		info.bound_domain = pathDom;

	for (let dt in deployTargets) {
		if (dt.fullchain_path == certPath || dt.cert_path == certPath || dt.combined_path == certPath) {
			info.deploy_id = dt.id;
			info.deploy_domain = dt.domain;
			info.deploy_enabled = dt.enabled;
			if (!info.bound_domain && dt.domain)
				info.bound_domain = dt.domain;
			break;
		}
	}

	if (!info.cert_exists)
		return info;

	let meta = getX509Meta(certPath, resolved);
	let subj = meta ? meta.subj : '';
	let iss = meta ? meta.issuer : '';
	info.not_after = meta ? meta.not_after : '';
	info.issuer = iss;
	info.subject_cn = meta ? meta.subject_cn : '';

	if (info.bound_domain) {
		info.cert_state = 'acme';
		return info;
	}

	for (let ic in issuedCerts) {
		if (ic.domain && (info.subject_cn == ic.domain || (info.not_after && ic.not_after == info.not_after && iss == ic.issuer))) {
			info.bound_domain = ic.domain;
			info.cert_state = 'acme';
			return info;
		}
	}

	if ((subj && iss && subj == iss) || match(iss, /OpenWrt|Ariox|Transox|self-signed|localhost/i) ||
	    match(resolved || certPath, /_lan\.crt$|uhttpd\.crt$/)) {
		info.cert_state = 'selfsigned';
	} else {
		info.cert_state = 'custom';
	}
	return info;
}

function addPortUnique(ports, seen, raw) {
	let m = match(trim(raw), /:([0-9]+)\b/) || match(trim(raw), /^([0-9]+)\b/);
	if (!m)
		return;
	let p = m[1];
	if (!seen[p]) {
		seen[p] = true;
		push(ports, p);
	}
}

function isServiceActive(comm, initName, cfgPath) {
	if (hasProcComm(comm))
		return true;
	if (cfgPath && stat(cfgPath)?.type != 'file')
		return false;
	if (access(`/etc/init.d/${initName}`, 'x')) {
		try {
			if (init_enabled(initName))
				return true;
		} catch (e) {}
	}
	return false;
}

function discoverTlsComponents(issuedCerts, nginxServers, deployTargets) {
	let out = [];
	let seenPaths = {};
	let lanTarget = null;
	let nginxActive = isServiceActive('nginx', 'nginx', '/etc/config/nginx');
	let uhttpdActive = isServiceActive('uhttpd', 'uhttpd', '/etc/config/uhttpd');

	// 1. Nginx UCI servers (_lan, etc.) — only when Nginx is active
	if (nginxActive) {
	for (let s in nginxServers) {
		let bindInfo = inspectCertBinding(s.cert, issuedCerts, deployTargets);
		if (!bindInfo.bound_domain && s.bound_domain)
			bindInfo.bound_domain = s.bound_domain;
		if (bindInfo.bound_domain && bindInfo.cert_state != 'missing')
			bindInfo.cert_state = 'acme';

		let ports = [];
		let seenP = {};
		let ctx = null;
		try {
			ctx = cursor();
			if (ctx && ctx.load('nginx')) {
				let listens = ctx.get('nginx', s.name, 'listen');
				let items = type(listens) == 'array' ? listens : (listens ? [listens] : []);
				for (let item in items) {
					if (match('' + item, /\bssl\b/))
						addPortUnique(ports, seenP, '' + item);
				}
			}
		} catch (e) {}
		if (ctx) {
			try { ctx.unload(); } catch (e2) {}
		}

		let matchedDeploy = null;
		for (let dt in deployTargets) {
			if (dt.method == 'nginx_bind' && (dt.nginx_server || '_lan') == s.name) {
				matchedDeploy = dt;
				break;
			}
		}

		let item = {
			id: `nginx_uci:${s.name}`,
			kind: 'nginx_uci',
			name: `luci-nginx (${s.name})`,
			source: `/etc/config/nginx (${s.name})`,
			ports,
			cert_path: s.cert || '',
			key_path: '',
			reload_cmd: '/etc/init.d/nginx reload',
			can_deploy: true,
			deploy_mode: 'nginx_bind',
			nginx_server: s.name,
			auto_sync: (bindInfo.cert_state == 'acme') && (!matchedDeploy || matchedDeploy.enabled),
			resolved_path: bindInfo.resolved_path,
			cert_state: bindInfo.cert_state,
			bound_domain: bindInfo.bound_domain,
			subject_cn: bindInfo.subject_cn,
			issuer: bindInfo.issuer,
			not_after: bindInfo.not_after,
			deploy_id: matchedDeploy ? matchedDeploy.id : '',
			deploy_domain: matchedDeploy ? matchedDeploy.domain : bindInfo.bound_domain,
			deploy_enabled: matchedDeploy ? matchedDeploy.enabled : true
		};
		if (s.name == '_lan')
			lanTarget = item;
		if (s.cert)
			seenPaths[s.cert] = true;
		push(out, item);
	}
	}

	// 2. Nginx /etc/nginx/conf.d/*.conf sites — only when Nginx is active
	let nginxConfNames = {};
	if (nginxActive) {
	for (let f in sort(glob('/etc/nginx/conf.d/*.conf'))) {
		let fname = basename(f);
		if (fname == 'uci.conf')
			continue;
		let raw = readfile(f);
		if (!raw)
			continue;

		let compName = replace(fname, /\.conf$/, '');
		let fileBlocks = [];
		let cur = null;
		let depth = 0;
		let pendingServer = false;

		let newBlock = () => ({
			certPath: '',
			keyPath: '',
			ports: [],
			seenP: {},
			serverNames: [],
			hasSsl: false
		});

		for (let line in split(raw, '\n')) {
			let clean = trim(replace(line, /#.*$/, ''));
			if (!clean)
				continue;

			let opens = length(split(clean, '{')) - 1;
			let closes = length(split(clean, '}')) - 1;

			if (depth == 0) {
				if (match(clean, /^server(\s|\{|$)/) && (opens > 0 || clean == 'server')) {
					cur = newBlock();
					if (opens > 0) {
						depth = opens - closes;
						pendingServer = false;
						if (depth <= 0) {
							if (cur.hasSsl && cur.certPath)
								push(fileBlocks, cur);
							cur = null;
							depth = 0;
						}
					} else {
						pendingServer = true;
					}
					continue;
				}
				if (pendingServer && opens > 0) {
					pendingServer = false;
					depth = opens - closes;
					if (depth <= 0) {
						if (cur && cur.hasSsl && cur.certPath)
							push(fileBlocks, cur);
						cur = null;
						depth = 0;
					}
					continue;
				}
			}

			if (!cur)
				continue;

			let mc = match(clean, /^ssl_certificate\s+([^; \t]+)\s*;/);
			if (mc && !cur.certPath) {
				cur.certPath = mc[1];
				cur.hasSsl = true;
			}
			let mk = match(clean, /^ssl_certificate_key\s+([^; \t]+)\s*;/);
			if (mk && !cur.keyPath) {
				cur.keyPath = mk[1];
				cur.hasSsl = true;
			}
			let ml = match(clean, /^listen\s+([^;]+);/);
			if (ml && match(ml[1], /\bssl\b/)) {
				cur.hasSsl = true;
				addPortUnique(cur.ports, cur.seenP, ml[1]);
			}
			let msn = match(clean, /^server_name\s+([^;]+);/);
			if (msn) {
				for (let sn in split(trim(msn[1]), /[ \t]+/)) {
					if (sn && sn != '_' && index(cur.serverNames, sn) < 0)
						push(cur.serverNames, sn);
				}
			}

			depth += opens - closes;
			if (depth <= 0) {
				if (cur.hasSsl && cur.certPath)
					push(fileBlocks, cur);
				cur = null;
				depth = 0;
			}
		}

		if (cur && cur.hasSsl && cur.certPath)
			push(fileBlocks, cur);

		if (length(fileBlocks) > 0)
			nginxConfNames[compName] = true;

		let multi = length(fileBlocks) > 1;
		for (let idx = 0; idx < length(fileBlocks); idx++) {
			let blk = fileBlocks[idx];
			let bindInfo = inspectCertBinding(blk.certPath, issuedCerts, deployTargets);
			seenPaths[blk.certPath] = true;
			let label = compName;
			if (multi) {
				let hint = length(blk.serverNames) > 0 ? blk.serverNames[0] : (length(blk.ports) > 0 ? blk.ports[0] : `#${idx + 1}`);
				label = `${compName} (${hint})`;
			}
			push(out, {
				id: multi ? `nginx_conf:${compName}:${idx + 1}` : `nginx_conf:${compName}`,
				kind: 'nginx_conf',
				name: label,
				source: f,
				ports: blk.ports,
				cert_path: blk.certPath,
				key_path: blk.keyPath,
				reload_cmd: '/etc/init.d/nginx reload',
				can_deploy: !!(blk.certPath && blk.keyPath),
				deploy_mode: 'deploy',
				nginx_server: '',
				auto_sync: !!(bindInfo.deploy_id && bindInfo.deploy_enabled),
				resolved_path: bindInfo.resolved_path,
				cert_state: bindInfo.cert_state,
				bound_domain: bindInfo.bound_domain,
				subject_cn: bindInfo.subject_cn,
				issuer: bindInfo.issuer,
				not_after: bindInfo.not_after,
				deploy_id: bindInfo.deploy_id,
				deploy_domain: bindInfo.deploy_domain,
				deploy_enabled: bindInfo.deploy_enabled
			});
		}
	}
	}

	// 3. Collect proxy locations from *.locations — only when Nginx is active
	let proxyPorts = {};
	let proxyEntries = [];
	let consumedProxyPorts = {};
	if (nginxActive) {
	for (let lf in sort(glob('/etc/nginx/conf.d/*.locations'))) {
		let fname = basename(lf);
		let raw = readfile(lf);
		if (!raw)
			continue;
		let locPath = '';
		for (let line in split(raw, '\n')) {
			let clean = trim(replace(line, /#.*$/, ''));
			if (!clean)
				continue;
			let ml = match(clean, /^location\s+(\S+)\s*\{/);
			if (ml)
				locPath = ml[1];
			let mp = match(clean, /^proxy_pass\s+https?:\/\/(127\.0\.0\.1|localhost):([0-9]+)/);
			if (mp) {
				let entry = { file: fname, baseName: replace(fname, /\.locations$/, ''), location: locPath || '/', port: mp[2] };
				if (!proxyPorts[mp[2]])
					proxyPorts[mp[2]] = entry;
				push(proxyEntries, entry);
			}
		}
	}
	}

	// 4. Known OpenWrt UCI TLS services
	let ctx = null;
	try {
		ctx = cursor();
		// 4a. ttyd
		if (ctx && stat('/etc/config/ttyd')?.type == 'file' && ctx.load('ttyd')) {
			ctx.foreach('ttyd', 'ttyd', (s) => {
				let sslOn = (s.ssl == '1' || s.ssl == 'true');
				let port = '' + (s.port || '7681');
				let proxyInfo = proxyPorts[port];
				if (nginxActive && (proxyInfo || s.url_override)) {
					if (proxyInfo)
						consumedProxyPorts[port] = true;
					push(out, {
						id: `uci:ttyd:${s['.name']}`,
						kind: 'nginx_proxy',
						name: 'ttyd',
						source: proxyInfo ? `/etc/nginx/conf.d/${proxyInfo.file}` : '/etc/config/ttyd',
						ports: [proxyInfo ? `${proxyInfo.location} → ${port}` : `${s.url_override || '/ttyd/'} → ${port}`],
						cert_path: lanTarget ? lanTarget.cert_path : '',
						key_path: '',
						reload_cmd: '',
						can_deploy: false,
						deploy_mode: 'proxied',
						nginx_server: '_lan',
						auto_sync: lanTarget ? lanTarget.auto_sync : false,
						resolved_path: '',
						cert_state: lanTarget ? 'proxied' : 'inactive',
						proxied_state: lanTarget ? lanTarget.cert_state : 'inactive',
						bound_domain: lanTarget ? lanTarget.bound_domain : '',
						subject_cn: lanTarget ? lanTarget.subject_cn : '',
						issuer: lanTarget ? lanTarget.issuer : '',
						not_after: lanTarget ? lanTarget.not_after : '',
						deploy_id: '',
						deploy_domain: lanTarget ? lanTarget.bound_domain : '',
						deploy_enabled: true
					});
				} else if (nginxActive && !(sslOn && s.ssl_cert && s.ssl_key)) {
					push(out, {
						id: `uci:ttyd:${s['.name']}`,
						kind: 'nginx_proxy',
						name: 'ttyd',
						source: '/etc/config/ttyd',
						ports: [`/ttyd/ ← ${port}`],
						cert_path: lanTarget ? lanTarget.cert_path : '',
						key_path: '',
						reload_cmd: '',
						can_deploy: true,
						deploy_mode: 'nginx_proxy_enable',
						proxy_service: 'ttyd',
						nginx_server: '_lan',
						auto_sync: false,
						resolved_path: '',
						cert_state: 'inactive',
						bound_domain: '',
						subject_cn: '',
						issuer: '',
						not_after: '',
						deploy_id: '',
						deploy_domain: '',
						deploy_enabled: true
					});
				} else if (sslOn && s.ssl_cert && s.ssl_key) {
					let cp = s.ssl_cert;
					let kp = s.ssl_key;
					let bindInfo = inspectCertBinding(cp, issuedCerts, deployTargets);
					seenPaths[cp] = true;
					push(out, {
						id: `uci:ttyd:${s['.name']}`,
						kind: 'uci_service',
						name: 'ttyd',
						source: '/etc/config/ttyd',
						ports: [port],
						cert_path: cp,
						key_path: kp,
						reload_cmd: '/etc/init.d/ttyd restart',
						can_deploy: true,
						deploy_mode: 'deploy',
						nginx_server: '',
						auto_sync: !!(bindInfo.deploy_id && bindInfo.deploy_enabled),
						resolved_path: bindInfo.resolved_path,
						cert_state: bindInfo.cert_state,
						bound_domain: bindInfo.bound_domain,
						subject_cn: bindInfo.subject_cn,
						issuer: bindInfo.issuer,
						not_after: bindInfo.not_after,
						deploy_id: bindInfo.deploy_id,
						deploy_domain: bindInfo.deploy_domain,
						deploy_enabled: bindInfo.deploy_enabled
					});
				} else {
					let cp = s.ssl_cert || '/etc/ssl/ttyd.crt';
					let kp = s.ssl_key || '/etc/ssl/ttyd.key';
					let bindInfo = sslOn ? inspectCertBinding(cp, issuedCerts, deployTargets) : { cert_state: 'inactive', resolved_path: '', bound_domain: '', subject_cn: '', issuer: '', not_after: '', deploy_id: '', deploy_domain: '', deploy_enabled: false };
					push(out, {
						id: `uci:ttyd:${s['.name']}`,
						kind: 'uci_service',
						name: 'ttyd',
						source: '/etc/config/ttyd',
						ports: [port],
						cert_path: cp,
						key_path: kp,
						reload_cmd: '/etc/init.d/ttyd restart',
						can_deploy: true,
						deploy_mode: 'service_tls_enable',
						service_name: 'ttyd',
						nginx_server: '',
						auto_sync: false,
						resolved_path: bindInfo.resolved_path,
						cert_state: bindInfo.cert_state,
						bound_domain: bindInfo.bound_domain,
						subject_cn: bindInfo.subject_cn,
						issuer: bindInfo.issuer,
						not_after: bindInfo.not_after,
						deploy_id: bindInfo.deploy_id,
						deploy_domain: bindInfo.deploy_domain,
						deploy_enabled: bindInfo.deploy_enabled
					});
				}
			});
			ctx.unload();
		}

		// 4b. uhttpd
		if (ctx && stat('/etc/config/uhttpd')?.type == 'file' && ctx.load('uhttpd')) {
			ctx.foreach('uhttpd', 'uhttpd', (s) => {
				let lhttps = type(s.listen_https) == 'array' ? s.listen_https : (s.listen_https ? [s.listen_https] : []);
				let lhttp = type(s.listen_http) == 'array' ? s.listen_http : (s.listen_http ? [s.listen_http] : []);
				if (!uhttpdActive && length(lhttps) == 0 && !s.cert)
					return;
				if (length(lhttps) == 0 && length(lhttp) == 0 && !s.cert)
					return;
				let secName = s['.name'];
				let defaultCp = (secName == 'main') ? '/etc/uhttpd.crt' : `/etc/ssl/uhttpd-${secName}.crt`;
				let defaultKp = (secName == 'main') ? '/etc/uhttpd.key' : `/etc/ssl/uhttpd-${secName}.key`;
				let cp = s.cert || defaultCp;
				let kp = s.key || defaultKp;
				if (seenPaths[cp])
					return;
				let ports = [];
				let seenP = {};
				for (let item in lhttps)
					addPortUnique(ports, seenP, '' + item);
				let hasHttps = length(lhttps) > 0;
				let bindInfo = (hasHttps || s.cert) ? inspectCertBinding(cp, issuedCerts, deployTargets) : { cert_state: 'inactive', resolved_path: '', bound_domain: '', subject_cn: '', issuer: '', not_after: '', deploy_id: '', deploy_domain: '', deploy_enabled: false };
				let needsBind = (!hasHttps || !s.cert || !s.key);
				seenPaths[cp] = true;
				push(out, {
					id: `uci:uhttpd:${secName}`,
					kind: 'uci_service',
					name: `uhttpd (${secName})`,
					source: `/etc/config/uhttpd (${secName})`,
					ports,
					cert_path: cp,
					key_path: kp,
					reload_cmd: '/etc/init.d/uhttpd reload',
					can_deploy: true,
					deploy_mode: needsBind ? 'uhttpd_bind' : 'deploy',
					uhttpd_section: secName,
					nginx_server: '',
					auto_sync: !needsBind && !!(bindInfo.deploy_id && bindInfo.deploy_enabled),
					resolved_path: bindInfo.resolved_path,
					cert_state: bindInfo.cert_state,
					bound_domain: bindInfo.bound_domain,
					subject_cn: bindInfo.subject_cn,
					issuer: bindInfo.issuer,
					not_after: bindInfo.not_after,
					deploy_id: bindInfo.deploy_id,
					deploy_domain: bindInfo.deploy_domain,
					deploy_enabled: bindInfo.deploy_enabled
				});
			});
			ctx.unload();
		}

		// 4c. aria2 native RPC TLS (if enabled+remote or cert path configured)
		if (ctx && stat('/etc/config/aria2')?.type == 'file' && ctx.load('aria2')) {
			ctx.foreach('aria2', 'aria2', (s) => {
				let rpcTls = (s.rpc_secure == 'true' || s.rpc_secure == '1');
				let exposedNoTls = (s.enabled == '1' && s.rpc_listen_all == '1');
				if (!rpcTls && !s.rpc_certificate && !exposedNoTls)
					return;
				let cp = s.rpc_certificate || '/etc/ssl/aria2.crt';
				let kp = s.rpc_private_key || '/etc/ssl/aria2.key';
				let hasPair = !!(s.rpc_certificate && s.rpc_private_key);
				let bindInfo = hasPair ? inspectCertBinding(cp, issuedCerts, deployTargets) : { cert_state: 'inactive', resolved_path: '', bound_domain: '', subject_cn: '', issuer: '', not_after: '', deploy_id: '', deploy_domain: '', deploy_enabled: false };
				if (hasPair) seenPaths[cp] = true;
				push(out, {
					id: `uci:aria2:${s['.name']}`,
					kind: 'uci_service',
					name: 'aria2 RPC TLS',
					source: '/etc/config/aria2',
					ports: s.rpc_listen_port ? [s.rpc_listen_port] : [],
					cert_path: cp,
					key_path: kp,
					reload_cmd: '/etc/init.d/aria2 restart',
					can_deploy: true,
					deploy_mode: (rpcTls && hasPair) ? 'deploy' : 'service_tls_enable',
					service_name: 'aria2',
					nginx_server: '',
					auto_sync: !!(rpcTls && hasPair && bindInfo.deploy_id && bindInfo.deploy_enabled),
					resolved_path: bindInfo.resolved_path,
					cert_state: (rpcTls && hasPair) ? bindInfo.cert_state : 'inactive',
					bound_domain: bindInfo.bound_domain,
					subject_cn: bindInfo.subject_cn,
					issuer: bindInfo.issuer,
					not_after: bindInfo.not_after,
					deploy_id: bindInfo.deploy_id,
					deploy_domain: bindInfo.deploy_domain,
					deploy_enabled: bindInfo.deploy_enabled
				});
			});
			ctx.unload();
		}

		// 4d. headscale
		if (ctx && stat('/etc/config/headscale')?.type == 'file' && ctx.load('headscale')) {
			let s = ctx.get_all('headscale', 'server');
			if (s) {
				let enabled = (s.enabled == '1');
				let cp = s.tls_cert_path || '';
				let kp = s.tls_key_path || '';
				if (enabled || cp) {
					let hasPair = !!(cp && kp);
					let effCp = cp || '/etc/ssl/headscale.crt';
					let effKp = kp || '/etc/ssl/headscale.key';
					let bindInfo = hasPair ? inspectCertBinding(effCp, issuedCerts, deployTargets) : { cert_state: 'inactive', resolved_path: '', bound_domain: '', subject_cn: '', issuer: '', not_after: '', deploy_id: '', deploy_domain: '', deploy_enabled: false };
					if (hasPair) seenPaths[effCp] = true;
					push(out, {
						id: 'uci:headscale:server',
						kind: 'uci_service',
						name: 'headscale',
						source: '/etc/config/headscale',
						ports: s.listen_addr ? [s.listen_addr] : [],
						cert_path: effCp,
						key_path: effKp,
						reload_cmd: '/etc/init.d/headscale reload',
						can_deploy: true,
						deploy_mode: hasPair ? 'deploy' : 'service_tls_enable',
						service_name: 'headscale',
						nginx_server: '',
						auto_sync: !!(hasPair && bindInfo.deploy_id && bindInfo.deploy_enabled),
						resolved_path: bindInfo.resolved_path,
						cert_state: hasPair ? bindInfo.cert_state : 'inactive',
						bound_domain: bindInfo.bound_domain,
						subject_cn: bindInfo.subject_cn,
						issuer: bindInfo.issuer,
						not_after: bindInfo.not_after,
						deploy_id: bindInfo.deploy_id,
						deploy_domain: bindInfo.deploy_domain,
						deploy_enabled: bindInfo.deploy_enabled
					});
				}
			}
			ctx.unload();
		}

		// 4f. openlist (one-click Nginx HTTPS reverse proxy when Nginx is active and openlist is enabled)
		if (nginxActive && ctx && stat('/etc/config/openlist')?.type == 'file' && ctx.load('openlist')) {
			let s = ctx.get_all('openlist', 'config');
			if (s && s.enabled == '1' && !nginxConfNames['openlist'] && !nginxConfNames['cert-proxy-openlist']) {
				let httpPort = s.listen_http_port || '5244';
				let httpsPort = (+httpPort > 0 && +httpPort < 65535) ? ('' + (+httpPort + 1)) : '5245';
				push(out, {
					id: 'uci:openlist:config',
					kind: 'nginx_proxy',
					name: 'openlist',
					source: '/etc/config/openlist',
					ports: [`${httpsPort} → ${httpPort}`],
					cert_path: '/etc/ssl/openlist.crt',
					key_path: '/etc/ssl/openlist.key',
					reload_cmd: '/etc/init.d/nginx reload',
					can_deploy: true,
					deploy_mode: 'nginx_proxy_enable',
					proxy_service: 'openlist',
					nginx_server: '',
					auto_sync: false,
					resolved_path: '',
					cert_state: 'inactive',
					bound_domain: '',
					subject_cn: '',
					issuer: '',
					not_after: '',
					deploy_id: '',
					deploy_domain: '',
					deploy_enabled: true
				});
			}
			ctx.unload();
		}

		// 4e. frpc / frps
		for (let frpPkg in ['frpc', 'frps']) {
			if (stat(`/etc/config/${frpPkg}`)?.type == 'file' && ctx.load(frpPkg)) {
				let all = ctx.get_all(frpPkg) || {};
				for (let secName in all) {
					let sec = all[secName];
					if (type(sec) != 'object')
						continue;
					let pairs = [
						[sec.admin_tls_cert_file, sec.admin_tls_key_file, `${frpPkg} Admin TLS`],
						[sec.tls_cert_file, sec.tls_key_file, `${frpPkg} Transport TLS`],
						[sec.plugin_crt_path, sec.plugin_key_path, `${frpPkg} Plugin TLS`]
					];
					for (let pair in pairs) {
						if (!pair[0] || !pair[1])
							continue;
						let bindInfo = inspectCertBinding(pair[0], issuedCerts, deployTargets);
						seenPaths[pair[0]] = true;
						push(out, {
							id: `uci:${frpPkg}:${secName}:${pair[2]}`,
							kind: 'uci_service',
							name: pair[2],
							source: `/etc/config/${frpPkg} (${secName})`,
							ports: [],
							cert_path: pair[0],
							key_path: pair[1],
							reload_cmd: `/etc/init.d/${frpPkg} restart`,
							can_deploy: true,
							deploy_mode: 'deploy',
							nginx_server: '',
							auto_sync: !!(bindInfo.deploy_id && bindInfo.deploy_enabled),
							resolved_path: bindInfo.resolved_path,
							cert_state: bindInfo.cert_state,
							bound_domain: bindInfo.bound_domain,
							subject_cn: bindInfo.subject_cn,
							issuer: bindInfo.issuer,
							not_after: bindInfo.not_after,
							deploy_id: bindInfo.deploy_id,
							deploy_domain: bindInfo.deploy_domain,
							deploy_enabled: bindInfo.deploy_enabled
						});
					}
				}
				ctx.unload();
			}
		}

		// 5. Generic UCI fallback scan for unknown packages configuring cert+key file paths
		let skipPkgs = {
			cert: true, network: true, firewall: true, dhcp: true, system: true, wireless: true,
			dropbear: true, rpcd: true, luci: true, ucitrack: true, fstab: true, ubootenv: true,
			openssl: true, nginx: true, uhttpd: true, ttyd: true, aria2: true, headscale: true,
			frpc: true, frps: true, openlist: true
		};
		for (let cfgPath in sort(glob('/etc/config/*'))) {
			let pkg = basename(cfgPath);
			if (skipPkgs[pkg] || stat(cfgPath)?.type != 'file')
				continue;
			if (!ctx.load(pkg))
				continue;
			let all = ctx.get_all(pkg) || {};
			for (let secName in all) {
				let sec = all[secName];
				if (type(sec) != 'object')
					continue;
				let secDisabled = (sec.disabled == '1' || sec.disabled == 'true' || sec.enabled == '0' || sec.enable == '0' || sec.enabled == 'false');
				let foundCert = '';
				let foundKey = '';
				for (let k in sec) {
					let v = sec[k];
					if (type(v) != 'string' || substr(v, 0, 1) != '/')
						continue;
					if (index(v, 'ca-certificates.crt') >= 0 || match(k, /(^ca_|_ca$|ca_cert|ca_file|check_cert)/i))
						continue;
					if (!foundCert && match(k, /(cert|fullchain|crt|pem)/i) && match(v, /\.(crt|pem|cer)$/i))
						foundCert = v;
					else if (!foundKey && match(k, /(key|privkey)/i) && match(v, /\.(key|pem)$/i))
						foundKey = v;
				}
				if (foundCert && foundKey && !seenPaths[foundCert]) {
					if (secDisabled && !hasProcComm(pkg) && !access(foundCert, 'r'))
						continue;
					seenPaths[foundCert] = true;
					let bindInfo = inspectCertBinding(foundCert, issuedCerts, deployTargets);
					let initPath = `/etc/init.d/${pkg}`;
					push(out, {
						id: `uci:${pkg}:${secName}`,
						kind: 'uci_generic',
						name: `${pkg} (${secName})`,
						source: `/etc/config/${pkg} (${secName})`,
						ports: [],
						cert_path: foundCert,
						key_path: foundKey,
						reload_cmd: access(initPath, 'x') ? `${initPath} restart` : '',
						can_deploy: true,
						deploy_mode: 'deploy',
						nginx_server: '',
						auto_sync: !!(bindInfo.deploy_id && bindInfo.deploy_enabled),
						resolved_path: bindInfo.resolved_path,
						cert_state: bindInfo.cert_state,
						bound_domain: bindInfo.bound_domain,
						subject_cn: bindInfo.subject_cn,
						issuer: bindInfo.issuer,
						not_after: bindInfo.not_after,
						deploy_id: bindInfo.deploy_id,
						deploy_domain: bindInfo.deploy_domain,
						deploy_enabled: bindInfo.deploy_enabled
					});
				}
			}
			ctx.unload();
		}
	} catch (e) {}
	if (ctx) {
		try { ctx.unload(); } catch (e2) {}
	}

	// 6. HAProxy (/etc/haproxy.cfg)
	if (stat('/etc/haproxy.cfg')?.type == 'file') {
		let raw = readfile('/etc/haproxy.cfg') || '';
		let seenHa = {};
		for (let line in split(raw, '\n')) {
			let clean = trim(replace(line, /#.*$/, ''));
			let mh = match(clean, /^bind\s+.*\bssl\b.*\bcrt\s+([^ \t;]+)/);
			if (!mh)
				continue;
			let cp = mh[1];
			if (seenHa[cp] || seenPaths[cp])
				continue;
			seenHa[cp] = true;
			let ports = [];
			let mp = match(clean, /^bind\s+\S*:([0-9]+)/);
			if (mp)
				push(ports, mp[1]);
			let bindInfo = inspectCertBinding(cp, issuedCerts, deployTargets);
			push(out, {
				id: `haproxy:${basename(cp)}`,
				kind: 'haproxy',
				name: 'HAProxy',
				source: '/etc/haproxy.cfg',
				ports,
				cert_path: cp,
				key_path: '',
				combined_path: cp,
				reload_cmd: '/etc/init.d/haproxy reload',
				can_deploy: true,
				deploy_mode: 'deploy',
				nginx_server: '',
				auto_sync: !!(bindInfo.deploy_id && bindInfo.deploy_enabled),
				resolved_path: bindInfo.resolved_path,
				cert_state: bindInfo.cert_state,
				bound_domain: bindInfo.bound_domain,
				subject_cn: bindInfo.subject_cn,
				issuer: bindInfo.issuer,
				not_after: bindInfo.not_after,
				deploy_id: bindInfo.deploy_id,
				deploy_domain: bindInfo.deploy_domain,
				deploy_enabled: bindInfo.deploy_enabled
			});
		}
	}

	// 7. Remaining generic nginx *.locations reverse proxies (excluding internal luci & already discovered conf.d sites)
	let seenProxyIds = {};
	for (let pe in proxyEntries) {
		if (consumedProxyPorts[pe.port] || pe.file == 'luci.locations' || nginxConfNames[pe.baseName])
			continue;
		let pid = `nginx_proxy:${pe.baseName}:${pe.port}`;
		if (seenProxyIds[pid])
			continue;
		seenProxyIds[pid] = true;
		push(out, {
			id: pid,
			kind: 'nginx_proxy',
			name: pe.baseName,
			source: `/etc/nginx/conf.d/${pe.file}`,
			ports: [`${pe.location} → ${pe.port}`],
			cert_path: lanTarget ? lanTarget.cert_path : '',
			key_path: '',
			reload_cmd: '',
			can_deploy: false,
			deploy_mode: 'proxied',
			nginx_server: '_lan',
			auto_sync: lanTarget ? lanTarget.auto_sync : false,
			resolved_path: '',
			cert_state: lanTarget ? 'proxied' : 'inactive',
			proxied_state: lanTarget ? lanTarget.cert_state : 'inactive',
			bound_domain: lanTarget ? lanTarget.bound_domain : '',
			subject_cn: lanTarget ? lanTarget.subject_cn : '',
			issuer: lanTarget ? lanTarget.issuer : '',
			not_after: lanTarget ? lanTarget.not_after : '',
			deploy_id: '',
			deploy_domain: lanTarget ? lanTarget.bound_domain : '',
			deploy_enabled: true
		});
	}

	return out;
}

const methods = {
	get_status: {
		call: function(request) {
			let service_enabled = false;
			try {
				service_enabled = access('/etc/init.d/cert', 'x') && init_enabled('cert');
			} catch (e) {
				service_enabled = length(glob('/etc/rc.d/S*cert')) > 0;
			}

			let acmesh = getAcmeshVersion();
			let dnsapi_count = length(glob(`${DNSAPI_DIR}/dns_*.sh`));

			let cron_entry = '';
			let cron_raw = readfile('/etc/crontabs/root');
			if (cron_raw) {
				for (let line in split(cron_raw, '\n')) {
					if (index(line, '/etc/init.d/cert renew') >= 0) {
						cron_entry = line;
						break;
					}
				}
			}

			let issuedCerts = getIssuedCerts();
			let nginxServers = getNginxServers();
			let deployTargets = readDeployTargets();

			return {
				service_enabled,
				cron_running: hasProcComm('crond'),
				nginx_running: hasProcComm('nginx'),
				uhttpd_running: hasProcComm('uhttpd'),
				web_ports: getWebPorts(),
				acmesh_present: acmesh.present,
				acmesh_version: acmesh.version,
				dnsapi_count,
				cron_entry,
				ports: checkListeningPorts(),
				external_certs: getExternalCerts(),
				statuses: readKeyValStatuses(`${RUN_DIR}/status.*`, /^status\./),
				certs: issuedCerts,
				nginx_servers: nginxServers,
				discovered_targets: discoverTlsComponents(issuedCerts, nginxServers, deployTargets),
				deploy_statuses: readKeyValStatuses(`${RUN_DIR}/deploy.*`, /^deploy\./),
				probe: read_cached_probes()
			};
		}
	},

	probe_readiness: {
		args: { section: 'string' },
		call: function(request) {
			let sec = trim(request.args?.section || '');
			if (sec && !match(sec, /^[A-Za-z0-9_]+$/))
				return { error: 'Invalid section name' };
			return probe_readiness({ section: sec });
		}
	},

	get_dnsinfo: {
		call: function(request) {
			let dirStat = stat(DNSAPI_DIR);
			if (!dirStat || dirStat.type != 'directory')
				return { text: '' };

			let files = sort(glob(`${DNSAPI_DIR}/dns_*.sh`));
			let stamp = `${length(files)}_${dirStat.mtime || 0}`;
			let header = `#CACHE_STAMP:${stamp}\n`;

			let cached = readfile(DNSINFO_CACHE);
			if (cached && index(cached, header) == 0)
				return { text: substr(cached, length(header)) };

			let parts = [];
			for (let f in files) {
				let st = stat(f);
				if (!st || st.type != 'file') continue;
				let id = replace(basename(f), /\.sh$/, '');
				if (!match(id, /^dns_[A-Za-z0-9_]+$/)) continue;
				let src = readfile(f);
				if (!src) continue;
				let info = extractDnsInfo(src, id);
				if (info)
					push(parts, `${id}\n${info}\n`);
			}

			let body = join('\n', parts);
			if (length(parts) > 0)
				body += '\n';

			let tmp = `${DNSINFO_CACHE}.${stat('/proc/self')?.ino || 'tmp'}`;
			try {
				writefile(tmp, header + body);
				rename(tmp, DNSINFO_CACHE);
			} catch (e) {}

			return { text: body };
		}
	},

	get_logs: {
		call: function(request) {
			let seen = {};
			let entries = [];
			let seq = 0;

			for (let p in [`${CERT_LOG_FILE}.1`, CERT_LOG_FILE]) {
				let raw = readfile(p);
				if (!raw) continue;
				for (let line in split(raw, '\n')) {
					let m = match(line, /^\[([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})\] \[[a-z]+\] /);
					if (!m || seen[line]) continue;
					seen[line] = true;
					push(entries, { ts: m[1], seq: ++seq, line });
				}
			}

			let fd = popen('logread 2>/dev/null');
			if (fd) {
				let raw = fd.read('all') || '';
				fd.close();
				for (let line in split(raw, '\n')) {
					let m = match(line, /^[A-Z][a-z][a-z][ \t]+([A-Z][a-z][a-z])[ \t]+([0-9]+)[ \t]+([0-9]{2}:[0-9]{2}:[0-9]{2})[ \t]+([0-9]{4})[ \t]+[a-z0-9]+\.([a-z]+)[ \t]+(.*)$/);
					if (!m) continue;
					let mon = MONTHS[m[1]];
					if (!mon) continue;
					let body = m[6];
					if (!match(body, /^(cert(-[A-Za-z0-9_]+)?|runner\.sh)(\[[0-9]+\])?:/) &&
					    !match(body, /^procd:.*(\/etc\/rc\.d\/[SK][0-9]*cert|\/etc\/init\.d\/cert|cert::)/) &&
					    !match(body, /(acme\.sh|\/usr\/lib\/cert\/|cert-status\.sh|cert-dnsinfo\.sh)/))
						continue;

					let day = sprintf('%02d', +m[2]);
					let ts = `${m[4]}-${mon}-${day} ${m[3]}`;
					let norm = `[${ts}] [${m[5] || 'info'}] ${body}`;
					if (seen[norm]) continue;
					seen[norm] = true;
					push(entries, { ts, seq: ++seq, line: norm });
				}
			}

			sort(entries, (a, b) => {
				if (a.ts < b.ts) return -1;
				if (a.ts > b.ts) return 1;
				return a.seq - b.seq;
			});

			let start = length(entries) > 800 ? length(entries) - 800 : 0;
			let lines = [];
			for (let i = start; i < length(entries); i++)
				push(lines, entries[i].line);

			return { lines };
		}
	},

	service_action: {
		args: { action: 'string', arg1: 'string', arg2: 'string' },
		call: function(request) {
			let action = request.args?.action;
			if (!action || !ALLOWED_ACTIONS[action])
				return { code: 1, stdout: '', stderr: 'Invalid action' };

			let cmdArgs = [shellquote('/etc/init.d/cert'), shellquote(action)];
			for (let a in [request.args?.arg1, request.args?.arg2]) {
				if (a == null || a == '') {
					if (length(cmdArgs) == 2 && request.args?.arg2 != null && request.args?.arg2 != '') {
						cmdArgs[2] = "''";
					}
					continue;
				}
				if (!match(a, /^[A-Za-z0-9._*@:\/-]+$/) || index(a, '..') >= 0)
					return { code: 1, stdout: '', stderr: 'Invalid argument' };
				push(cmdArgs, shellquote(a));
			}

			let cmd = join(' ', cmdArgs) + ' 2>&1; printf "\\n__CERT_RC__=%d\\n" "$?"';
			let fd = popen(cmd);
			if (!fd)
				return { code: 1, stdout: '', stderr: 'Failed to execute service command' };

			let raw = fd.read('all') || '';
			fd.close();

			let rc = 1;
			let m = match(raw, /\n__CERT_RC__=(\d+)\s*$/);
			if (m) {
				rc = +m[1];
				raw = substr(raw, 0, length(raw) - length(m[0]));
			}
			let out = trim(raw);
			return {
				code: rc,
				stdout: rc == 0 ? out : '',
				stderr: rc != 0 ? out : ''
			};
		}
	}
};

return { 'luci.cert': methods };
