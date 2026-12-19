'use strict';

import { access, mkdir, popen, readfile, rename, stat, writefile } from 'fs';
import { connect } from 'ubus';
import { cursor } from 'uci';

const RUN_DIR = '/var/run/cert';
const PROBE_CACHE_FILE = RUN_DIR + '/probe.json';
const MIN_VALID_EPOCH = 1735689600; // 2025-01-01T00:00:00Z
const PUBLIC_DNS_SERVERS = ['223.5.5.5', '119.29.29.29', '1.1.1.1', '8.8.8.8'];

function shellquote(s) {
	return `'${replace(s, "'", "'\\''")}'`;
}

function is_private_or_cgnat_v4(ip) {
	let b = iptoarr(ip);
	if (!b || length(b) != 4)
		return true;
	if (b[0] == 0 || b[0] == 10 || b[0] == 127)
		return true;
	if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
		return true;
	if (b[0] == 169 && b[1] == 254)
		return true;
	if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
		return true;
	if (b[0] == 192 && b[1] == 168)
		return true;
	if (b[0] >= 224)
		return true;
	return false;
}

function is_cgnat_v4(ip) {
	let b = iptoarr(ip);
	if (!b || length(b) != 4)
		return false;
	return (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
}

function is_invalid_public_v6(ip) {
	let b = iptoarr(ip);
	if (!b || length(b) != 16)
		return true;
	let nonzero = 0;
	for (let i = 0; i < 15; i++)
		nonzero += b[i];
	if (nonzero == 0 && (b[15] == 0 || b[15] == 1))
		return true;
	if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
		return true;
	if ((b[0] & 0xfe) == 0xfc)
		return true;
	if (b[0] == 0xff)
		return true;
	if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8)
		return true;
	return false;
}

function normalize_ip(raw) {
	if (type(raw) != 'string')
		return null;
	let s = trim(raw);
	if (!s)
		return null;
	let b = iptoarr(s);
	if (!b)
		return null;
	let canon = arrtoip(b);
	if (!canon)
		return null;
	if (length(b) == 4) {
		return {
			ip: canon,
			family: 4,
			is_public: !is_private_or_cgnat_v4(canon),
			is_cgnat: is_cgnat_v4(canon),
			is_ula: false
		};
	}
	if (length(b) == 16) {
		return {
			ip: canon,
			family: 6,
			is_public: !is_invalid_public_v6(canon),
			is_cgnat: false,
			is_ula: ((b[0] & 0xfe) == 0xfc)
		};
	}
	return null;
}

function has_default_route(iface) {
	for (let rt in (iface.route || [])) {
		if ((rt.target == '0.0.0.0' || rt.target == '::') && int(rt.mask) == 0)
			return true;
	}
	return false;
}

function collect_wan_zone_nets(uciCtx) {
	let nets = {};
	try {
		if (uciCtx && stat('/etc/config/firewall')?.type == 'file' && uciCtx.load('firewall')) {
			uciCtx.foreach('firewall', 'zone', (z) => {
				if (z.name != 'wan')
					return;
				let items = type(z.network) == 'array' ? z.network : (z.network ? split(trim(z.network), /[ \t]+/) : []);
				for (let n in items) {
					if (n)
						nets[n] = true;
				}
			});
			uciCtx.unload();
		}
	} catch (e) {
		try { uciCtx.unload(); } catch (e2) {}
	}
	return nets;
}

function matches_wan_net(ifname, wanNets) {
	if (wanNets[ifname])
		return true;
	// OpenWrt PPPoE/DHCP creates dynamic virtual interfaces like wan_6 or wan_4.
	let base = replace(ifname, /_[46]$/, '');
	return base != ifname && !!wanNets[base];
}

function collect_wan_ips(ubusConn, uciCtx) {
	let wanNets = collect_wan_zone_nets(uciCtx);
	let dump = ubusConn ? ubusConn.call('network.interface', 'dump', {}) : null;
	let allIfaces = dump?.interface || [];

	let candidates = [];
	for (let iface in allIfaces) {
		if (!iface.up || !iface.interface || iface.interface == 'loopback')
			continue;
		if (matches_wan_net(iface.interface, wanNets) || (iface.interface != 'lan' && has_default_route(iface)))
			push(candidates, iface);
	}
	if (length(candidates) == 0) {
		for (let iface in allIfaces) {
			if (!iface.up || !iface.interface || iface.interface == 'loopback' || iface.interface == 'lan')
				continue;
			push(candidates, iface);
		}
	}

	let interfaces = [];
	let pubMap = {};
	let privMap = {};

	for (let iface in candidates) {
		let ifname = iface.interface;
		let dev = iface.l3_device || iface.device || '';
		let pubV4 = [];
		let pubV6 = [];
		let privV4 = [];

		for (let entry in (iface['ipv4-address'] || [])) {
			let info = normalize_ip(entry.address);
			if (!info || info.family != 4)
				continue;
			if (info.is_public) {
				push(pubV4, info.ip);
				if (!pubMap[info.ip])
					pubMap[info.ip] = { ip: info.ip, family: 4, interfaces: [] };
				if (index(pubMap[info.ip].interfaces, ifname) < 0)
					push(pubMap[info.ip].interfaces, ifname);
			} else {
				push(privV4, info.ip);
				if (!privMap[info.ip]) {
					privMap[info.ip] = {
						ip: info.ip,
						family: 4,
						interface: ifname,
						is_cgnat: info.is_cgnat
					};
				}
			}
		}

		for (let entry in (iface['ipv6-address'] || [])) {
			if (entry.temporary == true || entry.deprecated == true)
				continue;
			if (exists(entry, 'preferred') && int(entry.preferred) <= 0)
				continue;
			let info = normalize_ip(entry.address);
			if (!info || info.family != 6 || !info.is_public)
				continue;
			push(pubV6, info.ip);
			if (!pubMap[info.ip])
				pubMap[info.ip] = { ip: info.ip, family: 6, interfaces: [] };
			if (index(pubMap[info.ip].interfaces, ifname) < 0)
				push(pubMap[info.ip].interfaces, ifname);
		}

		push(interfaces, {
			interface: ifname,
			device: dev,
			public_v4: pubV4,
			public_v6: pubV6,
			private_v4: privV4
		});
	}

	let public_ips = [];
	for (let k in pubMap)
		push(public_ips, pubMap[k]);
	sort(public_ips, (a, b) => {
		if (a.family != b.family) return a.family - b.family;
		if (a.ip < b.ip) return -1;
		if (a.ip > b.ip) return 1;
		return 0;
	});

	let private_ips = [];
	for (let k in privMap)
		push(private_ips, privMap[k]);
	sort(private_ips, (a, b) => (a.ip < b.ip ? -1 : (a.ip > b.ip ? 1 : 0)));

	return {
		has_up_wan: length(interfaces) > 0,
		has_public_ip: length(public_ips) > 0,
		interfaces,
		public_ips,
		private_ips,
		_pub_map: pubMap
	};
}

function query_external_dns(domain) {
	let clean = replace(trim(domain || ''), /\.$/, '');
	if (!clean || !match(clean, /^[A-Za-z0-9._-]+$/)) {
		return {
			ok: false,
			resolver: '',
			nxdomain: false,
			cnames: [],
			public_ips: [],
			private_ips: [],
			error: 'invalid_domain'
		};
	}

	let timeoutBin = access('/usr/bin/timeout', 'x')
		? '/usr/bin/timeout'
		: (access('/bin/timeout', 'x') ? '/bin/timeout' : null);

	let lastErr = 'query_failed';
	for (let srv in PUBLIC_DNS_SERVERS) {
		let cmd = (timeoutBin ? `${timeoutBin} 4 ` : '') +
			`nslookup ${shellquote(clean)} ${shellquote(srv)} 2>&1`;
		let fd = popen(cmd);
		if (!fd)
			continue;
		let raw = fd.read('all') || '';
		let rc = fd.close();

		let inAnswer = false;
		let sawNxdomain = false;
		let sawTransportErr = false;
		let cnames = [];
		let seenCname = {};
		let pubIps = [];
		let privIps = [];
		let seenIp = {};

		for (let line in split(raw, '\n')) {
			let t = trim(line);
			if (!t)
				continue;
			if (match(t, /(connection timed out|no servers could be reached|communications error|Try again)/i)) {
				sawTransportErr = true;
				continue;
			}
			if (index(t, 'NXDOMAIN') >= 0) {
				sawNxdomain = true;
				continue;
			}
			if (match(t, /(SERVFAIL|REFUSED)/i)) {
				sawTransportErr = true;
				continue;
			}
			if (match(t, /^(Non-authoritative answer|Authoritative answer|Name):/i)) {
				inAnswer = true;
				continue;
			}
			let mc = match(t, /canonical name[ \t]*=[ \t]*([^ \t]+)/i);
			if (mc) {
				inAnswer = true;
				let target = replace(trim(mc[1]), /\.$/, '');
				if (target && !seenCname[target]) {
					seenCname[target] = true;
					push(cnames, target);
				}
				continue;
			}
			if (!inAnswer)
				continue;
			let ma = match(t, /^Address([ \t]+[0-9]+)?:[ \t]*(.+)$/i);
			if (ma) {
				let info = normalize_ip(ma[2]);
				if (!info || seenIp[info.ip])
					continue;
				seenIp[info.ip] = true;
				if (info.is_public)
					push(pubIps, info.ip);
				else
					push(privIps, info.ip);
			}
		}

		// Fall back to next resolver whenever no IP resolved unless explicit NXDOMAIN.
		if (length(pubIps) == 0 && length(privIps) == 0 && (rc == 124 || sawTransportErr || !sawNxdomain)) {
			lastErr = (rc == 124) ? 'dns_timeout' : (sawTransportErr ? 'dns_unreachable' : 'no_records');
			continue;
		}

		return {
			ok: true,
			resolver: srv,
			nxdomain: sawNxdomain && length(pubIps) == 0 && length(privIps) == 0,
			cnames,
			public_ips: pubIps,
			private_ips: privIps,
			error: (sawNxdomain && length(pubIps) == 0 && length(privIps) == 0) ? 'nxdomain' : ''
		};
	}

	return {
		ok: false,
		resolver: '',
		nxdomain: false,
		cnames: [],
		public_ips: [],
		private_ips: [],
		error: lastErr
	};
}

function collect_ddnsox_rules(ubusConn) {
	let byDomain = {};
	let available = false;
	try {
		let st = ubusConn ? ubusConn.call('ddnsox', 'status', {}) : null;
		if (st && type(st.rules) == 'array') {
			available = true;
			for (let r in st.rules) {
				if (!r.domain) continue;
				byDomain[lc(r.domain)] = {
					id: r.id || '',
					domain: r.domain,
					state: r.state || '',
					enabled: !!r.enabled,
					ip_mode: r.ip_mode || ''
				};
			}
		}
	} catch (e) {}
	return { available, byDomain };
}

function find_ddnsox_match(ddnsoxMap, domain, cnames) {
	if (!ddnsoxMap)
		return null;
	let candidates = [domain];
	for (let c in (cnames || []))
		push(candidates, c);
	for (let cand in candidates) {
		let hit = ddnsoxMap[lc(cand || '')];
		if (hit)
			return hit;
	}
	return null;
}

export function read_cached_probes() {
	let raw = readfile(PROBE_CACHE_FILE);
	if (!raw)
		return {};
	try {
		let parsed = json(raw);
		return (type(parsed) == 'object') ? parsed : {};
	} catch (e) {
		return {};
	}
};

function write_cached_probes(data) {
	try {
		mkdir(RUN_DIR, 0755);
		let tmp = `${PROBE_CACHE_FILE}.${stat('/proc/self')?.ino || 'tmp'}`;
		writefile(tmp, sprintf('%.2J\n', data));
		rename(tmp, PROBE_CACHE_FILE);
	} catch (e) {}
}

function format_epoch_local(epoch) {
	let t = localtime(epoch);
	if (!t)
		return '';
	return sprintf('%04d-%02d-%02d %02d:%02d:%02d',
		t.year, t.mon, t.mday, t.hour, t.min, t.sec);
}

function evaluate_section(secName, sec, shared) {
	let enabled = (sec.enabled != '0');
	let rawDomains = type(sec.domains) == 'array'
		? sec.domains
		: (sec.domains ? split(trim(sec.domains), /[ \t]+/) : []);
	let domains = [];
	for (let d in rawDomains) {
		let td = trim(d);
		if (td) push(domains, td);
	}

	let method = sec.validation_method || (sec.dns ? 'dns' : 'webroot');
	let dnsApi = sec.dns || '';
	let rawCreds = type(sec.credentials) == 'array'
		? sec.credentials
		: (sec.credentials ? [sec.credentials] : []);
	let hasCreds = false;
	for (let c in rawCreds) {
		let eq = index(c || '', '=');
		if (eq > 0 && trim(replace(substr(c, eq + 1), /^["']|["']$/g, '')) != '') {
			hasCreds = true;
			break;
		}
	}

	let configIssues = [];
	if (!shared.email_ok)
		push(configIssues, 'email_missing');
	if (length(domains) == 0)
		push(configIssues, 'no_domains');
	if (method == 'dns') {
		if (!dnsApi)
			push(configIssues, 'no_dns_api');
		else if (!hasCreds)
			push(configIssues, 'no_credentials');
	}

	// Still probe DNS for configured domains even if configIssues exist so diagnostics remain helpful.
	let concreteDomains = [];
	let wildcardDomains = [];
	for (let d in domains) {
		if (index(d, '*.') == 0)
			push(wildcardDomains, d);
		else
			push(concreteDomains, d);
	}

	let domainResults = [];
	let dnsPrivateFound = false;
	let dnsMismatchFound = false;
	let dnsUnresolvedFound = false;
	let dnsReachable = false;

	let probeList = length(concreteDomains) > 0 ? concreteDomains : wildcardDomains;
	let usedWildcardBase = (length(concreteDomains) == 0 && length(wildcardDomains) > 0);

	for (let origDom in probeList) {
		let queryDom = usedWildcardBase ? substr(origDom, 2) : origDom;
		if (!shared.dns_cache[queryDom])
			shared.dns_cache[queryDom] = query_external_dns(queryDom);
		let res = shared.dns_cache[queryDom];
		if (res.ok)
			dnsReachable = true;

		let matched = [];
		let unmatchedPublic = [];
		for (let ip in res.public_ips) {
			let wanHit = shared.wan._pub_map[ip];
			if (wanHit) {
				push(matched, {
					ip,
					family: wanHit.family,
					interfaces: wanHit.interfaces
				});
			} else {
				push(unmatchedPublic, ip);
			}
		}

		let domReady = length(matched) > 0;
		if (!domReady) {
			if (length(res.private_ips) > 0 && length(res.public_ips) == 0)
				dnsPrivateFound = true;
			else if (length(unmatchedPublic) > 0)
				dnsMismatchFound = true;
			else
				dnsUnresolvedFound = true;
		}

		push(domainResults, {
			domain: origDom,
			probed_host: queryDom,
			wildcard_base: usedWildcardBase,
			resolver: res.resolver,
			cnames: res.cnames,
			resolved_public_ips: res.public_ips,
			resolved_private_ips: res.private_ips,
			matched,
			unmatched_public_ips: unmatchedPublic,
			ready: domReady,
			error: res.error,
			ddnsox: find_ddnsox_match(shared.ddnsox.byDomain, queryDom, res.cnames)
		});
	}

	if (length(concreteDomains) > 0) {
		for (let wd in wildcardDomains) {
			push(domainResults, {
				domain: wd,
				probed_host: '',
				wildcard_skipped: true,
				matched: [],
				ready: true
			});
		}
	}

	let probedResults = [];
	for (let dr in domainResults) {
		if (!dr.wildcard_skipped)
			push(probedResults, dr);
	}
	let allDomainsReady = length(probedResults) > 0 && !dnsPrivateFound && !dnsMismatchFound && !dnsUnresolvedFound;

	let ready = false;
	let state = 'waiting';
	let code = '';

	if (!enabled) {
		state = 'disabled';
		code = 'disabled';
	} else if (!shared.clock.ok) {
		state = 'waiting';
		code = 'clock_unsynced';
	} else if (!shared.wan.has_up_wan) {
		state = 'waiting';
		code = 'no_wan_up';
	} else if (!shared.wan.has_public_ip) {
		state = 'waiting';
		code = 'no_public_wan';
	} else if (length(probedResults) == 0) {
		state = 'waiting';
		code = 'no_domains';
	} else if (allDomainsReady) {
		ready = true;
		state = 'ready';
		code = 'ready';
	} else if (dnsPrivateFound) {
		state = 'waiting';
		code = 'dns_private_ip';
	} else if (dnsMismatchFound) {
		state = 'waiting';
		code = 'ip_mismatch';
	} else if (!dnsReachable) {
		state = 'waiting';
		code = 'dns_unreachable';
	} else {
		state = 'waiting';
		code = 'dns_unresolved';
	}

	return {
		section: secName,
		enabled,
		validation_method: method,
		dns: dnsApi,
		ready,
		state,
		code,
		config_issues: configIssues,
		checked_at: shared.checked_at,
		checked_epoch: shared.epoch,
		domains: domainResults
	};
}

export function probe_readiness(opts) {
	let targetSection = (opts && opts.section) ? trim('' + opts.section) : '';
	let ubusConn = null;
	let uciCtx = null;

	try {
		ubusConn = connect();
	} catch (e) {}
	try {
		uciCtx = cursor();
	} catch (e) {}

	let epoch = time();
	let checkedAt = format_epoch_local(epoch);
	let clock = {
		ok: epoch >= MIN_VALID_EPOCH,
		epoch,
		local_time: checkedAt
	};

	let wan = collect_wan_ips(ubusConn, uciCtx);
	let ddnsox = collect_ddnsox_rules(ubusConn);

	let accountEmail = '';
	let certSections = {};
	let sectionOrder = [];

	try {
		if (uciCtx && stat('/etc/config/cert')?.type == 'file' && uciCtx.load('cert')) {
			accountEmail = trim(uciCtx.get('cert', 'global', 'account_email') || '');
			uciCtx.foreach('cert', 'cert', (s) => {
				let name = s['.name'];
				if (!name) return;
				certSections[name] = s;
				push(sectionOrder, name);
			});
			uciCtx.unload();
		}
	} catch (e) {
		try { uciCtx.unload(); } catch (e2) {}
	}

	if (ubusConn) {
		try { ubusConn.disconnect(); } catch (e) {}
	}

	let shared = {
		epoch,
		checked_at: checkedAt,
		clock,
		wan,
		ddnsox,
		email_ok: !!accountEmail && lc(accountEmail) != 'email@example.org',
		dns_cache: {}
	};

	let prevCache = targetSection ? read_cached_probes() : {};
	let sectionsOut = (targetSection && type(prevCache.sections) == 'object')
		? prevCache.sections
		: {};

	if (targetSection) {
		if (certSections[targetSection]) {
			sectionsOut[targetSection] = evaluate_section(targetSection, certSections[targetSection], shared);
		}
	} else {
		sectionsOut = {};
		for (let name in sectionOrder) {
			sectionsOut[name] = evaluate_section(name, certSections[name], shared);
		}
	}

	// Strip internal _pub_map before persisting or returning via ubus JSON.
	let wanPublic = {
		has_up_wan: wan.has_up_wan,
		has_public_ip: wan.has_public_ip,
		interfaces: wan.interfaces,
		public_ips: wan.public_ips,
		private_ips: wan.private_ips
	};

	let result = {
		updated_at: checkedAt,
		updated_epoch: epoch,
		clock,
		wan: wanPublic,
		ddnsox_available: ddnsox.available,
		sections: sectionsOut
	};

	write_cached_probes(result);
	return result;
};
