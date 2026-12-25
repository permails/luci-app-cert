'use strict';
'require form';
'require rpc';
'require uci';
'require ui';
'require view';

const callGetStatus = rpc.declare({
	object: 'luci.cert',
	method: 'get_status',
	expect: {}
});

const callServiceAction = rpc.declare({
	object: 'luci.cert',
	method: 'service_action',
	params: ['action', 'arg1', 'arg2'],
	expect: {}
});

return view.extend({
	load() {
		return Promise.all([
			L.resolveDefault(callGetStatus(), {}),
			L.resolveDefault(uci.load('ddns')),
			L.resolveDefault(uci.load('cert')),
		]);
	},

	render(data) {
		let status = (data[0] && typeof data[0] === 'object') ? data[0] : {};
		let ddnsDomains = _collectDdnsDomains();
		let m, s, o;

		let styleEl = E('style', { 'id': 'cert-settings-style' }, `
			#maincontent ul.tabs { display: flex; flex-wrap: wrap; gap: 4px; padding: 4px; margin: 0 0 16px 0; border-radius: 8px; background: var(--background-color-medium); background: color-mix(in srgb, var(--background-color-low) 60%, var(--background-color-high)); border: 1px solid var(--border-color-low); background-image: none; background-size: auto; }
			#maincontent ul.tabs > li { height: auto !important; max-width: none; margin: 0 !important; border-radius: 6px; border: 1px solid transparent; background: transparent; background-image: none; color: var(--text-color-medium); transition: background 0.15s ease, color 0.15s ease; }
			#maincontent ul.tabs > li > a { padding: 6px 14px; line-height: 1.4; font-size: 13.5px; font-weight: 500; border-radius: 6px; background: transparent; }
			#maincontent ul.tabs > li:not(.active):hover { background: var(--background-color-high); background-image: none; color: var(--primary-color-high); }
			#maincontent ul.tabs > li.active { background: var(--background-color-high); background-image: none; border-color: var(--border-color-low); color: var(--primary-color-high); font-weight: 600; box-shadow: 0 1px 3px rgba(15, 23, 42, 0.08); }
			#maincontent #cbi-cert { background: transparent; border: none; border-radius: 0; padding: 0; margin-bottom: 16px; }
			.cert-title-box { background: var(--background-color-high); border: 1px solid var(--border-color-low); border-radius: 10px; padding: 14px 18px; margin: 0 0 16px 0; box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04); }
			.cert-title-box > h2 { margin: 0 !important; }
			.cert-title-box > .cbi-map-descr { margin: 6px 0 0 0 !important; color: var(--text-color-medium); }
			.cert-outer-box, .cert-tables-box { background: var(--background-color-medium); background: color-mix(in srgb, var(--background-color-low) 60%, var(--background-color-high)); border: 1px solid var(--border-color-low); border-radius: 10px; padding: 18px 20px; margin: 0 0 16px 0; box-sizing: border-box; max-width: 100%; }
			.cert-tables-box { margin-bottom: 0; display: flex; flex-direction: column; gap: 18px; }
			.cert-form-card { background: var(--background-color-high); border-radius: 8px; border: 1px solid var(--border-color-medium); padding: 0; overflow: hidden; box-shadow: 0 2px 6px rgba(15, 23, 42, 0.05); margin: 0 !important; }
			.cert-form-card-head { padding: 12px 18px; background: color-mix(in srgb, var(--primary-color-high) 3%, var(--background-color-high)); border-bottom: 1px solid var(--border-color-low); }
			.cert-form-card-title { font-size: 13.5px; font-weight: 600; color: var(--text-color-high); line-height: 1.4; margin: 0 !important; }
			.cert-form-card-desc { font-size: 12px; color: var(--text-color-medium); margin-top: 2px; line-height: 1.45; }
			.cert-form-card-body { padding: 2px 18px; }
			.cert-form-card-body > .cbi-value { display: flex !important; align-items: flex-start !important; gap: 14px !important; padding: 11px 0 !important; margin: 0 !important; border-bottom: none !important; }
			.cert-form-card-body > .cbi-value:has(~ .cbi-value:not([hidden]):not(.hidden)) { border-bottom: 1px solid var(--border-color-low) !important; }
			.cert-form-card-body > .cbi-value > label.cbi-value-title { float: none !important; flex: 0 0 180px !important; width: 180px !important; text-align: left !important; padding: 6px 0 0 0 !important; margin: 0 !important; font-weight: 600 !important; font-size: 13px !important; color: var(--text-color-high) !important; }
			.cert-form-card-body > .cbi-value:has(> .cbi-value-field > .cbi-checkbox) > label.cbi-value-title { padding-top: 2px !important; }
			.cert-form-card-body > .cbi-value > .cbi-value-field { float: none !important; flex: 1 1 auto !important; min-width: 0 !important; width: auto !important; margin: 0 !important; padding: 0 !important; text-align: left !important; display: grid !important; grid-template-columns: 260px minmax(0, 1fr) !important; align-items: center !important; justify-items: start !important; column-gap: 14px !important; row-gap: 6px !important; }
			.cert-form-card-body > .cbi-value > .cbi-value-field > input.cbi-input-text,
			.cert-form-card-body > .cbi-value > .cbi-value-field > input.cbi-input-password,
			.cert-form-card-body > .cbi-value > .cbi-value-field > select.cbi-input-select,
			.cert-form-card-body > .cbi-value > .cbi-value-field > .cbi-dropdown,
			.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist),
			.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > input.cbi-input-text,
			.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > input.cbi-input-password,
			.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > select.cbi-input-select,
			.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > .cbi-select,
			.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > .cbi-dropdown,
			.cert-form-card-body > .cbi-value > .cbi-value-field .control-group:not(.add-item),
			.cert-form-card-body .cbi-dynlist { width: 260px !important; min-width: 0 !important; max-width: 260px !important; box-sizing: border-box !important; }
			.cert-form-card-body > .cbi-value > .cbi-value-field .control-group:not(.add-item),
			.cert-form-card-body .cbi-dynlist > .add-item { display: flex !important; align-items: stretch !important; gap: 4px !important; }
			.cert-form-card-body > .cbi-value > .cbi-value-field .control-group:not(.add-item) > input,
			.cert-form-card-body .cbi-dynlist > .add-item > input.cbi-input-text,
			.cert-form-card-body .cbi-dynlist > .add-item > .cbi-dropdown { flex: 1 1 0% !important; width: 0 !important; min-width: 0 !important; max-width: none !important; }
			.cert-form-card-body > .cbi-value > .cbi-value-field .control-group:not(.add-item) > button,
			.cert-form-card-body .cbi-dynlist > .add-item > .btn,
			.cert-form-card-body .cbi-dynlist > .add-item > button { flex: 0 0 auto !important; margin: 0 !important; min-height: 34px !important; }
			.cert-form-card-body .cbi-value-description { grid-column: 2; justify-self: stretch; min-width: 0 !important; margin: 0 !important; padding: 0 !important; font-size: 12px !important; line-height: 1.5 !important; color: var(--text-color-medium); }
			.cert-form-card-body .cbi-value-description::before,
			.cert-form-card-body .cbi-value-description::after,
			.cert-form-card-body .cbi-value-description > img,
			.cert-form-card-body .cbi-value-description > svg,
			.cert-form-card-body .cbi-tooltip-icon { display: none !important; }
			.cert-panel { margin: 0; padding: 0; border: none; border-radius: 0; background: transparent; }
			.cert-panel-head { display: inline-flex; min-width: 176px; height: 36px; box-sizing: border-box; align-items: center; justify-content: space-between; gap: 10px; margin: 0 0 8px 0 !important; padding: 0 14px; border: 1px solid color-mix(in srgb, var(--primary-color-high) 24%, var(--border-color-medium)); border-radius: 8px; background: color-mix(in srgb, var(--primary-color-high) 7%, var(--background-color-high)); font-size: 13.5px; font-weight: 600; line-height: 1.35; color: var(--primary-color-low); box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04); }
			:root[data-darkmode="true"] .cert-panel-head { color: var(--primary-color-high); }
			.cert-panel-body { border-radius: 8px; border: 1px solid var(--border-color-medium); background: var(--background-color-high); overflow: hidden; box-shadow: 0 2px 8px rgba(15, 23, 42, 0.06); }
			.cert-op-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px 16px; padding: 12px 16px; border-top: 1px solid var(--border-color-low); }
			.cert-op-row:first-child { border-top: none; }
			.cert-op-main { flex: 1 1 260px; min-width: 0; }
			.cert-op-title { font-size: 13px; font-weight: 600; color: var(--text-color-high); line-height: 1.4; }
			.cert-op-desc { font-size: 12px; color: var(--text-color-medium); margin-top: 2px; line-height: 1.5; }
			.cert-op-action { flex: 0 0 auto; display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
			.cert-dot { display: inline-flex; align-items: center; gap: 5px; font-size: 11.5px; font-weight: 600; padding: 2px 9px; border-radius: 999px; white-space: nowrap; }
			.cert-dot::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: currentColor; flex-shrink: 0; }
			.cert-dot-ok { color: var(--success-color-low); background: rgba(var(--success-color-high-rgb), 0.12); }
			:root[data-darkmode="true"] .cert-dot-ok { color: var(--success-color-high); }
			.cert-code-box { margin: 8px 0 0 0; padding: 10px 12px; border-radius: 6px; background: color-mix(in srgb, var(--background-color-medium) 55%, var(--background-color-high)); border: 1px solid var(--border-color-low); font-size: 12px; line-height: 1.5; max-width: 100%; overflow-x: auto; }
			.cert-inline-update-note { margin: 0 16px 12px 16px; padding: 8px 12px; border-radius: 6px; font-size: 12.5px; line-height: 1.5; border: 1px solid color-mix(in srgb, var(--primary-color-high) 24%, var(--border-color-low)); background: color-mix(in srgb, var(--primary-color-high) 5%, var(--background-color-high)); color: var(--text-color-high); }
			.cert-inline-update-note.is-ok { border-color: color-mix(in srgb, var(--success-color-high) 26%, var(--border-color-low)); background: color-mix(in srgb, var(--success-color-high) 6%, var(--background-color-high)); }
			.cert-inline-update-note.is-err { border-color: color-mix(in srgb, var(--error-color-high) 28%, var(--border-color-low)); background: color-mix(in srgb, var(--error-color-high) 6%, var(--background-color-high)); }
			#modal_overlay > .modal, #modal_overlay > .modal.cbi-modal { border-radius: 10px; border: 1px solid var(--border-color-low); padding: 18px 22px 14px 22px; overflow: hidden; box-shadow: 0 12px 32px rgba(15, 23, 42, 0.16); }
			#modal_overlay > .modal > h4, #modal_overlay > .modal.cbi-modal > h4 { max-width: none !important; width: auto !important; box-sizing: border-box; font-size: 16px; font-weight: 600; margin: -18px -22px 16px -22px; padding: 14px 22px; border-radius: 0; background: var(--background-color-medium); border-bottom: 1px solid var(--border-color-low); color: var(--text-color-high); }
			#modal_overlay > .modal > .right, #modal_overlay > .modal > .button-row, #modal_overlay > .modal.cbi-modal > .button-row { max-width: none !important; width: auto !important; box-sizing: border-box; margin: 14px -22px -14px -22px; padding: 12px 22px; border-radius: 0; background: var(--background-color-medium); border-top: 1px solid var(--border-color-low); }
			@media screen and (max-width: 768px), screen and (max-device-width: 600px) {
				#maincontent ul.tabs { margin: 0 0 12px 0; padding: 4px; background: color-mix(in srgb, var(--background-color-low) 60%, var(--background-color-high)); background-image: none; }
				#maincontent ul.tabs > li { flex: 1 1 auto; justify-content: center; height: auto !important; }
				#maincontent ul.tabs > li > a { width: 100%; text-align: center; padding: 6px 10px; line-height: 1.35; font-size: 13px; }
				.cert-title-box { padding: 12px 14px; border-radius: 8px; margin-bottom: 12px; }
				.cert-outer-box, .cert-tables-box { padding: 14px 12px; border-radius: 8px; }
				.cert-form-card-head { padding: 10px 14px; }
				.cert-form-card-body { padding: 2px 14px; }
				.cert-form-card-body > .cbi-value { flex-direction: column !important; align-items: stretch !important; gap: 4px !important; padding: 10px 0 !important; }
				.cert-form-card-body > .cbi-value > label.cbi-value-title { width: 100% !important; flex: 0 0 auto !important; padding: 0 !important; }
				.cert-form-card-body > .cbi-value > .cbi-value-field { display: flex !important; flex-direction: column !important; align-items: stretch !important; width: 100% !important; }
				.cert-form-card-body > .cbi-value > .cbi-value-field > input.cbi-input-text,
				.cert-form-card-body > .cbi-value > .cbi-value-field > input.cbi-input-password,
				.cert-form-card-body > .cbi-value > .cbi-value-field > select.cbi-input-select,
				.cert-form-card-body > .cbi-value > .cbi-value-field > .cbi-dropdown,
				.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist),
				.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > input.cbi-input-text,
				.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > input.cbi-input-password,
				.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > select.cbi-input-select,
				.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > .cbi-select,
				.cert-form-card-body > .cbi-value > .cbi-value-field > div[id]:not(.cbi-checkbox):not(.cbi-dynlist) > .cbi-dropdown,
				.cert-form-card-body > .cbi-value > .cbi-value-field .control-group:not(.add-item),
				.cert-form-card-body .cbi-dynlist { width: 100% !important; max-width: 100% !important; }
				.cert-form-card-body .cbi-value-description { grid-column: auto; width: 100%; }
				#cbi-cert input[type="text"], #cbi-cert input[type="password"], #cbi-cert select, #cbi-cert .cbi-dropdown { font-size: 16px !important; min-height: 38px; box-sizing: border-box; }
				#cbi-cert .cbi-button { white-space: normal; height: auto; min-height: 36px; line-height: 1.35; padding: 6px 12px; max-width: 100%; }
				.cert-panel-head { min-width: 152px; height: 34px; font-size: 13px; }
				.cert-op-row { padding: 12px; }
				.cert-op-action { width: 100%; }
				.cert-op-action .cbi-button { width: 100%; text-align: center; }
				.cert-code-box { font-size: 11.5px; white-space: pre-wrap; word-break: break-word; max-width: 100%; box-sizing: border-box; }
				#modal_overlay > .modal, #modal_overlay > .modal.cbi-modal { width: calc(100vw - 20px) !important; max-width: none !important; margin: 10px auto; padding: 14px 14px 12px 14px; border-radius: 10px; }
				#modal_overlay > .modal > h4, #modal_overlay > .modal.cbi-modal > h4 { margin: -14px -14px 12px -14px; padding: 12px 14px; font-size: 15px; }
				#modal_overlay > .modal > .right, #modal_overlay > .modal > .button-row, #modal_overlay > .modal.cbi-modal > .button-row { margin: 12px -14px -12px -14px; padding: 10px 14px; display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }
			}
			@media screen and (max-width: 520px) {
				#modal_overlay > .modal > .right > .btn, #modal_overlay > .modal > .button-row > .btn, #modal_overlay > .modal > .button-row > .cbi-button { flex: 1 1 auto; }
			}
		`);

		m = new form.Map('cert', _('Global Settings'),
			_('Configure ACME account identity, logging, and optional integrations.'));

		s = m.section(form.TypedSection, 'global', _('ACME Account'));
		s.anonymous = true;

		o = s.option(form.Value, 'account_email', _('Account email'),
			_('Email address registered with the ACME CA for renewal and expiry notifications.'));
		o.rmempty = false;
		o.default = 'email@example.org';
		o.placeholder = 'email@example.org';
		o.validate = function (section_id, value) {
			if (!value || !value.trim()) {
				return _('Account email is required');
			}
			if (value.trim().toLowerCase() === 'email@example.org') {
				return _('Please replace email@example.org with your real email address');
			}
			if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim())) {
				return _('Please enter a valid email address');
			}
			return true;
		};

		o = s.option(form.ListValue, 'log_level', _('Log level'),
			_('Minimum log severity recorded to system log and Certificate Log. Errors are always recorded.'));
		o.value('err', _('Error only (err)'));
		o.value('warn', _('Warning and above (warn)'));
		o.value('info', _('Info and above (info, default)'));
		o.value('debug', _('Debug verbose (debug)'));
		o.default = 'info';
		o.rmempty = false;
		o.cfgvalue = function (section_id) {
			let v = uci.get('cert', section_id, 'log_level');
			if (v) return v;
			return uci.get('cert', section_id, 'debug') === '1' ? 'debug' : 'info';
		};
		o.write = function (section_id, value) {
			uci.set('cert', section_id, 'log_level', value);
			uci.set('cert', section_id, 'debug', value === 'debug' ? '1' : '0');
		};

		let _enhanceMap = function (node) {
			if (!node) return node;
			if (!node.querySelector('#cert-settings-style')) {
				node.insertBefore(styleEl.cloneNode(true), node.firstChild);
			}
			let h2 = node.querySelector(':scope > h2');
			let descr = node.querySelector(':scope > .cbi-map-descr');
			if (h2 && !node.querySelector(':scope > .cert-title-box')) {
				let titleBox = E('div', { 'class': 'cert-title-box' });
				h2.parentNode.insertBefore(titleBox, h2);
				titleBox.appendChild(h2);
				if (descr) titleBox.appendChild(descr);
			}
			let globalSec = node.querySelector('#cbi-cert-global');
			if (globalSec && !globalSec.parentElement.classList.contains('cert-outer-box')) {
				let outerBox = E('div', { 'class': 'cert-outer-box' });
				globalSec.parentNode.insertBefore(outerBox, globalSec);
				outerBox.appendChild(globalSec);
				globalSec.classList.add('cert-form-card');
				let h3 = globalSec.querySelector(':scope > h3');
				if (h3 && !globalSec.querySelector(':scope > .cert-form-card-head')) {
					let head = E('div', { 'class': 'cert-form-card-head' }, [
						E('div', { 'class': 'cert-form-card-title' }, h3.textContent)
					]);
					h3.parentNode.replaceChild(head, h3);
				}
				let secNode = globalSec.querySelector(':scope > .cbi-section-node');
				if (secNode) {
					secNode.classList.add('cert-form-card-body');
				}
			}
			if (!node.querySelector('#cert_ops_box')) {
				node.appendChild(_buildOpsBox(status, ddnsDomains));
			}
			return node;
		};

		let _origRenderContents = m.renderContents;
		m.renderContents = function () {
			return Promise.resolve(_origRenderContents.apply(this, arguments)).then(_enhanceMap);
		};

		return m.render();
	}
});

function _buildOpsBox(status, ddnsDomains) {
	let panels = [];

	if (ddnsDomains.length > 0) {
		let ddnsList = ddnsDomains.map(d => d.domains[0]);
		panels.push(E('div', { 'class': 'cert-panel' }, [
			E('div', { 'class': 'cert-panel-head' }, _('DDNS Integration')),
			E('div', { 'class': 'cert-panel-body' }, [
				E('div', { 'class': 'cert-op-row' }, [
					E('div', { 'class': 'cert-op-main' }, [
						E('div', { 'class': 'cert-op-title' }, _('Import from DDNS')),
						E('div', { 'class': 'cert-op-desc' },
							_('Detected compatible DDNS domain configurations: %s').format(ddnsList.join(', ')))
					]),
					E('div', { 'class': 'cert-op-action' }, [
						E('button', {
							'type': 'button',
							'class': 'cbi-button cbi-button-apply',
							'click': () => _importDdns(ddnsDomains)
						}, _('Import') + ': ' + ddnsList.join(', '))
					])
				])
			])
		]));
	}

	if (status.nginx_running) {
		panels.push(E('div', { 'class': 'cert-panel' }, [
			E('div', { 'class': 'cert-panel-head' }, _('luci-nginx Integration')),
			E('div', { 'class': 'cert-panel-body' }, [
				E('div', { 'class': 'cert-op-row' }, [
					E('div', { 'class': 'cert-op-main' }, [
						E('div', { 'class': 'cert-op-title' }, _('Automatic Reload')),
						E('div', { 'class': 'cert-op-desc' },
							_('luci-app-cert automatically emits acme.renew events so nginx reloads after every issuance and renewal.'))
					]),
					E('div', { 'class': 'cert-op-action' }, [
						E('span', { 'class': 'cert-dot cert-dot-ok' }, _('Enabled'))
					])
				]),
				E('div', { 'class': 'cert-op-row' }, [
					E('div', { 'class': 'cert-op-main' }, [
						E('div', { 'class': 'cert-op-title' }, _('HTTP-01 Webroot Rule (if not using DNS-01)')),
						E('div', { 'class': 'cert-op-desc' },
							_('luci-nginx redirects port 80 to 443 by default. If you use Webroot mode instead of DNS-01, add this location block to your HTTP server:')),
						E('pre', { 'class': 'cert-code-box' },
							'location ^~ /.well-known/acme-challenge/ {\n    alias /var/run/cert/challenge/.well-known/acme-challenge/;\n}')
					])
				])
			])
		]));
	}

	let updateNote = E('div', { 'class': 'cert-inline-update-note', 'style': 'display:none;' });
	let updateBtn = E('button', {
		'type': 'button',
		'class': 'cbi-button cbi-button-action',
		'click': () => {
			updateNote.style.display = 'block';
			updateNote.className = 'cert-inline-update-note';
			updateNote.textContent = _('Updating acme.sh & DNS APIs...');
			updateBtn.disabled = true;
			updateBtn.textContent = _('Updating...');
			return callServiceAction('update_client', '', '').then(res => {
				updateBtn.disabled = false;
				updateBtn.textContent = _('Update acme.sh & DNS APIs');
				let rc = (res && typeof res.code === 'number') ? res.code : 1;
				if (rc !== 0) {
					updateNote.className = 'cert-inline-update-note is-err';
					updateNote.textContent = _('Update failed: %s').format((res && (res.stderr || res.stdout)) || '');
				} else {
					updateNote.className = 'cert-inline-update-note is-ok';
					updateNote.textContent = (res && res.stdout) || _('Updated acme.sh & DNS APIs.');
					setTimeout(() => window.location.reload(), 900);
				}
			}).catch(err => {
				updateBtn.disabled = false;
				updateBtn.textContent = _('Update acme.sh & DNS APIs');
				updateNote.className = 'cert-inline-update-note is-err';
				updateNote.textContent = err.message || String(err);
			});
		}
	}, _('Update acme.sh & DNS APIs'));

	panels.push(E('div', { 'class': 'cert-panel' }, [
		E('div', { 'class': 'cert-panel-head' }, _('ACME Client Maintenance')),
		E('div', { 'class': 'cert-panel-body' }, [
			E('div', { 'class': 'cert-op-row' }, [
				E('div', { 'class': 'cert-op-main' }, [
					E('div', { 'class': 'cert-op-title' }, _('Installed Version')),
					E('div', { 'class': 'cert-op-desc' },
						(status.acmesh_version ? ('acme.sh v' + status.acmesh_version) : 'acme.sh') +
						(status.dnsapi_count ? (' (' + status.dnsapi_count + ' DNS APIs)') : ''))
				])
			]),
			E('div', { 'class': 'cert-op-row' }, [
				E('div', { 'class': 'cert-op-main' }, [
					E('div', { 'class': 'cert-op-title' }, _('Online Client Update')),
					E('div', { 'class': 'cert-op-desc' },
						_('Fetch the latest acme.sh and DNS API scripts directly from GitHub (requires internet access).'))
				]),
				E('div', { 'class': 'cert-op-action' }, [ updateBtn ])
			]),
			updateNote
		])
	]));

	return E('div', { 'id': 'cert_ops_box', 'class': 'cert-tables-box' }, panels);
}

function _collectDdnsDomains() {
	let ddnsDomains = [];
	let ddnsServices = uci.sections('ddns', 'service');
	for (let ddnsService of ddnsServices) {
		if (!ddnsService['domain']) continue;
		let dnsApi = '';
		let credentials = [];
		switch (ddnsService.service_name) {
			case 'duckdns.org':
				dnsApi = 'dns_duckdns';
				credentials = ['DuckDNS_Token="' + (ddnsService['password'] || '') + '"'];
				break;
			case 'dynv6.com':
				dnsApi = 'dns_dynv6';
				credentials = ['DYNV6_TOKEN="' + (ddnsService['password'] || '') + '"'];
				break;
			case 'afraid.org-v2-basic':
				dnsApi = 'dns_freedns';
				credentials = [
					'FREEDNS_User="' + (ddnsService['username'] || '') + '"',
					'FREEDNS_Password="' + (ddnsService['password'] || '') + '"',
				];
				break;
			case 'cloudflare.com-v4':
				dnsApi = 'dns_cf';
				credentials = ['CF_Token="' + (ddnsService['password'] || '') + '"'];
				break;
		}
		if (credentials.length > 0) {
			ddnsDomains.push({
				sectionId: ddnsService['.name'],
				domains: [ddnsService['domain']],
				dnsApi: dnsApi,
				credentials: credentials,
			});
		}
	}
	return ddnsDomains;
}

function _importDdns(ddnsDomains) {
	let certSections = uci.sections('cert', 'cert');
	let certSectionNames = new Map();
	let certSectionDomains = new Map();
	for (let s of certSections) {
		certSectionNames.set(s['.name'], null);
		if (s.domains) {
			for (let d of s.domains) {
				certSectionDomains.set(d, s['.name']);
			}
		}
	}
	let importedDomains = {};
	let importedErrors = [];
	for (let ddnsDomain of ddnsDomains) {
		let sectionId = ddnsDomain.sectionId;
		if (certSectionNames.has(sectionId)) {
			sectionId += '_' + new Date().getTime();
		}
		if (ddnsDomain.domains) {
			for (let d of ddnsDomain.domains) {
				let dupDomainSection = certSectionDomains.get(d);
				if (dupDomainSection) {
					importedErrors.push(_('The domain %s in DDNS %s is already configured in %s.')
						.format(d, sectionId, dupDomainSection));
				}
			}
		}
		importedDomains[sectionId] = {
			'enabled': '1',
			'key_type': 'ec256',
			'staging': '0',
			'domains': ddnsDomain.domains,
			'validation_method': 'dns',
			'dns': ddnsDomain.dnsApi,
			'credentials': ddnsDomain.credentials,
		};
	}
	ui.showModal(_('Check the configurations of the added domain certificates'), [
		E('pre', { 'style': 'max-height:300px;overflow:auto;' }, JSON.stringify(importedDomains, null, 2)),
		E('p', importedErrors.join(' ')),
		E('div', { 'class': 'right' }, [
			E('button', { 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
			' ',
			E('button', {
				'class': 'btn cbi-button-action',
				'click': ui.createHandlerFn(this, function () {
					for (let [sectionId, opts] of Object.entries(importedDomains)) {
						uci.add('cert', 'cert', sectionId);
						for (let [key, val] of Object.entries(opts)) {
							uci.set('cert', sectionId, key, val);
						}
					}
					uci.save().then(() => {
						window.location.href = L.url('admin/services/cert/overview');
					});
				})
			}, _('Save'))
		])
	], 'cbi-modal');
}
