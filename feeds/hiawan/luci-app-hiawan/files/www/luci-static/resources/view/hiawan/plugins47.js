'use strict';
'require view';
'require rpc';
'require ui';

var callStatus = rpc.declare({ object: 'hiawan', method: 'status', expect: { '': {} } });
var callTargets = rpc.declare({ object: 'hiawan', method: 'targets_list', expect: { '': {} } });
var callSpecGet = rpc.declare({ object: 'hiawan', method: 'spec_get', expect: { '': {} } });
var callPluginList = rpc.declare({ object: 'hiawan', method: 'plugin_list', expect: { '': {} } });
var callExplain = rpc.declare({ object: 'hiawan', method: 'explain', params: [ 'query' ], expect: { '': {} } });
var callRouteTest = rpc.declare({ object: 'hiawan', method: 'route_test', params: [ 'query' ], expect: { '': {} } });
var callLogsSave = rpc.declare({ object: 'hiawan', method: 'logs_save', expect: { '': {} } });
var callLogsClear = rpc.declare({ object: 'hiawan', method: 'logs_clear', expect: { '': {} } });
var callSpecSet = rpc.declare({ object: 'hiawan', method: 'spec_set', params: [ 'text' ], expect: { '': {} } });
var callDryRun = rpc.declare({ object: 'hiawan', method: 'apply_dry_run', expect: { '': {} } });
var callApply = rpc.declare({ object: 'hiawan', method: 'apply', expect: { '': {} } });
var callRollback = rpc.declare({ object: 'hiawan', method: 'rollback', expect: { '': {} } });
var callAwgPreview = rpc.declare({ object: 'hiawan', method: 'awg_parse_conf', params: [ 'conf' ], expect: { '': {} } });
var callAwgImport = rpc.declare({ object: 'hiawan', method: 'awg_import', params: [ 'name', 'conf', 'apply' ], expect: { '': {} } });
var callAwgDelete = rpc.declare({ object: 'hiawan', method: 'awg_delete', params: [ 'name' ], expect: { '': {} } });
var callAwgUp = rpc.declare({ object: 'hiawan', method: 'awg_up', expect: { '': {} } });
var callAwgDown = rpc.declare({ object: 'hiawan', method: 'awg_down', expect: { '': {} } });
var callAwgStatus = rpc.declare({ object: 'hiawan', method: 'awg_status', expect: { '': {} } });
var callZapretInstall = rpc.declare({ object: 'hiawan', method: 'zapret2_install', expect: { '': {} } });
var callZapretRemove = rpc.declare({ object: 'hiawan', method: 'zapret2_remove', expect: { '': {} } });
var callZapretStatus = rpc.declare({ object: 'hiawan', method: 'zapret2_status', expect: { '': {} } });
var callTunnelUp = rpc.declare({ object: 'hiawan', method: 'tunnel_up', expect: { '': {} } });
var callTunnelDown = rpc.declare({ object: 'hiawan', method: 'tunnel_down', expect: { '': {} } });
var callWarpProfile = rpc.declare({ object: 'hiawan', method: 'warp_profile_create', expect: { '': {} } });
var callWarpProfileDelete = rpc.declare({ object: 'hiawan', method: 'warp_profile_delete', expect: { '': {} } });
var callWarpProfileStatus = rpc.declare({ object: 'hiawan', method: 'warp_profile_status', expect: { '': {} } });
var callFptnUp = rpc.declare({ object: 'hiawan', method: 'fptn_up', expect: { '': {} } });
var callFptnDown = rpc.declare({ object: 'hiawan', method: 'fptn_down', expect: { '': {} } });
var callFptnInstall = rpc.declare({ object: 'hiawan', method: 'fptn_install', expect: { '': {} } });
var callFptnRemove = rpc.declare({ object: 'hiawan', method: 'fptn_remove', expect: { '': {} } });
var callFptnPkgStatus = rpc.declare({ object: 'hiawan', method: 'fptn_pkg_status', expect: { '': {} } });
var callWarpInstall = rpc.declare({ object: 'hiawan', method: 'warp_install', expect: { '': {} } });
var callWarpRemove = rpc.declare({ object: 'hiawan', method: 'warp_remove', expect: { '': {} } });
var callWarpPkgStatus = rpc.declare({ object: 'hiawan', method: 'warp_pkg_status', expect: { '': {} } });
var callAwgInstall = rpc.declare({ object: 'hiawan', method: 'awg_install', expect: { '': {} } });
var callAwgRemove = rpc.declare({ object: 'hiawan', method: 'awg_remove', expect: { '': {} } });
var callAwgPkgStatus = rpc.declare({ object: 'hiawan', method: 'awg_pkg_status', expect: { '': {} } });
var callFptnTokenDelete = rpc.declare({ object: 'hiawan', method: 'fptn_token_delete', params: [ 'name' ], expect: { '': {} } });
var callDnsTest = rpc.declare({ object: 'hiawan', method: 'dns_test', params: [ 'address', 'index' ], expect: { '': {} } });
var callLogs = rpc.declare({ object: 'hiawan', method: 'logs', expect: { '': {} } });
var callWarpConfig = rpc.declare({ object: 'hiawan', method: 'warp_config', expect: { '': {} } });
var callWarpConfigSave = rpc.declare({ object: 'hiawan', method: 'warp_config_save', params: [ 'text' ], expect: { '': {} } });
var callWarpConfigEdit = rpc.declare({ object: 'hiawan', method: 'warp_config_edit', expect: { '': {} } });
var callAwgConfigEdit = rpc.declare({ object: 'hiawan', method: 'awg_config_edit', expect: { '': {} } });

// Официальный бот FPTN выдаёт access_token (см. README fptn-project/fptn).
var FPTN_BOT_URL = 'https://t.me/fptn_bot';
var PROBE_DOMAIN = 'rutracker.org';

var stateTargets = {};
var statePlugins = [];

var PLUGINS = [
	{ id: 'dnsd', label: 'DNS daemon' },
	{ id: 'fptn', label: 'FPTN VPN' },
	{ id: 'awg', label: 'WireGuard / AmneziaWG' }
];

function fmt(v) { return JSON.stringify(v, null, 2) || String(v); }

// Индикатор выполнения: вращающийся спиннер + подпись текущей операции.
var busyCount = 0;
var busyBanner = E('div', { 'class': 'hiawan-busy-banner', 'aria-live': 'polite' }, [
	E('span', { 'class': 'hiawan-spinner' }),
	E('span', { }, 'Working…')
]);
var busyText = busyBanner.lastChild;

function setBusy(label, active) {
	busyCount = Math.max(0, busyCount + (active ? 1 : -1));
	busyText.textContent = label + (active ? '…' : '');
	busyBanner.style.display = busyCount > 0 ? 'flex' : 'none';
	document.body.classList.toggle('hiawan-busy', busyCount > 0);
}

function runBusy(label, fn) {
	setBusy(label, true);
	return Promise.resolve().then(fn)
		.catch(function(e) { showResult({ error: String(e) }) })
		.then(function() { setBusy(label, false); });
}

function button(label, fn) {
	return E('button', {
		'class': 'cbi-button cbi-button-action',
		'click': function(ev) { ev.preventDefault(); return runBusy(label, fn); }
	}, label);
}

var resultPane = null;
function showResult(v) { if (resultPane) resultPane.textContent = fmt(v); }

// Общий блок Install/Remove + анимация прогресса для FPTN/WARP/AWG на вкладке On/Off.
function makePkgUi(opts) {
	var installed = !!opts.installed;
	var prevInstalled = installed;
	var busy = false;
	var pane = E('div', { 'class': 'hiawan-output hiawan-card' },
		opts.label + ' | ' + (installed ? 'installed' : 'not installed'));
	var progressLabel = E('span', {}, '');
	var progress = E('div', { 'class': 'hiawan-progress' }, [
		E('div', { 'class': 'hiawan-progress-label' }, [
			E('span', { 'class': 'hiawan-spinner' }), progressLabel
		]),
		E('div', { 'class': 'hiawan-progress-track' }, [
			E('div', { 'class': 'hiawan-progress-fill' })
		])
	]);
	var installBtn = null;
	var removeBtn = null;

	function updateButtons() {
		if (!installBtn)
			return;
		installBtn.disabled = busy || installed;
		removeBtn.disabled = busy || !installed;
	}

	function setProgress(active, op) {
		busy = !!active;
		if (active) {
			progressLabel.textContent = (op === 'remove' ? 'Removing ' : 'Installing ') +
				opts.label + '…';
			progress.className = 'hiawan-progress hiawan-progress-active';
		} else {
			progress.className = 'hiawan-progress';
		}
		updateButtons();
	}

	function show(res) {
		installed = !!(res && res.installed);
		if (opts.onInstalled && installed !== prevInstalled) {
			prevInstalled = installed;
			opts.onInstalled(installed);
		}
		var parts = [ opts.label, installed ? 'installed' : 'not installed' ];
		if (res && res.busy)
			parts.push((res.operation === 'remove' ? 'removing' : 'installing') + '...');
		if (res && !res.ok && res.message)
			parts.push(res.message);
		pane.textContent = parts.join(' | ');
		if (res && res.busy)
			setProgress(true, res.operation);
		else
			setProgress(false);
	}

	function poll() {
		return opts.status().then(function(res) {
			show(res);
			if (res && res.busy)
				setTimeout(poll, 2000);
		}).catch(function(e) {
			pane.textContent = opts.label + ' | status error: ' + e;
			setTimeout(poll, 3000);
		});
	}

	function action(kind, confirmText, call) {
		if (!window.confirm(confirmText))
			return;
		setProgress(true, kind);
		pane.textContent = opts.label + ' | ' + (kind === 'remove' ? 'removing...' : 'installing...');
		return call().then(function(res) {
			showResult(res);
			if (res && res.ok === false)
				setProgress(false);
			return poll();
		}).catch(function(e) {
			setProgress(false);
			pane.textContent = opts.label + ' | ' + kind + ' error: ' + e;
			showResult({ error: String(e) });
			setTimeout(poll, 3000);
		});
	}

	installBtn = button('Install ' + opts.label, function() {
		return action('install', opts.installConfirm, opts.install);
	});
	removeBtn = button('Remove ' + opts.label, function() {
		return action('remove', opts.removeConfirm, opts.remove);
	});
	removeBtn.className = 'cbi-button cbi-button-action hiawan-danger';
	updateButtons();
	return {
		pane: pane,
		progress: progress,
		installBtn: installBtn,
		removeBtn: removeBtn,
		show: show,
		poll: poll,
		installed: function() { return installed; }
	};
}

// Всплывающий редактор JSON: Delete (красная) + Save, закрытие по × или ESC.
function openJsonEditor(title, initialText, onDelete, onSave) {
	var editor = E('textarea', {
		'class': 'cbi-input-textarea', 'rows': '20',
		'style': 'width:100%;font-family:monospace', 'spellcheck': 'false'
	}, initialText);
	// ESC в LuCI нажимает первую кнопку в .right — кнопка × безопасно закрывает окно.
	var closeBtn = E('button', {
		'class': 'cbi-button', 'style': 'float:right;padding:0 0.6em',
		'title': 'Close', 'click': function() { ui.hideModal(); }
	}, '×');
	var delBtn = E('button', {
		'class': 'cbi-button cbi-button-action hiawan-danger',
		'click': function() {
			if (!window.confirm('Delete ' + title + '?'))
				return;
			ui.hideModal();
			return runBusy('Delete', onDelete);
		}
	}, 'Delete');
	if (!onDelete)
		delBtn.style.display = 'none';
	var saveBtn = E('button', {
		'class': 'cbi-button cbi-button-positive',
		'click': function() {
			var text = editor.value;
			ui.hideModal();
			return runBusy('Save', function() { return onSave(text); });
		}
	}, 'Save');
	ui.showModal(title, [
		E('div', { 'class': 'right', 'style': 'margin-bottom:0.5em' }, [ closeBtn ]),
		editor,
		E('div', { 'class': 'right', 'style': 'margin-top:1em' }, [ delBtn, ' ', saveBtn ])
	], 'cbi-modal');
}

function pluginLine(id, label, phase) {
	var t = (stateTargets || {})[id] || {};
	var run = (statePlugins || []).find(function(p) { return p.name === id });
	var parts = [ label ];
	parts.push(t.installed ? 'installed' : 'not installed');
	parts.push(t.configured ? 'configured' : 'not configured');
	if (run)
		parts.push('state=' + (run.state || '-') + (run.ready ? ', ready' : ''));
	else
		parts.push('not running');
	if (phase)
		parts.push('phase=' + phase);
	return parts.join(' | ');
}

function botLink() {
	return E('a', {
		'href': FPTN_BOT_URL, 'target': '_blank', 'rel': 'noopener noreferrer'
	}, '@fptn_bot');
}

function pluginCell(cell, text, ok) {
	if (!cell)
		return;
	cell.textContent = text;
	cell.style.color = ok ? '#080' : '#a60';
}

function specText(spec) { return JSON.stringify(spec, null, 2); }

function allowList(spec) {
	if (!spec.plugins || !Array.isArray(spec.plugins.allow))
		spec.plugins = Object.assign({}, spec.plugins, { allow: [] });
	return spec.plugins.allow;
}

var PluginsView = view.extend({
	load: function() {
		return Promise.all([callStatus(), callTargets(), callSpecGet(), callPluginList(), callZapretStatus(), callLogs()]).then(function(res) {
			var spec = {};
			try { spec = JSON.parse(res[2].text || '{}') } catch (e) { spec = {} }
			return {
				status: res[0] || {},
				targets: (res[1] && res[1].available_targets) || {},
				plugins: (res[3] && res[3].plugins) || [],
				spec: spec,
				zapret2: res[4] || {},
				logs: (res[5] && res[5].entries) || []
			};
		});
	},

	render: function(data) {
		var spec = data.spec;
		var targets = data.targets;
		var state = {};
		(data.plugins || []).forEach(function(p) { state[p.name] = p });
		stateTargets = data.targets || {};
		statePlugins = data.plugins || [];
		var zapret2 = data.zapret2 || {};

		var table = E('table', { 'class': 'cbi-section-table hiawan-route-table', 'style': 'width:100%;font-size:1.05em' });
		table.appendChild(E('tr', {}, [
			E('th', {}, 'Plugin'), E('th', {}, 'Installed'),
			E('th', {}, 'Configured'), E('th', {}, 'Managed'),
			E('th', {}, 'State'), E('th', {}, 'Connection')
		]));
		var verdictCells = {};
		var managedCells = {};
		var stateCells = {};
		var rowCells = {};
		PLUGINS.forEach(function(p) {
			var t = targets[p.id] || {};
			var run = state[p.id] || {};
			var cell = E('td', {}, '-');
			var managed = E('td', {}, run.ready ? 'ready' : (run.state || '-'));
			var st = E('td', {}, String(run.state || '-'));
			var inst = E('td', {}, t.installed ? 'yes' : 'no');
			var cfg = E('td', {}, t.configured ? 'yes' : 'no');
			verdictCells[p.id] = cell;
			managedCells[p.id] = managed;
			stateCells[p.id] = st;
			rowCells[p.id] = { installed: inst, configured: cfg, managed: managed, state: st, verdict: cell };
			table.appendChild(E('tr', {}, [
				E('td', { 'class': 'hiawan-left' }, p.label),
				inst, cfg, managed, st, cell
			]));
		});
		var zapretCell = E('td', {}, '-');
		verdictCells.zapret2 = zapretCell;
		var zapretRow = {
			installed: E('td', {}, zapret2.installed ? 'yes' : 'no'),
			configured: E('td', {}, zapret2.configured ? 'yes' : 'no'),
			managed: E('td', {}, zapret2.service === 'running' ? 'ready' : (zapret2.installed ? 'stopped' : '-')),
			state: E('td', {}, String(zapret2.service || '-')),
			verdict: zapretCell
		};
		table.appendChild(E('tr', {}, [
			E('td', {}, 'Zapret2'),
			zapretRow.installed, zapretRow.configured, zapretRow.managed, zapretRow.state,
			zapretCell
		]));
		var warpStatus = data.status.warp || {};
		var warpCell = E('td', {}, '-');
		verdictCells.warp = warpCell;
		var warpRow = {
			installed: E('td', {}, (targets.masque && targets.masque.installed) ? 'yes' : 'no'),
			configured: E('td', {}, (spec.masque && spec.masque.enabled) ? 'yes' : 'no'),
			managed: E('td', {}, warpStatus.state === 'up' ? 'ready'
				: (warpStatus.state === 'error' ? 'error' : (warpStatus.enabled ? 'stopped' : '-'))),
			state: E('td', {}, String(warpStatus.state || '-')),
			verdict: warpCell
		};
		table.appendChild(E('tr', {}, [
			E('td', {}, 'WARP'),
			warpRow.installed, warpRow.configured, warpRow.managed, warpRow.state,
			warpCell
		]));

		function updateTableRows() {
			PLUGINS.forEach(function(p) {
				var c = rowCells[p.id];
				if (!c)
					return;
				var t = targets[p.id] || {};
				var run = state[p.id] || {};
				c.installed.textContent = t.installed ? 'yes' : 'no';
				c.configured.textContent = t.configured ? 'yes' : 'no';
				c.managed.textContent = run.ready ? 'ready' : (run.state || '-');
				c.state.textContent = String(run.state || '-');
				if (!t.installed)
					pluginCell(verdictCells[p.id], 'No', false);
			});
			if (zapretRow) {
				zapretRow.installed.textContent = zapret2.installed ? 'yes' : 'no';
				zapretRow.configured.textContent = zapret2.configured ? 'yes' : 'no';
				zapretRow.managed.textContent = zapret2.service === 'running'
					? 'ready' : (zapret2.installed ? 'stopped' : '-');
				zapretRow.state.textContent = String(zapret2.service || '-');
			}
			if (warpRow) {
				var ws = warpStatus || {};
				warpRow.installed.textContent = (targets.masque && targets.masque.installed) ? 'yes' : 'no';
				warpRow.configured.textContent = (spec.masque && spec.masque.enabled) ? 'yes' : 'no';
				warpRow.managed.textContent = ws.state === 'up' ? 'ready'
					: (ws.state === 'error' ? 'error' : (ws.enabled ? 'stopped' : '-'));
				warpRow.state.textContent = String(ws.state || '-');
			}
		}

		function refreshPluginTable() {
			return Promise.all([
				L.resolveDefault(callStatus(), {}),
				L.resolveDefault(callTargets(), {}),
				L.resolveDefault(callSpecGet(), {}),
				L.resolveDefault(callPluginList(), {}),
				L.resolveDefault(callZapretStatus(), {}),
				L.resolveDefault(callWarpConfig(), {})
			]).then(function(res) {
				if (res[0])
					data.status = res[0];
				targets = (res[1] && res[1].available_targets) || {};
				stateTargets = targets;
				try { spec = JSON.parse((res[2] && res[2].text) || '{}'); } catch (e) { spec = {}; }
				statePlugins = (res[3] && res[3].plugins) || [];
				state = {};
				statePlugins.forEach(function(p) { state[p.name] = p; });
				if (res[4])
					zapret2 = res[4];
				if (res[5])
					warpStatus = res[5];
				updateTableRows();
				showWarp(warpStatus);
				showZapret(zapret2);
				refreshAwgState();
			}).catch(function() {});
		}

		var token = E('input', {
			'type': 'password', 'class': 'cbi-input-text',
			'placeholder': '***REDACTED*** (leave empty to keep)',
			'autocomplete': 'off', 'spellcheck': 'false'
		});
		var fptnName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': 'fptn' });
		var fptnSni = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'google.com' });
		var fptnBypass = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'obfuscation' }, 'obfuscation (рекомендуется)'),
			E('option', { 'value': 'sni' }, 'sni'),
			E('option', { 'value': 'sni-reality' }, 'sni-reality'),
			E('option', { 'value': 'sni-spoofing-yandex-26-4' }, 'yandex 26.4 (reality)'),
			E('option', { 'value': 'sni-spoofing-chrome-149' }, 'chrome 149 (reality)')
		]);
		fptnBypass.value = 'obfuscation';
		var currentFptn = (spec.outputs || {}).fptn;
		if (currentFptn && currentFptn.bypass_method)
			fptnBypass.value = currentFptn.bypass_method;

		var conf = E('textarea', {
			'class': 'cbi-input-textarea',
			'style': 'width:100%;height:14em;font-family:monospace',
			'spellcheck': 'false',
			'placeholder': '[Interface]\\nPrivateKey = ...\\n[Peer]\\nPublicKey = ...'
		});
		var awgView = E('pre', { 'class': 'hiawan-output', 'style': 'max-height:16em;overflow:auto;white-space:pre-wrap' }, '—');
		var awgName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': 'awg0' });
		var awgFile = E('input', { 'type': 'file', 'accept': '.conf,.txt', 'style': 'display:none' });
		var awgFileName = E('span', {}, 'no file selected');
		awgFile.addEventListener('change', function() {
			var f = awgFile.files && awgFile.files[0];
			awgFileName.textContent = f ? f.name : 'no file selected';
			if (!f)
				return;
			var reader = new FileReader();
			reader.onload = function() { conf.value = String(reader.result) };
			reader.readAsText(f);
		});

		var awgUpBtn = button('Up', awgUp);
		var awgDownBtn = button('Down', awgDown);
		awgDownBtn.className = 'cbi-button cbi-button-action hiawan-danger';

		var query = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': PROBE_DOMAIN });
		var verdictPane = E('div', { 'class': 'hiawan-verdict' }, '—');
		resultPane = E('pre', { 'class': 'hiawan-output' }, 'Ready');

		function fptnOutputs() {
			var outs = [];
			var outputs = spec.outputs || {};
			Object.keys(outputs).forEach(function(n) {
				if (outputs[n] && outputs[n].plugin === 'fptn')
					outs.push(n);
			});
			return outs.sort();
		}

		function fptnVerdict(res) {
			var outs = fptnOutputs();
			var configured = !!(targets.fptn && targets.fptn.configured);
			var run = state.fptn || {};
			var proc = run.state === 'running' && !!run.ready;
			var f = data.status.fptn || {};
			var tunnel = f.phase === 'running' && !!f.tun;
			// Без ответа explain (при открытии вкладки) маршрут ещё неизвестен:
			// null ≠ false, иначе поднятый туннель показывается как Not connected.
			var routed = res && res.target_out
				? (outs.length > 0 && outs.indexOf(res.target_out) >= 0 && res.route_id >= 1)
				: null;
			var phase = f.phase || '-';
			// Промежуточные фазы: туннель ещё устанавливается, это не ошибка.
			var starting = !tunnel && ['starting', 'connecting', 'waiting_socket'].indexOf(phase) >= 0;
			var v = { ok: false, starting: starting, label: starting ? 'Starting' : 'Not connected',
				reason: '', needBot: false,
				details: { configured: configured, process: proc, tunnel: tunnel, phase: phase, routed: routed } };
			if (!configured || outs.length === 0) {
				v.reason = 'нет токена — получите его у';
				v.needBot = true;
			} else if (!proc) {
				v.reason = 'плагин fptn не запущен (state: ' + (run.state || '-') + ')';
			} else if (starting) {
				v.reason = 'туннель устанавливается (phase: ' + phase + ')';
			} else if (!tunnel) {
				v.reason = 'туннель не установлен (phase: ' + phase + ')';
			} else if (routed === false) {
				v.reason = 'трафик пока идёт не через FPTN (output: ' +
					(res.target_out || '-') + ', route_id: ' + res.route_id +
					'). Настройте Host List: выберите FPTN для нужного списка';
			} else if (routed === null) {
				v.ok = true;
				v.label = 'Connected';
				v.reason = 'туннель установлен (phase: running); нажмите Check connection для проверки маршрута';
			} else {
				v.ok = true;
				v.label = 'Connected';
				v.reason = 'трафик идёт через FPTN: ' + res.target_out +
					' (route_id ' + res.route_id + ', table ' + res.table + ')';
			}
			return v;
		}

		function renderVerdict(v) {
			while (verdictPane.firstChild)
				verdictPane.removeChild(verdictPane.firstChild);
			verdictPane.appendChild(E('span', {
				'style': 'font-weight:bold;color:' + (v.ok ? '#080' : '#a60')
			}, v.label + ' — '));
			verdictPane.appendChild(E('span', {}, v.reason));
			if (v.needBot) {
				verdictPane.appendChild(E('span', {}, ' '));
				verdictPane.appendChild(botLink());
			}
			verdictPane.appendChild(E('br'));
			verdictPane.appendChild(E('span', {}, fmt(v.details)));
			pluginCell(verdictCells.fptn, v.ok ? 'Connected' : (v.starting ? 'Starting' : 'No'), v.ok);
		}

		function checkFptn() {
			var q = query.value.trim() || PROBE_DOMAIN;
			return callExplain(q).then(function(res) {
				if (!res || res.ok === false) {
					renderVerdict({ ok: false, label: 'Error', reason: fmt(res),
						needBot: false, details: {} });
					return;
				}
				showResult(res);
				renderVerdict(fptnVerdict(res));
			});
		}

		function reload() { return window.location.reload() }

		function saveFptn() {
			var name = fptnName.value.trim();
			if (!/^[a-zA-Z0-9_-]{1,32}$/.test(name)) {
				showResult({ error: 'invalid output name' });
				return;
			}
			var next = JSON.parse(JSON.stringify(spec));
			var outputs = next.outputs || (next.outputs = {});
			var out = Object.assign({}, outputs[name] || {});
			out.kind = 'plugin';
			out.plugin = 'fptn';
			var t = token.value.trim();
			if (t)
				out.access_token = t;
			else if (!out.access_token)
				throw new Error('access token required');
			if (fptnSni.value.trim())
				out.sni = fptnSni.value.trim();
			if (fptnBypass.value)
				out.bypass_method = fptnBypass.value;
			outputs[name] = out;
			var allow = allowList(next);
			if (allow.indexOf('fptn') === -1)
				allow.push('fptn');
			return callSpecSet(specText(next))
				.then(function(r) { showResult(r); return callApply() })
				.then(function(r) { showResult(r); token.value = ''; return reload() });
		}

		function fptnUp() {
			return callFptnUp().then(function(r) { showResult(r); return reload(); });
		}
		function fptnDown() {
			return callFptnDown().then(function(r) { showResult(r); return reload(); });
		}
		function deleteFptnToken() {
			var name = fptnName.value.trim();
			if (!name) {
				showResult({ error: 'output name required' });
				return;
			}
			if (!window.confirm('Delete access token and FPTN output ' + name + '?'))
				return;
			return callFptnTokenDelete(name).then(function(r) { showResult(r); return reload(); });
		}

		function setDnsd(enable) {
			var next = JSON.parse(JSON.stringify(spec));
			var allow = allowList(next);
			var outputs = next.outputs || (next.outputs = {});
			var i = allow.indexOf('dnsd');
			if (enable) {
				if (i === -1)
					allow.push('dnsd');
				if (!outputs.dnsd)
					outputs.dnsd = { kind: 'plugin', plugin: 'dnsd' };
				if (!next.dns)
					next.dns = { fakeip: '198.18.0.0/15', servers: [{ address: '1.1.1.1' }, { address: '8.8.8.8' }], cache: true };
			} else {
				if (i !== -1)
					allow.splice(i, 1);
				if (outputs.dnsd && outputs.dnsd.plugin === 'dnsd')
					delete outputs.dnsd;
			}
			return callSpecSet(specText(next))
				.then(function(r) { showResult(r); return callApply() })
				.then(reload);
		}

		function previewAwg() {
			return callAwgPreview(conf.value).then(showResult);
		}

		function awgOutputs() {
			return Object.keys(spec.outputs || {}).filter(function(n) {
				return spec.outputs[n] && spec.outputs[n].plugin === 'awg';
			});
		}

		function importAwg() {
			var name = awgName.value.trim();
			if (!/^[a-zA-Z0-9_-]{1,32}$/.test(name)) {
				showResult({ error: 'invalid interface name' });
				return;
			}
			return callAwgImport(name, conf.value, true).then(function(r) {
				// В спеке может быть только один awg-output. Если конфиг уже
				// импортирован под другим именем — предлагаем заменить его.
				var msg = (r && (r.message || (r.error && r.error.message))) || '';
				var old = awgOutputs().filter(function(n) { return n !== name; });
				if (!r || r.ok || !/уже существует|already exists/i.test(msg) || !old.length) {
					showResult(r);
					return r && r.ok ? reload() : undefined;
				}
				if (!window.confirm('AWG output already exists as ' + old[0] +
					'. Replace it with ' + name + '?'))
					return;
				var next = JSON.parse(JSON.stringify(spec));
				delete next.outputs[old[0]];
				return callSpecSet(specText(next)).then(function(res) {
					showResult(res);
					return callAwgImport(name, conf.value, true);
				}).then(function(res) {
					showResult(res);
					return res && res.ok ? reload() : undefined;
				});
			}).catch(function(e) { showResult({ error: String(e) }) });
		}

		function awgSection() {
			var outs = spec.outputs || {};
			var names = Object.keys(outs).filter(function(n) {
				return outs[n] && outs[n].plugin === 'awg';
			});
			return names.length ? { name: names[0], config: outs[names[0]] } : null;
		}

		function renderAwgView() {
			var found = awgSection();
			if (!found) {
				awgView.textContent = 'No AWG configuration';
				return;
			}
			var c = found.config;
			var lines = [
				'name: ' + found.name,
				'driver: ' + (c.driver || 'wireguard'),
				'private_key: ' + (c.private_key || '-'),
				'address: ' + ((c.address || []).join(', ') || '-'),
				'dns: ' + ((c.dns || []).join(', ') || '-'),
				'allowed_ips: ' + ((c.allowed_ips || []).join(', ') || '-'),
				'endpoint: ' + (c.endpoint || '-'),
				'persistent_keepalive: ' + (c.persistent_keepalive || '-'),
				'mtu: ' + (c.mtu || '-')
			];
			['jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4', 'h1', 'h2', 'h3', 'h4',
				'header_protection_key', 'content_padding_addition', 'rekey_after_time',
				'rekey_timeout', 'reject_after_time', 'keepalive_timeout',
				'max_handshake_attempts', 'random_trailers', 'disable_cookies'
			].forEach(function(k) {
				if (c[k] != null)
					lines.push(k + ': ' + c[k]);
			});
			['i1', 'i2', 'i3', 'i4', 'i5'].forEach(function(k) {
				if (c[k])
					lines.push(k + ': ' + String(c[k]).length + ' chars');
			});
			awgView.textContent = lines.join('\n');
		}

		function editAwg() {
			// Редактор получает конфиг с раскрытыми file:-секретами (ключи видны).
			// spec.set при Save перенесёт литерал обратно в файл 0600.
			return callAwgConfigEdit().then(function(res) {
				if (!res || res.ok === false || !res.config) {
					showResult({ error: (res && res.message) || 'нет конфигурации AWG' });
					return;
				}
				awgName.value = res.name;
				openJsonEditor('Edit JSON: ' + res.name,
					JSON.stringify(res.config, null, 2), deleteAwg, saveAwgEdit);
			}).catch(function(e) { showResult({ error: String(e) }) });
		}

		function saveAwgEdit(text) {
			var found = awgSection();
			if (!found) {
				showResult({ error: 'нет конфигурации AWG' });
				return;
			}
			var nextSection;
			try { nextSection = JSON.parse(text) } catch (e) {
				showResult({ error: 'invalid JSON: ' + e });
				return;
			}
			if (!nextSection || typeof nextSection !== 'object' || Array.isArray(nextSection)) {
				showResult({ error: 'output должен быть объектом' });
				return;
			}
			nextSection.plugin = 'awg';
			nextSection.kind = 'plugin';
			var next = JSON.parse(JSON.stringify(spec));
			next.outputs[found.name] = nextSection;
			return callSpecSet(specText(next)).then(function(r) {
				showResult(r);
				return r && r.ok !== false ? callApply() : undefined;
			}).then(function(r) {
				showResult(r);
				return r && r.ok !== false ? reload() : undefined;
			}).catch(function(e) { showResult({ error: String(e) }) });
		}

		function deleteAwg() {
			var found = awgSection();
			if (!found) {
				showResult({ error: 'нет конфигурации AWG' });
				return;
			}
			if (!window.confirm('Delete AWG configuration ' + found.name + '?'))
				return;
			return callAwgDelete(found.name).then(function(r) {
				showResult(r);
				return reload();
			}).catch(function(e) { showResult({ error: String(e) }) });
		}

		function awgUp() {
			return callAwgUp().then(function(r) {
				showResult(r);
				return refreshAwgState();
			}).catch(function(e) { showResult({ error: String(e) }) });
		}

		function awgDown() {
			if (!window.confirm('Stop the AWG tunnel?'))
				return;
			return callAwgDown().then(function(r) {
				showResult(r);
				return refreshAwgState();
			}).catch(function(e) { showResult({ error: String(e) }) });
		}

		function refreshAwgState() {
			return callAwgStatus().then(function(s) {
				var configured = !!(s && s.configured);
				var up = !!(s && s.up);
				if (awgUpBtn) awgUpBtn.disabled = up || !configured;
				if (awgDownBtn) awgDownBtn.disabled = !up;
				awgLine.textContent = 'AWG | ' + (configured ? 'configured' : 'not configured') +
					' | ' + (up ? 'connected' : 'down') + ' | iface: ' + ((s && s.iface) || '-');
				// AWG — one-shot конфигуратор, не резидентный плагин: в
				// plugins.list его нет, поэтому заполняем Managed/State из
				// реального состояния интерфейса, а не оставляем прочерки.
				if (managedCells.awg) managedCells.awg.textContent = configured ? 'one-shot' : '-';
				if (stateCells.awg) stateCells.awg.textContent = configured ? (up ? 'connected' : 'down') : '-';
				pluginCell(verdictCells.awg, configured ? (up ? 'Connected' : 'Route only') : 'No', up);
				renderAwgView();
			}).catch(function(e) {
				awgLine.textContent = 'AWG | status error: ' + e;
				renderAwgView();
			});
		}

		function showZapret(res) {
			if (zapretRow) {
				zapretRow.installed.textContent = res.installed ? 'yes' : 'no';
				zapretRow.configured.textContent = res.configured ? 'yes' : 'no';
				zapretRow.managed.textContent = res.service === 'running'
					? 'ready' : (res.installed ? 'stopped' : '-');
				zapretRow.state.textContent = String(res.service || '-');
			}
			var line;
			if (res.busy) {
				zapretPane.classList.add('hiawan-busy-pane');
				line = 'Zapret2 | ' + (res.operation === 'remove' ? 'removing' : 'installing') + '...';
				setZapretProgress(true, res.operation);
				zapretLogBox.textContent = (res.log_tail || res.message ||
					(res.operation || 'Operation') + ' in progress...');
			} else {
				zapretPane.classList.remove('hiawan-busy-pane');
				var parts = [ 'Zapret2' ];
				parts.push(res.installed ? 'installed' : 'not installed');
				parts.push(res.configured ? 'configured' : 'not configured');
				parts.push('state=' + (res.service || 'not running'));
				if (res.version)
					parts.push('version=' + res.version);
				if (!res.ok && res.message)
					parts.push(res.message);
				line = parts.join(' | ');
				setZapretProgress(false);
			}
			zapretPane.textContent = line;
			var tail = res.log_tail || res.message || '';
			zapretLogBox.textContent = tail;
			if (tail)
				zapretPane.title = tail;
			else
				zapretPane.removeAttribute('title');
			var finished = res.finished_ms || 0;
			if (!res.busy && finished > 0 && finished !== zapretLastFinished) {
				zapretLastFinished = finished;
				setZapretLog(true);
			}
		}

		function pollZapret() {
			return callZapretStatus().then(function(res) {
				showZapret(res);
				if (res.busy)
					setTimeout(pollZapret, 2000);
			}).catch(function(e) {
				zapretPane.textContent = 'Zapret2 | status error: ' + e;
				setTimeout(pollZapret, 3000);
			});
		}

		function installZapret() {
			if (!window.confirm('Install Zapret2 from the official repository?'))
				return;
			setZapretProgress(true, 'install');
			setZapretLog(true);
			zapretLogBox.textContent = 'Starting installation...';
			return callZapretInstall().then(function(res) {
				showResult(res);
				if (res && res.ok === false)
					setZapretProgress(false);
				return pollZapret();
			}).catch(function(e) {
				setZapretProgress(false);
				zapretPane.textContent = 'Zapret2 | install error: ' + e;
				showResult({ error: String(e) });
				setTimeout(pollZapret, 3000);
			});
		}

		function removeZapret() {
			if (!window.confirm('Remove Zapret2 and its LuCI app?'))
				return;
			setZapretProgress(true, 'remove');
			setZapretLog(true);
			zapretLogBox.textContent = 'Removing Zapret2...';
			return callZapretRemove().then(function(res) {
				showResult(res);
				if (res && res.ok === false)
					setZapretProgress(false);
				return pollZapret();
			}).catch(function(e) {
				setZapretProgress(false);
				zapretPane.textContent = 'Zapret2 | remove error: ' + e;
				showResult({ error: String(e) });
				setTimeout(pollZapret, 3000);
			});
		}

		function verify() {
			return callExplain(query.value.trim()).then(showResult);
		}

		function routeTest() {
			var q = query.value.trim() || PROBE_DOMAIN;
			resultPane.textContent = 'Testing ' + q + '...';
			return callRouteTest(q).then(function(res) {
				var lines = [];
				if (res && res.error) lines.push('error: ' + res.error);
				lines.push('query: ' + q);
				lines.push('address: ' + (res.address || '-'));
				lines.push('route: ' + (res.route || '-'));
				lines.push('device: ' + (res.device || '-') + ' | table: ' + (res.table || '-') +
					' | route_id: ' + (res.route_id == null ? '-' : res.route_id) +
					' | output: ' + (res.output || '-'));
				lines.push('ping: ' + (res.ping && res.ping.received != null ? res.ping.received : '-') +
					'/3 received, rtt ' + (res.ping && res.ping.rtt_ms != null ? res.ping.rtt_ms : '-') + ' ms');
				lines.push('availability: HTTP ' + (res.availability && res.availability.http != null ? res.availability.http : '-') +
					' in ' + (res.availability && res.availability.ms != null ? res.availability.ms : '-') + ' ms');
				resultPane.textContent = lines.join('\n');
			}).catch(function(e) { resultPane.textContent = 'Test error: ' + e });
		}

		var fptnLine = E('div', { 'class': 'hiawan-output hiawan-card' }, pluginLine('fptn', 'FPTN', (data.status.fptn || {}).phase));
		var fptnUpBtn = button('Up', fptnUp);
		var fptnDownBtn = button('Down', fptnDown);
		fptnDownBtn.className = 'cbi-button cbi-button-action hiawan-danger';
		// Up неактивна при поднятом туннеле, Down — когда туннеля нет.
		var fptnTunnel = (data.status || {}).fptn || {};
		var fptnIsUp = fptnTunnel.phase === 'running' && !!fptnTunnel.tun;
		fptnUpBtn.disabled = fptnIsUp;
		fptnDownBtn.disabled = !fptnIsUp;
		var fptnTokenBtn = button('Delete token', deleteFptnToken);
		fptnTokenBtn.className = 'cbi-button cbi-button-action hiawan-danger';
		var awgLine = E('div', { 'class': 'hiawan-output hiawan-card' }, pluginLine('awg', 'AWG'));
		var dnsdLine = E('div', { 'class': 'hiawan-output hiawan-card' }, pluginLine('dnsd', 'dnsd'));
		var dnsEnableBtn = button('Enable', function() { return setDnsd(true); });
		var dnsDisableBtn = button('Disable', function() { return setDnsd(false); });
		dnsDisableBtn.className = 'cbi-button cbi-button-action hiawan-danger';
		function refreshDnsdButtons() {
			var run = (statePlugins || []).find(function(p) { return p.name === 'dnsd' });
			var running = !!(run && run.state === 'running');
			dnsEnableBtn.disabled = running;
			dnsDisableBtn.disabled = !running;
		}
		var zapretPane = E('div', { 'class': 'hiawan-output hiawan-card' }, 'Zapret2 | loading...');
		var zapretProgressLabel = E('span', {}, '');
		var zapretProgress = E('div', { 'class': 'hiawan-progress' }, [
			E('div', { 'class': 'hiawan-progress-label' }, [
				E('span', { 'class': 'hiawan-spinner' }), zapretProgressLabel
			]),
			E('div', { 'class': 'hiawan-progress-track' }, [
				E('div', { 'class': 'hiawan-progress-fill' })
			])
		]);
		function setZapretProgress(active, op) {
			if (active) {
				zapretProgressLabel.textContent = op === 'remove' ? 'Removing Zapret2…' : 'Installing Zapret2…';
				zapretProgress.className = 'hiawan-progress hiawan-progress-active';
				zapretInstallBtn.disabled = true;
				zapretRemoveBtn.disabled = true;
			} else {
				zapretProgress.className = 'hiawan-progress';
				zapretInstallBtn.disabled = false;
				zapretRemoveBtn.disabled = false;
			}
		}
		var zapretLogBox = E('pre', {
			'class': 'hiawan-output',
			'style': 'display:none;max-height:36em;overflow:auto;white-space:pre-wrap;margin-top:0.5em'
		}, '');
		var zapretLogOpen = false;
		var zapretLastFinished = 0;
		function setZapretLog(open) {
			zapretLogOpen = !!open;
			zapretLogBox.style.display = zapretLogOpen ? '' : 'none';
			zapretLogBtn.textContent = zapretLogOpen ? 'Hide log' : 'Show log';
		}
		var zapretLogBtn = button('Show log', function() { setZapretLog(!zapretLogOpen); });
		var zapretInstallBtn = button('Install Zapret2', installZapret);
		var zapretRemoveBtn = button('Remove Zapret2', removeZapret);
		zapretRemoveBtn.className = 'cbi-button cbi-button-action hiawan-danger';
		var fptnPkg = makePkgUi({
			label: 'FPTN',
			installed: !!(targets.fptn && targets.fptn.installed),
			status: callFptnPkgStatus,
			install: callFptnInstall,
			remove: callFptnRemove,
			installConfirm: 'Install FPTN plugin from the official Hiawan release?',
			removeConfirm: 'Remove FPTN plugin from the router?',
			onInstalled: function(installed) {
				if (targets) {
					if (targets.fptn)
						targets.fptn.installed = installed;
					else
						targets.fptn = { installed: installed, configured: false };
				}
				if (pluginTabs)
					pluginTabs.setVisible('FPTN', installed);
				updateTableRows();
				refreshPluginTable();
			}
		});
		var warpPkg = makePkgUi({
			label: 'WARP',
			installed: !!(targets.masque && targets.masque.installed),
			status: callWarpPkgStatus,
			install: callWarpInstall,
			remove: callWarpRemove,
			installConfirm: 'Install WARP support (MASQUE + WireGuard) from the official Hiawan release?',
			removeConfirm: 'Remove WARP support (hiawan-masque) from the router?',
			onInstalled: function(installed) {
				if (targets)
					targets.masque = { installed: installed };
				if (pluginTabs)
					pluginTabs.setVisible('WARP', installed);
				updateTableRows();
				refreshPluginTable();
			}
		});
		var awgPkg = makePkgUi({
			label: 'WireGuard / AmneziaWG',
			installed: !!(targets.awg && targets.awg.installed),
			status: callAwgPkgStatus,
			install: callAwgInstall,
			remove: callAwgRemove,
			installConfirm: 'Install WireGuard / AmneziaWG plugin from the official Hiawan release?',
			removeConfirm: 'Remove WireGuard / AmneziaWG plugin from the router?',
			onInstalled: function(installed) {
				if (targets) {
					if (targets.awg)
						targets.awg.installed = installed;
					else
						targets.awg = { installed: installed, configured: false };
				}
				if (pluginTabs)
					pluginTabs.setVisible('WireGuard / AmneziaWG', installed);
				updateTableRows();
				refreshPluginTable();
			}
		});

		var warpLine = E('div', { 'class': 'hiawan-output hiawan-card' }, '');
		var warpView = E('pre', { 'class': 'hiawan-output',
			'style': 'max-height:16em;overflow:auto;white-space:pre-wrap' }, '—');
		var warpConfig = E('input', {
			'type': 'text', 'class': 'cbi-input-text',
			'value': (spec.masque && spec.masque.config) || warpStatus.config || '/etc/hiawan/warp-masque.json'
		});
		function showWarp(w) {
			var parts = ['WARP'];
			parts.push(w.enabled ? 'enabled' : 'disabled');
			parts.push('state=' + (w.state || 'down'));
			if (w.transport) parts.push('transport=' + w.transport);
			if (w.error) parts.push('error=' + w.error);
			warpLine.textContent = parts.join(' | ');
			pluginCell(verdictCells.warp, w.state === 'up' ? 'Connected' : 'No', w.state === 'up');
			if (verdictCells.warp)
				verdictCells.warp.title = w.error || '';
			if (warpUpBtn)
				warpUpBtn.disabled = w.state === 'up';
			if (warpDownBtn)
				warpDownBtn.disabled = w.state !== 'up';
		}
		function renderWarpView() {
			return callWarpConfig().then(function(res) {
				if (!res) { warpView.textContent = 'No WARP configuration'; return }
				var lines = [
					'config: ' + (res.config_path || '-'),
					'enabled: ' + (res.enabled ? 'yes' : 'no'),
					'state: ' + (res.state || 'down'),
					'transport: ' + (res.transport || '-')
				];
				if (res.error) lines.push('error: ' + res.error);
				var p = res.profile || {};
				Object.keys(p).sort().forEach(function(k) {
					lines.push(k + ': ' + (typeof p[k] === 'object'
						? JSON.stringify(p[k]) : String(p[k])));
				});
				warpView.textContent = lines.join('\n');
			}).catch(function(e) { warpView.textContent = 'WARP config error: ' + e });
		}

		function editWarp() {
			// Для редактирования показываем реальные ключи и токены;
			// окно Current configuration остаётся с замаскированными секретами.
			// Если профиля ещё нет — открываем пустой объект, чтобы можно было
			// добавить WARP WireGuard JSON и сразу поднять туннель.
			return callWarpConfigEdit().then(function(res) {
				var has = !!(res && res.configured);
				var profile = (has && res.profile && typeof res.profile === 'object') ? res.profile : {};
				openJsonEditor((has ? 'Edit JSON: ' : 'Add JSON: ') + ((res && res.config_path) || 'WARP'),
					JSON.stringify(profile, null, 2), has ? warpDeleteProfile : null, saveWarpEdit);
			}).catch(function(e) { showResult({ error: String(e) }) });
		}
		function saveWarpEdit(text) {
			return callWarpConfigSave(text).then(function(r) {
				showResult(r);
				return r && r.ok !== false ? callApply() : undefined;
			}).then(function(r) {
				showResult(r);
				return r && r.ok !== false ? reload() : undefined;
			}).catch(function(e) { showResult({ error: String(e) }) });
		}

		function saveWarp() {
			var next = JSON.parse(JSON.stringify(spec));
			var cfg = warpConfig.value.trim() || '/etc/hiawan/warp-masque.json';
			next.masque = { enabled: true, config: cfg };
			return callSpecSet(specText(next))
				.then(function(r) { showResult(r); return callApply() })
				.then(function(r) { showResult(r); return reload(); });
		}
		function warpUp() { return callTunnelUp().then(function(r) { showResult(r); return reload(); }); }
		function warpDown() { return callTunnelDown().then(function(r) { showResult(r); return reload(); }); }
		var warpProfileRetries = 0;
		function pollWarpProfile() {
			return callWarpProfileStatus().then(function(res) {
				warpProfileRetries = 0;
				if (res && res.busy) {
					setWarpProfileProgress(true);
					return new Promise(function(resolve) { setTimeout(resolve, 1500); })
						.then(pollWarpProfile);
				}
				setWarpProfileProgress(false);
				return res;
			}).catch(function(e) {
				if (warpProfileRetries < 3) {
					warpProfileRetries++;
					return new Promise(function(resolve) { setTimeout(resolve, 1500); })
						.then(pollWarpProfile);
				}
				setWarpProfileProgress(false);
				return { ok: false, message: 'status error: ' + e };
			});
		}
		function finishWarpProfile(res) {
			setWarpProfileProgress(false);
			if (!res)
				return;
			showResult({ ok: !!res.ok, message: res.message || '', warning: res.warning || '' });
			if (res.ok) {
				if (res.warning) {
					try { window.localStorage.setItem('hiawan-warp-warning', res.warning); } catch (e) {}
					warpWarn.textContent = res.warning;
					warpWarn.style.display = 'block';
				}
				return reload();
			}
			warpWarn.textContent = res.message || 'WARP profile creation failed';
			warpWarn.style.display = 'block';
		}
		function warpCreateProfile() {
			try { window.localStorage.removeItem('hiawan-warp-warning'); } catch (e) {}
			warpWarn.style.display = 'none';
			setWarpProfileProgress(true);
			return callWarpProfile().then(function(r) {
				showResult(r);
				if (!r || r.ok === false) {
					setWarpProfileProgress(false);
					return;
				}
				return pollWarpProfile().then(finishWarpProfile);
			}).catch(function(e) {
				setWarpProfileProgress(false);
				showResult({ error: String(e) });
			});
		}
		function warpDeleteProfile() {
			return callWarpProfileDelete().then(function(r) { showResult(r); return callApply(); })
				.then(function(r) { showResult(r); return reload(); });
		}
		var warpUpBtn = button('Up', warpUp);
		var warpDownBtn = button('Down', warpDown);
		warpDownBtn.className = 'cbi-button cbi-button-action hiawan-danger';
		warpDownBtn.disabled = true;
		var warpWarn = E('div', { 'class': 'hiawan-warp-warning' });
		try {
			var savedWarpWarning = window.localStorage.getItem('hiawan-warp-warning');
			if (savedWarpWarning) {
				warpWarn.textContent = savedWarpWarning;
				warpWarn.style.display = 'block';
			}
		} catch (e) {}
		var warpCreateBtn = button('Create WARP profile', warpCreateProfile);
		var warpProfileLabel = E('span', {}, 'Creating WARP profile…');
		var warpProfileProgress = E('div', { 'class': 'hiawan-progress' }, [
			E('div', { 'class': 'hiawan-progress-label' }, [
				E('span', { 'class': 'hiawan-spinner' }), warpProfileLabel
			]),
			E('div', { 'class': 'hiawan-progress-track' }, [
				E('div', { 'class': 'hiawan-progress-fill' })
			])
		]);
		function setWarpProfileProgress(active) {
			warpProfileProgress.className = active
				? 'hiawan-progress hiawan-progress-active'
				: 'hiawan-progress';
			if (warpCreateBtn)
				warpCreateBtn.disabled = !!active;
		}

		// Вкладки в стиле LuCI/cbi-tabmenu (как в luci-app-zapret2).
		function makeTabs(items) {
			var menu = E('ul', { 'class': 'cbi-tabmenu' });
			var container = E('div', { 'class': 'cbi-tabcontainer' });
			var tabs = [];
			var active = 0;
			var savedTab = 0;
			try { savedTab = parseInt(window.localStorage.getItem('hiawan-plugin-tab-47') || '0', 10) || 0 } catch (e) {}
			if (savedTab < 0 || savedTab >= items.length) savedTab = 0;

			function activate(idx) {
				if (idx < 0 || idx >= tabs.length || tabs[idx].hidden)
					return;
				active = idx;
				try { window.localStorage.setItem('hiawan-plugin-tab-47', String(idx)) } catch (e) {}
				tabs.forEach(function(t, j) {
					t.li.className = j === active ? 'cbi-tab' : 'cbi-tab-disabled';
					t.pane.style.display = (j === active && !t.hidden) ? '' : 'none';
				});
			}

			items.forEach(function(it, idx) {
				var id = 'hiawan-plugin-tab-' + idx;
				var link = E('a', { 'href': '#' }, it.label);
				var li = E('li', {
					'class': 'cbi-tab-disabled',
					'data-tab': id
				}, link);
				var pane = E('div', {
					'class': 'cbi-tabcontainer-content',
					'data-tab-content': id,
					'style': 'display:none'
				}, it.content);
				link.addEventListener('click', function(ev) {
					ev.preventDefault();
					activate(idx);
				});
				tabs.push({ li: li, pane: pane, hidden: false });
				menu.appendChild(li);
				container.appendChild(pane);
			});
			activate(savedTab);

			return {
				el: E('div', {}, [menu, container]),
				setVisible: function(label, visible) {
					var idx = -1;
					for (var i = 0; i < tabs.length; i++) {
						if (items[i].label === label) { idx = i; break; }
					}
					if (idx < 0)
						return;
					var wasActive = active === idx;
					tabs[idx].hidden = !visible;
					tabs[idx].li.style.display = visible ? '' : 'none';
					if (!visible) {
						tabs[idx].pane.style.display = 'none';
						if (wasActive) {
							var next = -1;
							for (var j = 0; j < tabs.length; j++) {
								if (!tabs[j].hidden) { next = j; break; }
							}
							if (next >= 0)
								activate(next);
						}
					} else if (tabs[active].hidden) {
						activate(idx);
					} else {
						tabs[idx].pane.style.display = active === idx ? '' : 'none';
					}
				}
			};
		}

		function dnsServers(spec) {
			if (!spec.dns || !Array.isArray(spec.dns.servers))
				spec.dns = Object.assign({ fakeip: '198.18.0.0/15', cache: true, servers: [] }, spec.dns || {});
			return spec.dns.servers;
		}

		function detectDnsProto(addr) {
			var a = String(addr || '').trim().toLowerCase();
			if (a.startsWith('tls://') || a.startsWith('dot://')) return 'dot';
			if (a.startsWith('https://') || a.startsWith('doh://')) return 'doh';
			if (a.startsWith('udp://')) return 'udp';
			return 'udp';
		}

		var dnsEditIdx = -1;
		var dnsTestingIdx = -1;
		var dnsRowButtons = [];
		function updateDnsButtons() {
			dnsRowButtons.forEach(function(btns, i) {
				btns.forEach(function(b) { b.disabled = dnsEditIdx >= 0 || dnsTestingIdx === i; });
			});
			if (dnsAddBtn) dnsAddBtn.disabled = dnsTestingIdx >= 0;
			if (dnsSaveBtn) dnsSaveBtn.disabled = dnsEditIdx >= 0 || dnsTestingIdx >= 0;
		}
		function setDnsEdit(idx) {
			dnsEditIdx = idx;
			var servers = dnsServers(spec);
			if (idx >= 0 && servers[idx]) {
				dnsAddrInput.value = servers[idx].address || '';
				dnsAddBtn.textContent = 'Update server';
				dnsCancelBtn.style.display = '';
			} else {
				dnsAddrInput.value = '';
				dnsAddBtn.textContent = 'Add server';
				dnsCancelBtn.style.display = 'none';
			}
			updateDnsButtons();
		}

		var dnsPingCells = [];
		function testDnsServer(idx, addr) {
			if (dnsEditIdx >= 0 || dnsTestingIdx >= 0)
				return Promise.resolve();
			var cell = dnsPingCells[idx];
			if (cell) { cell.textContent = 'testing...'; cell.style.color = '#a60'; }
			dnsTestingIdx = idx;
			updateDnsButtons();
			return callDnsTest(addr, idx).then(function(res) {
				if (!cell) return;
				if (res && res.ok) {
					cell.textContent = res.rtt_ms + ' ms';
					cell.style.color = '#080';
				} else {
					cell.textContent = (res && res.error) ? res.error : 'failed';
					cell.style.color = '#b00';
				}
			}).catch(function(e) {
				if (cell) { cell.textContent = 'error: ' + e; cell.style.color = '#b00'; }
			}).then(function() {
				dnsTestingIdx = -1;
				updateDnsButtons();
			});
		}

		function renderDnsServers() {
			dnsServerBody.innerHTML = '';
			dnsPingCells = [];
			dnsRowButtons = [];
			var servers = dnsServers(spec);
			if (!servers.length) {
				dnsServerBody.appendChild(E('tr', {}, [E('td', { 'colspan': '5' }, 'No DNS servers configured')]));
				return;
			}
			servers.forEach(function(srv, idx) {
				var addr = srv.address || '';
				var proto = srv.protocol || detectDnsProto(addr);
				var active = idx === 0;
				var pingCell = E('td', {}, '—');
				dnsPingCells[idx] = pingCell;
				var btnUse = button('Use', function() { setActiveDnsServer(idx); });
				var btnTest = button('Test', function() { return testDnsServer(idx, addr); });
				var btnEdit = button('Edit', function() { setDnsEdit(idx); });
				var btnDelete = button('Delete', function() { deleteDnsServer(idx); });
				dnsRowButtons[idx] = [ btnUse, btnTest, btnEdit, btnDelete ];
				var row = E('tr', { 'style': active ? 'font-weight:bold' : '' }, [
					E('td', {}, active ? 'active' : ''),
					E('td', { 'class': 'hiawan-left' }, addr),
					E('td', {}, proto),
					pingCell,
					E('td', {}, [ btnUse, ' ', btnTest, ' ', btnEdit, ' ', btnDelete ])
				]);
				dnsServerBody.appendChild(row);
			});
			updateDnsButtons();
		}

		function saveDnsServers() {
			var next = JSON.parse(JSON.stringify(spec));
			var servers = dnsServers(next);
			if (!servers.length) {
				showResult({ error: 'at least one DNS server is required' });
				return;
			}
			servers.forEach(function(s) { s.protocol = detectDnsProto(s.address); if (s.protocol === 'udp') delete s.protocol; });
			next.dns.servers = servers;
			return callSpecSet(specText(next))
				.then(function(r) { showResult(r); return callApply(); })
				.then(function(r) { showResult(r); return reload(); });
		}

		function addDnsServer() {
			var addr = dnsAddrInput.value.trim();
			if (!addr) { showResult({ error: 'DNS server address required' }); return; }
			var proto = detectDnsProto(addr);
			var next = JSON.parse(JSON.stringify(spec));
			var servers = dnsServers(next);
			var entry = { address: addr };
			if (proto !== 'udp') entry.protocol = proto;
			if (dnsEditIdx >= 0 && dnsEditIdx < servers.length)
				servers[dnsEditIdx] = entry;
			else
				servers.push(entry);
			spec = next;
			setDnsEdit(-1);
			renderDnsServers();
		}

		function deleteDnsServer(idx) {
			var next = JSON.parse(JSON.stringify(spec));
			var servers = dnsServers(next);
			servers.splice(idx, 1);
			spec = next;
			if (dnsEditIdx === idx) setDnsEdit(-1);
			else if (dnsEditIdx > idx) dnsEditIdx -= 1;
			renderDnsServers();
		}

		function setActiveDnsServer(idx) {
			var next = JSON.parse(JSON.stringify(spec));
			var servers = dnsServers(next);
			if (idx < 0 || idx >= servers.length) return;
			var sel = servers.splice(idx, 1)[0];
			servers.unshift(sel);
			spec = next;
			if (dnsEditIdx === idx) dnsEditIdx = 0;
			else if (dnsEditIdx >= 0 && dnsEditIdx < idx) dnsEditIdx += 1;
			renderDnsServers();
		}

		var dnsAddrInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '1.1.1.1 or tls://1.1.1.1#cloudflare-dns.com' });
		var dnsAddBtn = button('Add server', addDnsServer);
		var dnsCancelBtn = button('Cancel', function() { setDnsEdit(-1); });
		var dnsSaveBtn = button('Save & Apply', saveDnsServers);
		dnsCancelBtn.style.display = 'none';
		var dnsServerBody = E('tbody', {});
		var dnsServerTable = E('table', { 'class': 'cbi-section-table hiawan-route-table', 'style': 'width:100%' }, [
			E('thead', {}, [E('tr', {}, [E('th', {}, 'Active'), E('th', {}, 'Address'), E('th', {}, 'Protocol'), E('th', {}, 'Ping'), E('th', {}, 'Actions')])]),
			dnsServerBody
		]);

		var logBox = E('pre', { 'class': 'hiawan-output', 'style': 'max-height:48em;overflow:auto;white-space:pre-wrap' }, '');
		var logFilter = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'errors' }, 'Errors only (WARN/ERROR)'),
			E('option', { 'value': 'all' }, 'All logs')
		]);
		var allLogs = [];
		function renderLogs(logs) {
			if (logs)
				allLogs = logs.slice();
			var errorsOnly = logFilter.value !== 'all';
			var items = allLogs.filter(function(l) {
				return !errorsOnly || l.level === 'WARN' || l.level === 'ERROR';
			}).reverse();
			if (!items.length) {
				logBox.textContent = errorsOnly ? 'No errors' : 'No logs';
				return;
			}
			logBox.textContent = items.map(function(l) {
				var ts = l.ts_ms ? new Date(l.ts_ms).toISOString() : '';
				return '[' + (l.level || 'INFO') + '] ' + ts + ' ' + (l.message || '');
			}).join('\n');
		}
		logFilter.addEventListener('change', function() { renderLogs(); });
		function refreshLogs() {
			return callLogs().then(function(r) { renderLogs((r && r.entries) || []); }).catch(function(e) { logBox.textContent = 'Log error: ' + e; });
		}
		function saveLogs() {
			return callLogsSave().then(function(r) {
				showResult(r);
				if (r && r.path)
					logBox.textContent = 'Saved: ' + r.path + ' (' + (r.bytes || 0) + ' bytes)';
			}).catch(function(e) { logBox.textContent = 'Save error: ' + e });
		}
		function clearLogs() {
			if (!window.confirm('Delete all in-memory logs? Saved files are not affected.'))
				return;
			return callLogsClear().then(function(r) {
				showResult(r);
				allLogs = [];
				renderLogs([]);
			}).catch(function(e) { logBox.textContent = 'Clear error: ' + e });
		}
		renderLogs(data.logs || []);

		var pluginTabs = makeTabs([
			{ label: 'On/Off', content: [
				zapretPane,
				E('div', { 'style': 'margin-top:0.6em' }, [
					zapretInstallBtn, ' ', zapretRemoveBtn
				]),
				zapretProgress,
				E('hr', { 'class': 'hiawan-sep' }),
				fptnPkg.pane,
				E('div', { 'style': 'margin-top:0.6em' }, [
					fptnPkg.installBtn, ' ', fptnPkg.removeBtn
				]),
				fptnPkg.progress,
				E('hr', { 'class': 'hiawan-sep' }),
				warpPkg.pane,
				E('div', { 'style': 'margin-top:0.6em' }, [
					warpPkg.installBtn, ' ', warpPkg.removeBtn
				]),
				warpPkg.progress,
				E('hr', { 'class': 'hiawan-sep' }),
				awgPkg.pane,
				E('div', { 'style': 'margin-top:0.6em' }, [
					awgPkg.installBtn, ' ', awgPkg.removeBtn
				]),
				awgPkg.progress,
				E('div', { 'class': 'cbi-value-description' }, 'Установка и удаление Zapret2, FPTN, WARP и WireGuard / AmneziaWG. Анимация прогресса отображается здесь; лог Zapret2 — во вкладке Log Zapret2.')
			] },
			{ label: 'DNS daemon', content: [
				dnsdLine, E('br'),
				dnsEnableBtn, ' ', dnsDisableBtn,
				E('h4', { 'style': 'margin-top:1em' }, 'DNS servers'),
				dnsServerTable,
				E('div', { 'style': 'margin-top:0.5em' }, [
					'Address: ', dnsAddrInput, ' ', dnsAddBtn, ' ', dnsCancelBtn, ' ', dnsSaveBtn
				]),
				E('div', { 'class': 'cbi-value-description' }, 'Активный сервер — первый в списке. Протокол определяется автоматически по адресу. "Use" переключает активный сервер (нужен Save & Apply).')
			] },
			{ label: 'FPTN', content: [
				fptnLine, E('br'),
				'Output: ', fptnName, ' Access token: ', token, ' SNI: ', fptnSni,
				E('br'), 'Bypass: ', fptnBypass, E('br'), 'Получить токен: ', botLink(),
				E('br'), button('Save & Apply', saveFptn), button('Check connection', checkFptn),
				E('br'), fptnUpBtn, ' ', fptnDownBtn, ' ', fptnTokenBtn,
				verdictPane
			] },
			{ label: 'WireGuard / AmneziaWG', content: [
				awgLine, E('br'), awgUpBtn, ' ', awgDownBtn,
				E('h4', { 'style': 'margin-top:0.6em' }, 'Current configuration'),
				awgView, E('br'),
				button('Edit JSON', editAwg), E('br'),
				E('h4', { 'style': 'margin-top:0.6em' }, 'Import configuration'),
				'Output: ', awgName, ' ', button('Choose file', function() { awgFile.click() }),
				awgFileName, awgFile, E('br'), conf,
				E('br'), button('Preview', previewAwg), button('Import & Apply', importAwg)
			] },
			{ label: 'WARP', content: [
				warpLine, E('br'), warpUpBtn, ' ', warpDownBtn,
				E('h4', { 'style': 'margin-top:0.6em' }, 'Current configuration'),
				warpView, E('br'),
				button('Edit JSON', editWarp), E('br'),
				'Config path: ', warpConfig,
				E('br'), button('Save & Apply', saveWarp),
				E('br'), warpCreateBtn,
				warpProfileProgress,
				E('br'), warpWarn
			] },
			{ label: 'Log Zapret2', content: [
				zapretLogBtn,
				zapretLogBox
			] },
			{ label: 'Log', content: [
				'Filter: ', logFilter, ' ', button('Refresh', refreshLogs), ' ',
				button('Save to file', saveLogs), ' ', button('Delete logs', clearLogs),
				logBox
			] }
		]);

		var root = E('div', {}, [
			busyBanner,
			E('style', {}, '.hiawan-card{display:inline-block;margin:0.35em 0;padding:0.55em 0.8em;border:1px solid #d4d4d4;border-radius:6px;background:#f9f9f9;font-size:0.95em}.cbi-modal{width:90%;max-width:600px}.cbi-modal textarea.cbi-input-textarea{width:100%;font-family:monospace}.hiawan-sep{border:none;border-top:1px solid #d4d4d4;margin:0.9em 0 0.6em}.hiawan-zapret-warning{display:none;margin:0.6em 0;padding:0.6em 0.8em;border:1px solid #c00;border-radius:6px;background:#fff1f1;color:#a00;font-size:0.95em}.hiawan-zapret-badge{color:#a00;font-weight:bold;white-space:nowrap}.hiawan-drag{display:inline-block;min-width:1.6em;text-align:center;cursor:grab;white-space:nowrap;padding:0.15em 0.35em;border:1px solid #ccc;border-radius:3px;background:#f9f9f9;user-select:none;font-weight:bold}.hiawan-drag-off{display:none}.hiawan-drag-active{color:#0066cc;background:#eaf4ff;border-color:#0066cc;cursor:grabbing}.hiawan-danger{color:#c00;border-color:#c00}.hiawan-route-row{cursor:default}.hiawan-route-table{border-collapse:collapse}.hiawan-route-table th,.hiawan-route-table td{border:1px solid #ccc;padding:0.35em 0.5em;vertical-align:middle;text-align:center}.hiawan-left{text-align:left}.hiawan-route-table th{background:#f5f5f5;font-weight:bold}.hiawan-route-table .hiawan-drop-target{outline:2px solid #0066cc;background:#eaf4ff}.cbi-button.hiawan-edit{background:#0066cc;color:#fff;border-color:#0066cc}.cbi-button.hiawan-copy{background:#eef3ff;border-color:#8899cc}.cbi-button.hiawan-delete{background:#fff1f1;border-color:#c00;color:#a00}.hiawan-warp-warning{display:none;margin:0.6em 0;padding:0.6em 0.8em;border:1px solid #c00;border-radius:6px;background:#fff1f1;color:#a00;font-size:0.95em}@keyframes hiawan-spin{to{transform:rotate(360deg)}}.hiawan-spinner{display:inline-block;width:1.1em;height:1.1em;border:2px solid #bcd8ff;border-top-color:#0066cc;border-radius:50%;animation:hiawan-spin 0.7s linear infinite;vertical-align:middle}.hiawan-busy-pane{display:flex;align-items:center;gap:0.5em}.hiawan-busy-banner{position:fixed;top:0.6em;right:0.6em;z-index:2000;display:none;align-items:center;gap:0.5em;padding:0.45em 0.9em;border:1px solid #0066cc;border-radius:6px;background:#eaf4ff;color:#004488;box-shadow:0 2px 8px rgba(0,0,0,.15);font-size:0.95em}.hiawan-busy .cbi-button,.hiawan-busy .cbi-tabmenu a{opacity:.6;pointer-events:none}.hiawan-progress{display:none;margin:0.7em 0;padding:0.6em 0.8em;border:1px solid #bcd8ff;border-radius:6px;background:#f4f9ff}.hiawan-progress.hiawan-progress-active{display:block}.hiawan-progress-label{display:flex;align-items:center;gap:0.5em;margin-bottom:0.5em;color:#004488;font-weight:bold}.hiawan-progress-track{position:relative;height:0.55em;border-radius:999px;background:#dbe9ff;overflow:hidden}.hiawan-progress-fill{position:absolute;top:0;bottom:0;width:38%;border-radius:999px;background:linear-gradient(90deg,#0066cc,#6fb1ff);animation:hiawan-progress-slide 1.1s ease-in-out infinite}@keyframes hiawan-progress-slide{0%{left:-40%}50%{left:45%}100%{left:102%}}'),
			E('h2', {}, 'Подключение плагинов'),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, 'Plugins'), table, pluginTabs.el ]),
			E('hr', { 'style': 'border:0;border-top:3px solid #888;margin:1em 0' }),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'Verify'), query, button('Explain', verify), button('Test', routeTest),
				E('br'), button('Dry-run', callDryRun), button('Rollback', callRollback)
			]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, 'Result'), resultPane ])
		]);
		pluginTabs.setVisible('FPTN', fptnPkg.installed());
		pluginTabs.setVisible('WireGuard / AmneziaWG', awgPkg.installed());
		pluginTabs.setVisible('WARP', warpPkg.installed());
		fptnPkg.poll();
		warpPkg.poll();
		awgPkg.poll();
		showZapret(zapret2);
		pollZapret();
		showWarp(warpStatus);
		renderDnsServers();
		renderWarpView();
		refreshAwgState();
		updateDnsButtons();
		refreshDnsdButtons();
		renderVerdict(fptnVerdict());
		pluginCell(verdictCells.dnsd,
			!!(targets.dnsd && targets.dnsd.configured) && state.dnsd && state.dnsd.state === 'running'
				? 'Connected' : 'No',
			!!(targets.dnsd && targets.dnsd.configured) && state.dnsd && state.dnsd.state === 'running');
		pluginCell(verdictCells.awg,
			!!(targets.awg && targets.awg.configured) ? 'Route only' : 'No',
			!!(targets.awg && targets.awg.configured));

		return root;
	}
});

Object.setPrototypeOf(PluginsView, view);
return PluginsView;
