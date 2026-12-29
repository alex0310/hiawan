'use strict';
'require view';
'require rpc';
'require ui';

var callSpecGet = rpc.declare({ object: 'hiawan', method: 'spec_get', expect: { '': {} } });
var callSpecSet = rpc.declare({ object: 'hiawan', method: 'spec_set', params: [ 'text' ], expect: { '': {} } });
var callApply = rpc.declare({ object: 'hiawan', method: 'apply', expect: { '': {} } });
var callListGet = rpc.declare({ object: 'hiawan', method: 'list_get', params: [ 'name' ], expect: { '': {} } });
var callListExists = rpc.declare({ object: 'hiawan', method: 'list_exists', params: [ 'name' ], expect: { '': {} } });
var callListSave = rpc.declare({ object: 'hiawan', method: 'list_save', params: [ 'name', 'text', 'apply', 'target_out' ], expect: { '': {} } });
var callTargetsList = rpc.declare({ object: 'hiawan', method: 'targets_list', expect: { '': {} } });
var callFetch = rpc.declare({ object: 'hiawan', method: 'list_fetch_url', params: [ 'url' ], expect: { '': {} } });
var callListDelete = rpc.declare({ object: 'hiawan', method: 'list_delete', params: [ 'name' ], expect: { '': {} } });
var callZapretFiles = rpc.declare({ object: 'hiawan', method: 'zapret2_list_files', expect: { '': {} } });
var callZapretGet = rpc.declare({ object: 'hiawan', method: 'zapret2_list_get', params: [ 'name' ], expect: { '': {} } });
var callZapretSave = rpc.declare({ object: 'hiawan', method: 'zapret2_list_save', params: [ 'name', 'text' ], expect: { '': {} } });
var callAutoGet = rpc.declare({ object: 'hiawan', method: 'zapret2_autolists_get', expect: { '': {} } });
var callAutoSet = rpc.declare({ object: 'hiawan', method: 'zapret2_autolists_set', params: [ 'enabled' ], expect: { '': {} } });
var callAutoRemove = rpc.declare({ object: 'hiawan', method: 'zapret2_autolists_remove', params: [ 'name' ], expect: { '': {} } });

var SERVICES = [
	'cloudflare', 'cloudfront', 'digitalocean', 'discord', 'google_ai',
	'google_meet', 'google_play', 'hdrezka', 'hetzner', 'meta', 'ovh',
	'roblox', 'telegram', 'tiktok', 'twitter', 'youtube'
];
var PRESETS = [
	{ label: 'Russia - Inside', url: 'https://github.com/itdoginfo/allow-domains/blob/main/Russia/inside-kvas.lst' }
].concat(SERVICES.map(function(name) {
	return {
		label: 'Services / ' + name,
		url: 'https://github.com/itdoginfo/allow-domains/blob/main/Services/' + name + '.lst'
	};
})).concat([ { label: 'Custom URL...', url: '' } ]);

function fmt(v) { return JSON.stringify(v, null, 2) || String(v); }

function normalizeLocal(text) {
	var out = [];
	var seen = {};
	text.split(/\r?\n/).forEach(function(raw) {
		var s = raw.trim();
		if (!s || s.charAt(0) === '#')
			return;
		s = s.split('#')[0].trim()
			.replace(/^(https?:\/\/|\|\||domain:|full:|@@)/, '')
			.replace(/\^$/, '')
			.replace(/\/.*$/, '')
			.replace(/:\d+$/, '')
			.toLowerCase();
		if (s.indexOf('.') === -1 || !/^[a-z0-9.-]+$/.test(s) || seen[s])
			return;
		seen[s] = true;
		out.push(s);
	});
	return out;
}

function mergeInto(current, domains, mode) {
	if (mode === 'replace')
		return domains.join('\n') + (domains.length ? '\n' : '');
	var seen = {};
	normalizeLocal(current).forEach(function(d) { seen[d] = true });
	var lines = current.split(/\r?\n/).filter(function(l) { return l.trim().length });
	domains.forEach(function(d) {
		if (!seen[d]) { seen[d] = true; lines.push(d) }
	});
	return lines.join('\n') + (lines.length ? '\n' : '');
}

var HostListView = view.extend({
	load: function() {
		return Promise.all([callSpecGet(), callTargetsList(), callZapretFiles(), callAutoGet()]).then(function(res) {
			var spec = {};
			try { spec = JSON.parse(res[0].text || '{}') } catch (e) { spec = {} }
			return {
				spec: spec,
				targets: res[1] && res[1].available_targets ? res[1].available_targets : {},
				zapretFiles: (res[2] && res[2].files) || [],
				auto: res[3] || {}
			};
		});
	},
	handleSaveApply: function() {
		return this._saveRouting ? this._saveRouting() : Promise.resolve();
	},

	render: function(data) {
		var spec = data.spec;
		var targets = data.targets || {};
		var zapretFiles = data.zapretFiles || [];
		var autoState = data.auto || {};
		var zapretFile = null;
		var names = Object.keys(spec.lists || {});
		if (!names.length)
			names = [ 'domains' ];

		var select = E('select', { 'class': 'cbi-input-select' });
		names.forEach(function(n) { select.appendChild(E('option', { 'value': n }, n)) });

		var ta = E('textarea', {
			'class': 'cbi-input-textarea',
			'style': 'width:100%;height:22em;font-family:monospace',
			'spellcheck': 'false',
			'readonly': 'readonly'
		});
		var currentPath = E('div', { 'class': 'cbi-value-description' }, '—');
		var counter = E('span', {}, '0 domains');
		var ruleInfo = E('span', {}, '');
		var message = E('pre', { 'class': 'hiawan-output' }, 'Ready');
		// Предупреждение приходит от list_save: файл создан, но Zapret2
		// тоже нужно настроить — иначе файл останется неиспользуемым.
		var warningBox = E('div', { 'class': 'hiawan-zapret-warning' });
		var preset = E('select', { 'class': 'cbi-input-select' });
		PRESETS.forEach(function(p, i) {
			preset.appendChild(E('option', { 'value': String(i) }, p.label));
		});
		var urlInput = E('input', {
			'type': 'text', 'class': 'cbi-input-text',
			'style': 'width:60%', 'value': PRESETS[0].url
		});
		var mode = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'append' }, 'Append'),
			E('option', { 'value': 'replace' }, 'Replace')
		]);
		var fileInput = E('input', { 'type': 'file', 'accept': '.txt,.lst', 'style': 'display:none' });
		var fileName = E('span', {}, 'no file selected');
		fileInput.addEventListener('change', function() {
			fileName.textContent = fileInput.files && fileInput.files[0]
				? fileInput.files[0].name : 'no file selected';
		});
		var chooseFile = E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) { ev.preventDefault(); fileInput.click() }
		}, 'Choose file');

		function appendTargetOptions(sel) {
			[ [ '', '— Не маршрутизировать —' ], [ 'direct', 'Direct (Напрямую)' ] ].forEach(function(p) {
				sel.appendChild(E('option', { 'value': p[0] }, p[1]));
			});
			if (targets.masque && targets.masque.installed)
				sel.appendChild(E('option', { 'value': 'warp' }, 'WARP'));
			if (targets.fptn && targets.fptn.installed) {
				var fptnOpt = E('option', { 'value': 'fptn' },
					targets.fptn.configured ? 'FPTN VPN Plugin' : 'FPTN VPN Plugin (no access token)');
				if (!targets.fptn.configured)
					fptnOpt.disabled = true;
				sel.appendChild(fptnOpt);
			}
			if (targets.zapret2 && targets.zapret2.installed)
				sel.appendChild(E('option', { 'value': 'zapret2' }, 'Zapret2 (DPI Bypass 0x40000000)'));
			if (targets.awg && targets.awg.installed && targets.awg.configured)
				sel.appendChild(E('option', { 'value': 'awg' }, 'WireGuard / AmneziaWG'));
		}
		// rule.out -> значение селекта. bind_target() пишет WARP как `masque`.
		function targetValue(out) {
			if (!out) return '';
			if (out === 'masque') return 'warp';
			var awgName = Object.keys(spec.outputs || {}).find(function(n) {
				return (spec.outputs[n] || {}).plugin === 'awg';
			});
			if (awgName && out === awgName) return 'awg';
			return out;
		}
		// Недоступный после удаления компонент не должен показываться как
		// активный маршрут (например, WARP после Remove WARP).
		function targetUnavailable(v) {
			if (v === 'warp')
				return !(targets.masque && targets.masque.installed);
			if (v === 'fptn')
				return !(targets.fptn && targets.fptn.installed);
			if (v === 'zapret2')
				return !(targets.zapret2 && targets.zapret2.installed);
			if (v === 'awg')
				return !(targets.awg && targets.awg.installed && targets.awg.configured);
			return false;
		}
		// Маршрут списка из spec.rules — единственный источник правды.
		function targetFor(name) {
			var out = '';
			(spec.rules || []).forEach(function(r) {
				if (r.for === name || r.to === name)
					out = r.out || '';
			});
			var v = targetValue(out);
			return targetUnavailable(v) ? '' : v;
		}
		function targetLabel(v) {
			var map = {
				'': '— Не маршрутизировать —', 'direct': 'Direct (Напрямую)', 'warp': 'WARP',
				'fptn': 'FPTN VPN Plugin', 'zapret2': 'Zapret2 (0x40000000)', 'awg': 'WireGuard / AmneziaWG'
			};
			return map[v] || v || '—';
		}
		// Неизвестный output (dnsd/box/awg) — добавляем опцией, чтобы маршрут не терялся.
		function ensureOption(sel, value) {
			if (!value) return;
			var opts = sel.querySelectorAll('option');
			for (var i = 0; i < opts.length; i++)
				if (opts[i].value === value) return;
			sel.appendChild(E('option', { 'value': value }, value));
		}

		var current = names[0];
		function activeName() { return select.value || current }
		function show(v) {
			message.textContent = fmt(v);
			var warning = v && v.warning;
			warningBox.textContent = warning || '';
			warningBox.style.display = warning ? 'block' : 'none';
		}
		function updateCounter() {
			var lines = ta.value.split(/\r?\n/).length;
			counter.textContent = normalizeLocal(ta.value).length + ' domains / ' + lines + ' lines of 5000';
			counter.style.color = lines > 5000 ? '#b00' : '';
			counter.title = lines > 5000 ? 'list limit exceeded: 5000 lines max' : '';
			var found = null;
			(spec.rules || []).forEach(function(r) {
				if (r.for === activeName() || r.to === activeName())
					found = r;
			});
			ruleInfo.textContent = found ? (found.name + ' -> ' + found.out) : 'no rule';
		}
		function loadList(name) {
			zapretFile = null;
			return callListGet(name).then(function(res) {
				ta.value = res.content || '';
				currentPath.textContent = res.path || ('/etc/hiawan/lists/' + name + '.txt');
				updateCounter();
				return res;
			});
		}
		function button(label, fn) {
			return E('button', {
				'class': 'cbi-button cbi-button-action',
				'click': function(ev) { ev.preventDefault(); Promise.resolve().then(fn).catch(function(e) { show({ error: String(e) }) }) }
			}, label);
		}

		function saveToPc() {
			var blob = new Blob([ ta.value ], { type: 'text/plain;charset=utf-8' });
			var a = E('a', { 'href': URL.createObjectURL(blob), 'download': activeName() + '.txt' });
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			URL.revokeObjectURL(a.href);
			show({ ok: true, message: 'saved to PC' });
		}
		function importFromPc() {
			var file = fileInput.files && fileInput.files[0];
			if (!file) { show({ error: 'no file selected' }); return }
			var reader = new FileReader();
			reader.onload = function() {
				ta.value = mergeInto(ta.value, normalizeLocal(String(reader.result)), mode.value);
				updateCounter();
				show({ ok: true, message: 'imported', domain_count: normalizeLocal(ta.value).length });
			};
			reader.readAsText(file);
		}
		function candidateName(url) {
			var last = String(url || '').split('?')[0].split('/').filter(function(x) { return !!x; }).pop() || '';
			var name = last.replace(/\.(lst|txt|list)$/i, '').toLowerCase().replace(/[^a-z0-9_-]/g, '-');
			return /^[a-z0-9_-]{1,32}$/.test(name) ? name : '';
		}
		function importFromWeb() {
			var targetPath = '';
			var name = candidateName(urlInput.value);
			if (!name) {
				show({ error: 'не удалось определить имя списка из URL' });
				return Promise.resolve();
			}
			return callListExists(name).then(function(chk) {
				if (chk && chk.exists) {
					var present = false;
					Object.keys(select.options).forEach(function(k) {
						if (select.options[k].value === name) present = true;
					});
					if (!present)
						select.appendChild(E('option', { 'value': name }, name));
					select.value = name;
					current = name;
					targetPath = chk.path || ('/etc/hiawan/lists/' + name + '.txt');
					return loadList(name).then(function() {
						show({ ok: true, message: 'Импорт в ' + targetPath });
						return true;
					});
				}
				var choice = window.prompt(
					'Файл ' + name + '.txt не найден. Сохранить как:',
					name);
				if (!choice)
					return false;
				choice = choice.trim().toLowerCase().replace(/\.txt$/i, '');
				if (!/^[a-z0-9_-]{1,32}$/.test(choice)) {
					show({ error: 'некорректное имя файла: ' + choice });
					return false;
				}
				var found = false;
				Object.keys(select.options).forEach(function(k) {
					if (select.options[k].value === choice) found = true;
				});
				if (!found)
					select.appendChild(E('option', { 'value': choice }, choice));
				targetPath = '/etc/hiawan/lists/' + choice + '.txt';
				select.value = choice;
				current = choice;
				return loadList(choice).then(function() { return true; });
			}).then(function(ok) {
				if (!ok) return;
				var append = window.confirm(
					'Файл ' + current + '.txt (' + targetPath + ')\n' +
					'Добавить информацию в файл?\nOK — добавить (Append), Отмена — заменить (Replace)');
				mode.value = append ? 'append' : 'replace';
				show({ ok: true, message: 'fetching...' });
				return callFetch(urlInput.value).then(function(res) {
					var domains = normalizeLocal(res.content || '');
					var existing = normalizeLocal(ta.value);
					var seen = {};
					var dupInSource = [];
					var dupInFile = [];
					var added = 0;
					domains.forEach(function(d) {
						if (seen[d]) { dupInSource.push(d); return; }
						seen[d] = true;
						if (mode.value === 'append' && existing.indexOf(d) !== -1) {
							dupInFile.push(d);
							return;
						}
						added += 1;
					});
					ta.value = mergeInto(ta.value, domains, mode.value);
					updateCounter();
					if (added > 0) {
						return Promise.resolve(saveApply()).then(function() {
							show({
								ok: true,
								resolved_url: res.resolved_url,
								domain_count: domains.length,
								added: added,
								duplicates_in_source: dupInSource.length,
								duplicates_in_file: dupInFile.length,
								duplicate_examples: dupInFile.concat(dupInSource).slice(0, 10),
								mode: mode.value,
								file: targetPath,
								message: 'добавлено ' + added + ' доменов; дубликатов в файле: ' + dupInFile.length +
									', в источнике: ' + dupInSource.length
								});
						});
					}
					show({
						ok: false,
						resolved_url: res.resolved_url,
						domain_count: domains.length,
						added: 0,
						duplicates_in_source: dupInSource.length,
						duplicates_in_file: dupInFile.length,
						duplicate_examples: dupInFile.concat(dupInSource).slice(0, 10),
						mode: mode.value,
						file: targetPath,
						message: 'все домены — дубликаты, файл не изменён'
					});
				});
			});
		}
		function saveApply() {
			if (ta.value.split(/\r?\n/).length > 5000) {
				show({ error: 'list limit: 5000 lines max' });
				return;
			}
			return callListSave(activeName(), ta.value, true, targetFor(activeName())).then(function(res) {
				show(res);
				updateCounter();
				return callSpecGet().then(function(r) {
					try { spec = JSON.parse(r.text || '{}'); } catch (e) {}
					renderRouteTable();
				}).catch(function() {});
			});
		}
		// Сохранение маршрута строки таблицы: читаем файл этой строки и применяем.
		function saveRow(name, target) {
			return callListGet(name).then(function(res) {
				return callListSave(name, res.content || '', true, target || '');
			}).then(function(res) {
				show(res);
				return callSpecGet().then(function(r) {
					try { spec = JSON.parse(r.text || '{}'); } catch (e) {}
					renderRouteTable();
				}).catch(function() {});
			});
		}
		function editZapretFile(name) {
			zapretFile = name;
			return callZapretGet(name).then(function(res) {
				if (res && res.ok) {
					ta.value = res.content || '';
					currentPath.textContent = '/opt/zapret2/ipset/' + name;
					updateCounter();
					show({ ok: true, message: 'Zapret2 list loaded: ' + name });
					switchTab(2);
					openEditor();
				} else {
					show(res || { error: 'read failed' });
				}
			});
		}
		function saveEditorText(text) {
			if (zapretFile)
				return callZapretSave(zapretFile, text).then(function(res) { show(res); return res; });
			ta.value = text;
			updateCounter();
			return saveApply();
		}
		function openEditor() {
			var name = zapretFile || activeName();
			var modalTa = E('textarea', {
				'class': 'cbi-input-textarea', 'rows': '20',
				'style': 'width:100%;font-family:monospace;',
				'placeholder': 'Enter one domain per line'
			}, ta.value);
			ui.showModal('Edit List: ' + name, [
				E('div', { 'class': 'cbi-value-description', 'style': 'margin-bottom:0.5em' },
					(zapretFile ? 'Zapret2 (0x40000000) list: ' : 'Domain list: ') + name +
					' | Route to: ' + (zapretFile ? 'Zapret2 (0x40000000)' : targetLabel(targetFor(name))) +
					' | File: ' + currentPath.textContent),
				modalTa,
				E('div', { 'class': 'right', 'style': 'margin-top:1em' }, [
					E('button', { 'class': 'cbi-button', 'click': function() { ui.hideModal(); } }, 'Cancel'),
					' ',
					E('button', { 'class': 'cbi-button cbi-button-positive', 'click': function() {
						var text = modalTa.value;
						if (text.split(/\r?\n/).length > 5000) {
							show({ error: 'list limit: 5000 lines max' });
							return;
						}
						ui.hideModal();
						return saveEditorText(text);
					} }, 'Save')
				])
			], 'cbi-modal');
		}
		function newList() {
			var name = window.prompt('New list name ([a-z0-9_-], up to 32 chars)', 'my-list');
			if (!name) {
				show({ error: 'List name is required. Use [a-z0-9_-], up to 32 chars.' });
				return;
			}
			if (!/^[a-z0-9_-]{1,32}$/.test(name)) {
				var bad = '';
				for (var i = 0; i < name.length; i++) {
					var c = name.charAt(i);
					if (!/[a-z0-9_-]/.test(c) && bad.indexOf(c) === -1)
						bad += c;
				}
				show({
					error: 'Invalid list name "' + name + '". Only lowercase letters, digits, "_" and "-" are allowed (max 32 chars).',
					invalid_characters: bad || '(length or empty name)'
				});
				return;
			}
			var found = false;
			Object.keys(select.options).forEach(function(k) {
				if (select.options[k].value === name)
					found = true;
			});
			if (!found)
				select.appendChild(E('option', { 'value': name }, name));
			select.value = name;
			current = name;
			ta.value = '';
			// У нового списка ещё нет записи в spec: путь берём по имени,
			// иначе в fields остаётся путь previously выбранного списка.
			zapretFile = null;
			currentPath.textContent = '/etc/hiawan/lists/' + name + '.txt';
			updateCounter();
			show({
				ok: true,
				message: 'List ' + name + ' created at ' + currentPath.textContent +
					'. Add domains and press Edit > Save, then set Route to in the Routing table.'
			});
		}

		select.addEventListener('change', function() { loadList(activeName()) });
		preset.addEventListener('change', function() {
			var p = PRESETS[parseInt(preset.value, 10)];
			if (p && p.url)
				urlInput.value = p.url;
		});

		function reload() { return window.location.reload() }

		function ruleName(name) { return 'list-' + name }

		// Значения селекта — псевдонимы ('warp', 'awg'), а в spec.rules
		// должны быть реальные имена output ('masque', 'awg0' и т.д.).
		function resolveOutput(v) {
			if (v === 'warp') return 'masque';
			if (v === 'awg') {
				var awg = Object.keys(spec.outputs || {}).find(function(n) {
					return (spec.outputs[n] || {}).plugin === 'awg';
				});
				if (awg) return awg;
			}
			return v;
		}

		function saveAndApply() {
			show({ ok: true, message: 'Saving routing order...' });
			var rules = [];
			Array.prototype.slice.call(routeBody.querySelectorAll('tr[data-name]')).forEach(function(r) {
				var n = r.getAttribute('data-name');
				var chk = r.querySelector('input[type=checkbox]');
				var sel = r.querySelector('select');
				if (!chk || !chk.checked || !sel || !sel.value) return;
				var old = (spec.rules || []).find(function(x) { return x.to === n || x.for === n });
				rules.push({ name: (old && old.name) || ruleName(n), to: n, out: resolveOutput(sel.value) });
			});
			if (targets.zapret2 && targets.zapret2.installed) {
				var zi = rules.findIndex(function(r) { return r.to === 'zapret_user_exclude' });
				if (zi > 0) rules.unshift(rules.splice(zi, 1)[0]);
			}
			var catchAll = (spec.rules || []).filter(function(r) { return !r.to || r.to === 'all' });
			rules = rules.concat(catchAll);
			var next = JSON.parse(JSON.stringify(spec));
			next.rules = rules;
			if (!next.outputs) next.outputs = {};
			if (!next.plugins) next.plugins = {};
			if (!Array.isArray(next.plugins.allow)) next.plugins.allow = [];
			rules.forEach(function(r) {
				var o = next.outputs[r.out];
				// Селектор Host List использует псевдоним 'warp', а в spec.json
				// правило ссылается на выход 'masque'. Создаём выход, если его
				// ещё нет (как это делает backend bind_target для одиночного списка).
				if (r.out === 'masque') {
					if (!o)
						next.outputs.masque = {
							kind: 'interface', device: 'hiawan-masque0', on_fail: 'direct'
						};
					if (!next.masque) next.masque = {};
					next.masque.enabled = true;
					if (!next.masque.config)
						next.masque.config = '/etc/hiawan/warp-masque.json';
				} else if (r.out === 'zapret2') {
					if (!o) next.outputs.zapret2 = { kind: 'direct' };
					if (!next.external) next.external = {};
					if (!Array.isArray(next.external.desync_marks)) next.external.desync_marks = [];
					if (next.external.desync_marks.indexOf('0x40000000') < 0)
						next.external.desync_marks.push('0x40000000');
				} else if (r.out === 'fptn') {
					if (!o) next.outputs.fptn = { kind: 'plugin', plugin: 'fptn' };
				}
				o = next.outputs[r.out] || {};
				var pl = o.plugin;
				if (pl === 'fptn' || pl === 'awg') {
					var v = String(pl);
					if (next.plugins.allow.indexOf(v) < 0) next.plugins.allow.push(v);
				}
			});
			return callSpecSet(JSON.stringify(next))
				.then(function(r) {
					if (!r || r.ok === false || r.error)
						throw new Error((r && (r.message || (r.error && r.error.message) || r.error)) || 'spec.set failed');
					show(r);
					return callApply();
				})
				.then(function(r) {
					if (!r || r.ok === false || r.error)
						throw new Error((r && (r.message || (r.error && r.error.message) || r.error)) || 'apply failed');
					show(r);
					return callSpecGet();
				})
				.then(function(res) {
					try { spec = JSON.parse(res.text || '{}'); } catch (e) {}
					renderRouteTable();
					updateCounter();
				})
				.catch(function(e) {
					show({ error: String(e) });
					return callSpecGet().then(function(res) {
						try { spec = JSON.parse(res.text || '{}'); } catch (err) {}
						renderRouteTable();
					});
				});
		}

		function copyList(name, target) {
			var newName = window.prompt('Copy ' + name + ' to a new list name:', name + '-copy');
			if (!newName) return Promise.resolve();
			newName = String(newName).trim().toLowerCase().replace(/\.txt$/i, '');
			if (!/^[a-z0-9_-]{1,32}$/.test(newName)) {
				show({ error: 'Invalid list name. Use [a-z0-9_-], up to 32 chars.' });
				return Promise.resolve();
			}
			return callListGet(name).then(function(res) {
				return callListSave(newName, res.content || '', true, target || '');
			}).then(function(res) {
				show(res);
				return reload();
			}).catch(function(e) { show({ error: String(e) }) });
		}

		function deleteRow(name) {
			if (!window.confirm('Delete list ' + name + '?'))
				return Promise.resolve();
			return callListDelete(name).then(function(res) {
				show(res);
				return reload();
			}).catch(function(e) { show({ error: String(e) }) });
		}

		var switchTab = function() {};

		function editRow(name) {
			select.value = name;
			current = name;
			switchTab(2);
			return loadList(name).then(function() { openEditor(); });
		}

		var dragState = null;

		function finishDrag() {
			document.removeEventListener('mousemove', dragMove);
			document.removeEventListener('mouseup', finishDrag);
			routeBody.querySelectorAll('tr').forEach(function(r) {
				r.classList.remove('hiawan-drop-target');
			});
			var st = dragState;
			dragState = null;
			if (st && st.handle) {
				st.handle.textContent = st.handle.getAttribute('data-label') || st.label;
				st.handle.classList.remove('hiawan-drag-active');
			}
			if (!st || !st.target || st.target === st.name) return;
			var rows = Array.prototype.slice.call(routeBody.querySelectorAll('tr[data-name]'));
			var dragged = rows.find(function(r) { return r.getAttribute('data-name') === st.name });
			var target = rows.find(function(r) { return r.getAttribute('data-name') === st.target });
			if (!dragged || !target) return;
			routeBody.insertBefore(dragged, st.before ? target : target.nextSibling);
			// Сохранение только по кнопке Save & Apply; номера пересчитаются
			// после подтверждённой записи спеки.
			return Promise.resolve();
		}

		function dragMove(ev) {
			if (!dragState) return;
			var el = document.elementFromPoint(ev.clientX, ev.clientY);
			var tr = el && el.closest ? el.closest('tr[data-name]') : null;
			routeBody.querySelectorAll('tr').forEach(function(r) {
				r.classList.remove('hiawan-drop-target');
			});
			if (!tr || tr.getAttribute('data-name') === dragState.name) {
				dragState.target = null;
				return;
			}
			var rect = tr.getBoundingClientRect();
			tr.classList.add('hiawan-drop-target');
			dragState.target = tr.getAttribute('data-name');
			dragState.before = ev.clientY < rect.top + rect.height / 2;
		}

		function startDrag(ev, name, handle) {
			ev.preventDefault();
			// В режиме перетаскивания вместо порядкового номера показываем
			// синие полоски ☰.
			var label = handle.textContent;
			handle.textContent = '☰';
			handle.classList.add('hiawan-drag-active');
			dragState = { name: name, target: null, before: true, handle: handle, label: label };
			document.addEventListener('mousemove', dragMove);
			document.addEventListener('mouseup', finishDrag);
		}

		function renderRouteTable() {
			routeBody.innerHTML = '';
			// Порядок строк задаёт spec.rules, а не алфавитный порядок ключей
			// spec.lists (на бэкенде BTreeMap): иначе после перерисовки строка
			// «возвращается» на старое место и номера не пересчитываются.
			var lists = [];
			(spec.rules || []).forEach(function(r) {
				var n = r.to || r.for;
				if (n && (spec.lists || {})[n] && lists.indexOf(n) < 0)
					lists.push(n);
			});
			Object.keys(spec.lists || {}).forEach(function(n) {
				if (lists.indexOf(n) < 0) lists.push(n);
			});
			// При установленном Zapret2 исключения должны быть первым правилом.
			if (targets.zapret2 && targets.zapret2.installed) {
				var zi = lists.indexOf('zapret_user_exclude');
				if (zi > 0) {
					lists.splice(zi, 1);
					lists.unshift('zapret_user_exclude');
				}
			}
			if (!lists.length) {
				routeBody.appendChild(E('tr', {}, [E('td', { 'colspan': '5' }, 'No lists')]));
				return;
			}
			lists.forEach(function(name, idx) {
				var routeSel = E('select', { 'class': 'cbi-input-select' });
				appendTargetOptions(routeSel);
				var value = targetFor(name);
				ensureOption(routeSel, value);
				routeSel.value = value;
				var enabled = E('input', { 'type': 'checkbox' });
				enabled.checked = !!value;
				enabled.addEventListener('change', function() {
					if (this.checked) {
						handle.classList.remove('hiawan-drag-off');
						handle.textContent = handle.getAttribute('data-label') || '';
					} else {
						handle.classList.add('hiawan-drag-off');
						handle.textContent = '';
					}
				});
				var listFile = (spec.lists && spec.lists[name] && spec.lists[name].domains_file) ||
					('/etc/hiawan/lists/' + name + '.txt');
				var needsZapretSetup = routeSel.value === 'zapret2' &&
					listFile.indexOf('/opt/zapret2/ipset/') !== 0;
				var routeCell = needsZapretSetup
					? [ routeSel, E('span', {
						'class': 'hiawan-zapret-badge',
						'title': 'Needs Zapret2 setup: Lists -> strategy -> Reload Lists'
					}, ' ⚠') ]
					: routeSel;
				// Для выключенного списка (нет правила) порядковый номер не показываем.
				var label = value ? String(idx + 1) : '';
				var handle = E('span', {
					'class': value ? 'hiawan-drag' : 'hiawan-drag hiawan-drag-off',
					'title': value ? 'Drag to reorder' : 'List disabled',
					'data-label': label,
					'mousedown': function(ev) { return startDrag(ev, name, this) }
				}, label);
				var row = E('tr', {
					'data-name': name,
					'class': 'hiawan-route-row'
				}, [
					E('td', { 'class': 'hiawan-left' }, name),
					E('td', {}, enabled),
					E('td', {}, routeCell),
					E('td', { 'class': 'hiawan-left' }, listFile),
					E('td', { 'style': 'text-align:center;white-space:nowrap' }, [
						handle, ' ',
						E('button', { 'class': 'cbi-button hiawan-edit', 'click': function() { return editRow(name) } }, 'Edit'),
						' ',
						E('button', { 'class': 'cbi-button hiawan-copy', 'click': function() { return copyList(name, routeSel.value) } }, 'Copy'),
						' ',
						E('button', { 'class': 'cbi-button cbi-button-action hiawan-danger hiawan-delete', 'click': function() { return deleteRow(name) } }, 'Delete')
					])
				]);
				routeBody.appendChild(row);
			});
		}

		var routeBody = E('tbody', {});
		var routeTable = E('table', { 'class': 'cbi-section-table hiawan-route-table', 'style': 'width:100%' }, [
			E('thead', {}, [E('tr', {}, [E('th', {}, 'Name'), E('th', {}, 'Enabled'), E('th', {}, 'Route to'), E('th', {}, 'File'), E('th', {}, 'Actions')])]),
			routeBody
		]);
		var zapretNames = (spec.rules || []).filter(function(r) { return r.out === 'zapret2'; })
			.map(function(r) { return r.to || r.for || ''; }).filter(function(n) { return !!n; });
		var zapretBody = E('tbody', {});
		if (targets.zapret2 && targets.zapret2.installed) {
			zapretFiles.forEach(function(name) {
				zapretBody.appendChild(E('tr', {}, [
					E('td', { 'class': 'hiawan-left' }, name),
					E('td', {}, '0x40000000'),
					E('td', { 'class': 'hiawan-left' }, '/opt/zapret2/ipset/' + name),
					E('td', { 'style': 'text-align:center;white-space:nowrap' },
						E('button', { 'class': 'cbi-button hiawan-edit', 'click': function() {
							return editZapretFile(name);
						} }, 'Edit in Editor'))
				]));
			});
		}
		var zapretTable = E('table', { 'class': 'cbi-section-table hiawan-route-table', 'style': 'width:100%' }, [
			E('thead', {}, [E('tr', {}, [
				E('th', {}, 'Name'), E('th', {}, 'Mark'), E('th', {}, 'File'), E('th', {}, 'Actions')
			])]),
			zapretBody
		]);
		var autoChk = E('input', { 'type': 'checkbox' });
		autoChk.checked = !!autoState.enabled;
		var imported = autoState.imported || [];
		var importedBox = E('div', { 'class': 'hiawan-output' },
			imported.length ? imported.join(', ') : 'не импортировано');
		function applyAuto() {
			return callAutoSet(autoChk.checked).then(function(res) { show(res); return window.location.reload(); });
		}
		function removeImported(name) {
			return callAutoRemove(name).then(function(res) { show(res); return window.location.reload(); });
		}
		var zapretSummary = targets.zapret2 && targets.zapret2.installed
			? E('div', {}, [
				E('hr', { 'class': 'hiawan-sep' }),
				E('h4', {}, 'Zapret2 (0x40000000)'),
				E('div', { 'class': 'cbi-value-description' },
					(zapretFiles.length ? zapretFiles.join(', ') : 'нет списка')),
				zapretTable,
				E('h4', { 'style': 'margin-top:0.8em' }, 'Авто-импорт в Spec'),
				E('div', { 'class': 'cbi-value-description' }, 'По умолчанию выключен: в Spec добавляется только user_exclude.'),
				E('div', {}, [
					E('label', {}, [ autoChk, ' импортировать все zapret_hosts_*.txt (out: zapret2, 0x40000000)' ]),
					' ', E('button', { 'class': 'cbi-button cbi-button-action', 'click': applyAuto }, 'Apply')
				]),
				E('div', { 'class': 'hiawan-output' }, [ 'В Spec: ', importedBox ]),
				E('div', {}, imported.map(function(name) {
					return E('button', {
						'class': 'cbi-button hiawan-danger',
						'style': 'margin:0.15em 0.15em 0 0',
						'click': function() { return removeImported(name); }
					}, 'Delete ' + name);
				}))
			])
			: E('div', {});

		var tabs = [
			{
				label: 'Routing',
				content: [
					E('div', { 'class': 'cbi-section' }, [
						E('h3', {}, 'Routing'),
						E('div', { 'class': 'hiawan-card', 'style': 'display:block' }, [ routeTable ]),
						E('div', { 'class': 'cbi-value-description' }, 'Drag the row number to reorder, toggle Enabled or change Route to, then press Save & Apply to persist and renumber.')
					])
				]
			},
			{
				label: 'Zapret2',
				content: [
					E('div', { 'class': 'cbi-section' }, [
						zapretSummary,
						warningBox
					])
				]
			},
			{
				label: 'Import List',
				content: [
					E('div', { 'class': 'cbi-section' }, [
						E('h3', {}, 'List'), select, button('+ New List', newList),
						E('br'), E('div', { 'class': 'hiawan-card' }, [ counter, ' | rule: ', ruleInfo ]),
						' ', E('button', { 'class': 'cbi-button', 'click': function() { switchTab(2) } }, 'Edit in Editor')
					]),
					E('div', { 'class': 'cbi-section' }, [
						E('h3', {}, 'Import'),
						button('Save to PC', saveToPc), button('Import from PC', importFromPc),
						' ', chooseFile, fileName, fileInput,
						E('br'), 'Service: ', preset, ' ', urlInput, button('Import from web', importFromWeb),
						' insert mode: ', mode
					]),
					E('div', { 'class': 'cbi-section' }, [
						E('h3', {}, 'Viewer'),
						E('div', { 'class': 'cbi-value-description' }, [ 'File: ', currentPath ]),
						ta,
						button('Edit', openEditor)
					])
				]
			}
		];

		var savedTab = 0;
		try { savedTab = parseInt(window.localStorage.getItem('hiawan-hostlist-tab') || '0', 10) || 0 } catch (e) {}
		var tabMenu = E('ul', { 'class': 'cbi-tabmenu' });
		var tabPanes = [];
		switchTab = function(idx) {
			tabs.forEach(function(t, j) {
				var active = j === idx;
				t.li.className = active ? 'cbi-tab' : 'cbi-tab-disabled';
				t.pane.style.display = active ? '' : 'none';
			});
			try { window.localStorage.setItem('hiawan-hostlist-tab', String(idx)) } catch (e) {}
		};
		tabs.forEach(function(t, idx) {
			var link = E('a', { 'href': '#' }, t.label);
			var li = E('li', { 'class': idx === savedTab ? 'cbi-tab' : 'cbi-tab-disabled' }, link);
			var pane = E('div', { 'class': 'cbi-tabcontainer-content',
				'style': idx === savedTab ? '' : 'display:none' }, t.content);
			link.addEventListener('click', function(ev) { ev.preventDefault(); switchTab(idx) });
			t.li = li;
			t.pane = pane;
			tabMenu.appendChild(li);
			tabPanes.push(pane);
		});

		var root = E('div', {}, [
			E('style', {}, '.hiawan-card{display:inline-block;margin:0.35em 0;padding:0.55em 0.8em;border:1px solid #d4d4d4;border-radius:6px;background:#f9f9f9;font-size:0.95em}.cbi-modal{width:90%;max-width:600px}.cbi-modal textarea.cbi-input-textarea{width:100%;font-family:monospace}.hiawan-sep{border:none;border-top:1px solid #d4d4d4;margin:0.9em 0 0.6em}.hiawan-zapret-warning{display:none;margin:0.6em 0;padding:0.6em 0.8em;border:1px solid #c00;border-radius:6px;background:#fff1f1;color:#a00;font-size:0.95em}.hiawan-zapret-badge{color:#a00;font-weight:bold;white-space:nowrap}.hiawan-drag{display:inline-block;min-width:1.6em;text-align:center;cursor:grab;white-space:nowrap;padding:0.15em 0.35em;border:1px solid #ccc;border-radius:3px;background:#f9f9f9;user-select:none;font-weight:bold}.hiawan-drag-off{display:none}.hiawan-drag-active{color:#0066cc;background:#eaf4ff;border-color:#0066cc;cursor:grabbing}.hiawan-danger{color:#c00;border-color:#c00}.hiawan-route-row{cursor:default}.hiawan-route-table{border-collapse:collapse}.hiawan-route-table th,.hiawan-route-table td{border:1px solid #ccc;padding:0.35em 0.5em;vertical-align:middle;text-align:center}.hiawan-left{text-align:left}.hiawan-route-table th{background:#f5f5f5;font-weight:bold}.hiawan-route-table .hiawan-drop-target{outline:2px solid #0066cc;background:#eaf4ff}.cbi-button.hiawan-edit{background:#0066cc;color:#fff;border-color:#0066cc}.cbi-button.hiawan-copy{background:#eef3ff;border-color:#8899cc}.cbi-button.hiawan-delete{background:#fff1f1;border-color:#c00;color:#a00}'),
			E('h2', {}, 'Host List'),
			E('div', { 'class': 'cbi-map-descr' }, 'Routing: drag row number, toggle Enabled or change Route to, then press Save & Apply.'),
			tabMenu
		].concat(tabPanes).concat([
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, 'Result'), message ])
		]));
		this._saveRouting = saveAndApply;
		this.handleSaveApply = function() { return saveAndApply() };
		// Перехватываем клик по уже существующей кнопке Save & Apply в футере
		// LuCI на фазе capture: исключаем двойной вызов и стандартный handler,
		// который мог бы перезагрузить страницу до записи порядка.
		document.addEventListener('click', function(ev) {
			var t = ev.target;
			var btn = t && t.closest ? t.closest('.cbi-page-actions .cbi-button-apply') : null;
			if (!btn) return;
			ev.stopImmediatePropagation();
			ev.preventDefault();
			return saveAndApply();
		}, true);
		return loadList(current).then(function() { renderRouteTable(); return root });
	}
});

// UI.instantiateView() проверяет `loaded instanceof View`; baseclass.extend()
// не связывает конструктор с View, поэтому добавляем связь явно.
Object.setPrototypeOf(HostListView, view);
return HostListView;
