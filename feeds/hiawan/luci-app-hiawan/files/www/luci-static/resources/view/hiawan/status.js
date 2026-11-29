'use strict';
'require baseclass';
'require rpc';

var callStatus = rpc.declare({ object: 'hiawan', method: 'status', expect: { '': {} } });
var callDiag = rpc.declare({ object: 'hiawan', method: 'diag', expect: { '': {} } });
var callSpecGet = rpc.declare({ object: 'hiawan', method: 'spec_get', expect: { '': {} } });
var callSpecSchema = rpc.declare({ object: 'hiawan', method: 'spec_schema', expect: { '': {} } });
var callSpecValidate = rpc.declare({ object: 'hiawan', method: 'spec_validate', params: [ 'text' ], expect: { '': {} } });
var callSpecSet = rpc.declare({ object: 'hiawan', method: 'spec_set', params: [ 'text' ], expect: { '': {} } });
var callDryRun = rpc.declare({ object: 'hiawan', method: 'apply_dry_run', expect: { '': {} } });
var callApply = rpc.declare({ object: 'hiawan', method: 'apply', expect: { '': {} } });
var callRollback = rpc.declare({ object: 'hiawan', method: 'rollback', expect: { '': {} } });
var callEvents = rpc.declare({ object: 'hiawan', method: 'events', expect: { '': {} } });
var callTunnelUp = rpc.declare({ object: 'hiawan', method: 'tunnel_up', expect: { '': {} } });
var callTunnelDown = rpc.declare({ object: 'hiawan', method: 'tunnel_down', expect: { '': {} } });

function fmt(v) { return JSON.stringify(v, null, 2) || String(v); }

return baseclass.extend({
	render: function() {
		var out = E('pre', { 'class': 'hiawan-output' }, 'Loading...');
		var status = E('pre', { 'class': 'hiawan-output' }, 'Loading...');
		var ta = E('textarea', {
			'class': 'cbi-input-textarea',
			'style': 'width:100%;height:22em;font-family:monospace'
		});

		function say(v) { out.textContent = fmt(v); }
		function run(action) {
			return Promise.resolve()
				.then(action)
				.then(say)
				.catch(function(e) { say({ error: String(e) }); });
		}
		function button(label, action) {
			return E('button', {
				'class': 'cbi-button cbi-button-action',
				'click': function(ev) { ev.preventDefault(); run(action); }
			}, label);
		}
		function loadSpec() {
			return callSpecGet().then(function(spec) {
				if (!spec || !spec.text)
					throw new Error('spec.get returned no text');
				ta.value = fmt(JSON.parse(spec.text));
				return spec;
			});
		}

		var view = E('div', {}, [
			E('h2', {}, 'Hiawan'),
			E('p', {}, 'JSON-only control plane: spec.json is the single source of truth. Secret values are shown as <redacted> and preserved on save.'),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, 'Status'), status ]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'Tunnel'),
				E('div', { 'class': 'cbi-section-actions' }, [
					button('Up', function() { return callTunnelUp(); }),
					button('Down', function() { return callTunnelDown(); })
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'Spec (JSON)'), ta,
				E('div', { 'class': 'cbi-section-actions' }, [
					button('Validate', function() { return callSpecValidate(ta.value); }),
					button('Dry-run', function() { return callDryRun(); }),
					button('Save', function() { return callSpecSet(ta.value); }),
					button('Apply', function() { return callApply(); }),
					button('Rollback', function() { return callRollback(); })
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, 'Diagnostics'),
				E('div', { 'class': 'cbi-section-actions' }, [
					button('Reload', loadSpec),
					button('Schema', function() { return callSpecSchema(); }),
					button('Diag', function() { return callDiag(); }),
					button('Events', function() { return callEvents(); })
				])
			]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, 'Result'), out ])
		]);

		return Promise.all([callStatus(), loadSpec()]).then(function(res) {
			status.textContent = fmt(res[0]);
			say({ ok: true, message: 'Loaded. Validate before Apply; Save writes spec.json atomically.' });
			return view;
		}).catch(function(e) {
			say({ error: String(e) });
			return view;
		});
	}
});
