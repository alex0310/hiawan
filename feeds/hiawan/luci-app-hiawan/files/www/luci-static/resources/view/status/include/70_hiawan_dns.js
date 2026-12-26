'use strict';
'require baseclass';
'require rpc';

var callStatus = rpc.declare({
	object: 'hiawan',
	method: 'status',
	expect: { '': {} }
});

var callSpecGet = rpc.declare({
	object: 'hiawan',
	method: 'spec_get',
	expect: { '': {} }
});

var DNSD_LISTEN = '127.0.0.1:5353';
var DNSMASQ_UPSTREAM = '127.0.0.1#5353';

function detectProtocol(server) {
	var p = String(server && server.protocol || '').trim().toLowerCase();
	if (p === 'doh' || p === 'https') return 'DoH';
	if (p === 'dot' || p === 'tls') return 'DoT';
	if (p === 'udp') return 'UDP';
	var a = String(server && server.address || '').trim().toLowerCase();
	if (a.indexOf('https://') === 0 || a.indexOf('doh://') === 0) return 'DoH';
	if (a.indexOf('tls://') === 0 || a.indexOf('dot://') === 0) return 'DoT';
	return 'UDP';
}

function findDnsd(status) {
	var plugins = Array.isArray(status && status.plugins) ? status.plugins : [];
	for (var i = 0; i < plugins.length; i++) {
		if (plugins[i] && plugins[i].name === 'dnsd')
			return plugins[i];
	}
	return null;
}

function dnsdConfigured(spec) {
	if (spec && spec.outputs && Object.values(spec.outputs).some(function(o) {
		return o && o.plugin === 'dnsd';
	}))
		return true;
	return !!(spec && spec.plugins && Array.isArray(spec.plugins.allow) &&
		spec.plugins.allow.indexOf('dnsd') !== -1);
}

function serviceState(plugin, configured) {
	if (!configured)
		return _('Not configured');
	if (!plugin)
		return _('Not running');
	if (plugin.state === 'running') {
		if (!plugin.ready)
			return _('Starting');
		return plugin.pid ? _('Running (PID %d)').format(plugin.pid) : _('Running');
	}
	if (plugin.state === 'backoff')
		return plugin.failures ? _('Backoff (%d failures)').format(plugin.failures) : _('Backoff');
	if (plugin.state === 'degraded')
		return _('Degraded');
	return _(String(plugin.state || 'stopped').replace(/^./, function(c) { return c.toUpperCase(); }));
}

function parseSpec(resp) {
	if (!resp || typeof resp.text !== 'string' || !resp.text)
		return null;
	try {
		var spec = JSON.parse(resp.text);
		return L.isObject(spec) ? spec : null;
	} catch (e) {
		return null;
	}
}

function summaryTable(status, spec) {
	var plugin = findDnsd(status);
	var configured = dnsdConfigured(spec);
	var ready = !!(plugin && plugin.state === 'running' && plugin.ready);
	var dns = (spec && L.isObject(spec.dns)) ? spec.dns : {};
	var cacheEntries = (status && typeof status.dns_cache_entries === 'number')
		? status.dns_cache_entries : 0;
	var cacheText = dns.cache
		? _('Enabled (%d entries)').format(cacheEntries)
		: _('Disabled');

	var rows = [
		[ _('Service Status'), serviceState(plugin, configured) ],
		[ _('Listen Address'), configured || ready ? DNSD_LISTEN : '-' ],
		[ _('dnsmasq Upstream'), ready ? DNSMASQ_UPSTREAM : _('resolvfile (provider fallback)') ],
		[ _('Cache'), cacheText ],
		[ _('FakeIP'), dns.fakeip || '-' ]
	];

	var table = E('table', { 'class': 'table' });
	rows.forEach(function(row) {
		table.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td left', 'style': 'width:40%' }, row[0]),
			E('td', { 'class': 'td left' }, row[1])
		]));
	});
	return table;
}

function serversTable(spec) {
	var dns = (spec && L.isObject(spec.dns)) ? spec.dns : {};
	var servers = Array.isArray(dns.servers) ? dns.servers : [];

	var table = E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Role')),
			E('th', { 'class': 'th' }, _('DNS Server')),
			E('th', { 'class': 'th' }, _('Protocol'))
		])
	]);

	if (!servers.length) {
		table.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'colspan': '3' }, E('em', {}, _('No DNS servers configured')))
		]));
		return table;
	}

	servers.forEach(function(server, index) {
		var address = (server && server.address) ? String(server.address) : '-';
		var role = index === 0 ? _('Active') : _('Fallback');
		table.appendChild(E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td left' }, role),
			E('td', { 'class': 'td left' }, address),
			E('td', { 'class': 'td left' }, detectProtocol(server))
		]));
	});
	return table;
}

return baseclass.extend({
	title: _('Hiawan DNS'),

	load: function() {
		return Promise.all([
			L.resolveDefault(callStatus(), {}),
			L.resolveDefault(callSpecGet(), {})
		]);
	},

	render: function(data) {
		var status = data && data[0] ? data[0] : {};
		var specResp = data && data[1] ? data[1] : {};
		if (status.error || specResp.error) {
			return E('div', { 'class': 'alert-message warning' },
				_('Unable to retrieve %s status').format('Hiawan DNS'));
		}
		var spec = parseSpec(specResp);
		return E('div', {}, [
			summaryTable(status, spec),
			E('h4', { 'style': 'margin-top:1em' }, _('DNS Servers')),
			serversTable(spec)
		]);
	}
});
