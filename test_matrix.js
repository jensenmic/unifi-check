'use strict';
// Run: node --test test_matrix.js
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const FM = require('./matrix.js');

const Z = { lan: 'zone-lan', srv: 'zone-srv', ext: 'zone-ext' };
const N = { home: 'net-home', srv: 'net-srv', wan: 'net-wan' };
const MAC = 'AA:BB:CC:00:00:01';

const pol = (name, index, src, dst, extra = {}) => Object.assign({
  _id: name, name, index, action: 'ALLOW', enabled: true, protocol: 'all', connection_state_type: 'ALL',
  schedule: { mode: 'ALWAYS' },
  source: Object.assign({ matching_target: 'ANY', port_matching_type: 'ANY' }, src),
  destination: Object.assign({ matching_target: 'ANY', port_matching_type: 'ANY' }, dst),
}, extra);
const dflt = (a, b, action) => pol(`default ${a}>${b}`, 2147483647, { zone_id: a }, { zone_id: b }, { action });

function fixture() {
  return {
    sites: [{
      site: { name: 'Default' },
      legacy: {
        networks: [
          { _id: N.home, name: 'Home', vlan_enabled: true, vlan: 10, ip_subnet: '10.0.1.1/24', firewall_zone_id: Z.lan, purpose: 'corporate' },
          { _id: N.srv, name: 'Srv', vlan_enabled: true, vlan: 20, ip_subnet: '10.0.2.1/24', firewall_zone_id: Z.srv, purpose: 'corporate' },
          { _id: N.wan, name: 'Internet', purpose: 'wan', firewall_zone_id: Z.ext },
        ],
      },
      v2: {
        firewall_zones: [
          { _id: Z.lan, name: 'Lan', network_ids: [N.home] },
          { _id: Z.srv, name: 'Servers', network_ids: [N.srv] },
          { _id: Z.ext, name: 'External', network_ids: [N.wan] },
        ],
        firewall_policies: [
          // named client, port-limited -> narrow
          pol('ssh from client', 10000, { zone_id: Z.lan, matching_target: 'CLIENT', client_macs: [MAC.toLowerCase()] },
            { zone_id: Z.srv, port_matching_type: 'SPECIFIC', port: '22' }, { protocol: 'tcp' }),
          // single host IP, everything -> full for that client
          pol('host to servers', 5, { zone_id: Z.lan, matching_target: 'IP', ips: ['10.0.1.50'] },
            { zone_id: Z.srv, matching_target: 'NETWORK', network_ids: [N.srv] }),
          pol('lan to internet', 10001, { zone_id: Z.lan }, { zone_id: Z.ext }),
          // must be ignored
          pol('disabled block', 1, { zone_id: Z.srv }, { zone_id: Z.ext }, { action: 'BLOCK', enabled: false }),
          pol('return traffic', 1, { zone_id: Z.srv }, { zone_id: Z.lan }, { connection_state_type: 'RESPOND_ONLY' }),
          dflt(Z.lan, Z.srv, 'BLOCK'), dflt(Z.srv, Z.lan, 'BLOCK'), dflt(Z.lan, Z.ext, 'ALLOW'),
          dflt(Z.srv, Z.ext, 'BLOCK'), dflt(Z.ext, Z.lan, 'BLOCK'), dflt(Z.ext, Z.srv, 'BLOCK'),
        ],
      },
    }],
  };
}

const leaf = (m, id) => m.tree.flatMap(z => FM.leavesOfZone(z)).find(l => l.id === id);
const model = () => FM.buildModel(fixture());

test('parseRange handles CIDR, host bits, hosts, ranges and rejects IPv6', () => {
  const r = FM.parseRange('192.168.2.1/24');
  assert.strictEqual(FM.intToIp(r.lo), '192.168.2.0');
  assert.strictEqual(FM.intToIp(r.hi), '192.168.2.255');
  assert.deepStrictEqual(FM.parseRange('10.0.0.5'), { lo: 167772165, hi: 167772165 });
  assert.strictEqual(FM.parseRange('fe80::/10'), null);
  assert.strictEqual(FM.parseRange('10.0.0.256'), null);
  assert.strictEqual(FM.parseRange('10.0.0.0/33'), null);
});

test('buildModel rejects exports without policies or sites', () => {
  assert.throws(() => FM.buildModel({}), /sites/);
  assert.throws(() => FM.buildModel({ sites: [{ v2: { firewall_zones: [] } }] }), /firewall_policies/);
});

test('tree: zones, VLANs, unnamed device per VLAN, clients only when named', () => {
  const m = model();
  assert.deepStrictEqual(m.tree.map(z => z.name), ['Lan', 'Servers', 'External']);
  const home = m.tree[0].vlans[0];
  assert.strictEqual(home.name, 'Home');
  assert.deepStrictEqual(home.leaves.map(l => l.label).sort(), ['10.0.1.50', MAC, 'other devices']);
  assert.deepStrictEqual(m.tree[1].vlans[0].leaves.map(l => l.label), ['other devices']); // no clients named there
  // WAN network is not a VLAN; External gets a single placeholder entry
  assert.strictEqual(m.tree[2].vlans.length, 1);
  assert.strictEqual(m.tree[2].vlans[0].leaves[0].label, 'all devices');
});

test('unnamed device follows the zone default', () => {
  const m = model();
  const e = FM.effect(m, leaf(m, 'other:' + N.home), leaf(m, 'other:' + N.srv));
  assert.strictEqual(e.state, 'block');
});

test('port-limited client rule gives Policies on top of a Block default', () => {
  const m = model();
  const e = FM.effect(m, leaf(m, 'mac:' + MAC.toLowerCase()), leaf(m, 'other:' + N.srv));
  assert.strictEqual(e.state, 'policies');
  assert.strictEqual(e.base, 'block');
  assert.strictEqual(e.count, 1);
});

test('rule covering all traffic from a named host wins over the default', () => {
  const m = model();
  const host = m.tree[0].vlans[0].leaves.find(l => l.ip !== null);
  assert.strictEqual(FM.effect(m, host, leaf(m, 'other:' + N.srv)).state, 'allow');
});

test('allow-all rule makes Allow all; disabled and return-only rules are ignored', () => {
  const m = model();
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.home), leaf(m, 'other:' + zoneExt(m))).state, 'allow');
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.srv), leaf(m, 'other:' + zoneExt(m))).state, 'block'); // disabled block ignored -> default block
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.srv), leaf(m, 'other:' + N.home)).state, 'block'); // return-only allow ignored
});
const zoneExt = () => Z.ext;

test('two devices in the same VLAN are not routed', () => {
  const m = model();
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.home), leaf(m, 'mac:' + MAC.toLowerCase())).state, 'same');
});

test('aggregate: uniform cells stay uniform, mixed cells become Policies', () => {
  const m = model();
  const home = m.tree[0].vlans[0], srv = m.tree[1].vlans[0];
  const mixed = FM.aggregate(m, home.leaves, srv.leaves);
  assert.strictEqual(mixed.state, 'policies');
  assert.strictEqual(mixed.base, 'mixed'); // block, block-with-policy, allow
  const uniform = FM.aggregate(m, srv.leaves, m.tree[0].vlans[0].leaves.slice(0, 1));
  assert.strictEqual(uniform.state, 'block');
});

test('an IP rule covering a whole subnet applies to the unnamed device of that VLAN', () => {
  const d = fixture();
  d.sites[0].v2.firewall_policies.unshift(
    pol('isolate lan', 20000, { zone_id: Z.lan, matching_target: 'IP', ips: ['10.0.1.0/24'] }, { zone_id: Z.ext }, { action: 'BLOCK' }));
  const m = FM.buildModel(d);
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.home), leaf(m, 'other:' + Z.ext)).state, 'allow'); // 10001 'lan to internet' comes first
  d.sites[0].v2.firewall_policies.find(p => p.name === 'isolate lan').index = 9000;
  const m2 = FM.buildModel(d);
  assert.strictEqual(FM.effect(m2, leaf(m2, 'other:' + N.home), leaf(m2, 'other:' + Z.ext)).state, 'block');
});

test('real export: documented cells', { skip: !fs.existsSync(__dirname + '/unifi_audit_2026-12-20.json') }, () => {
  const m = FM.buildModel(JSON.parse(fs.readFileSync(__dirname + '/unifi_audit_2026-12-20.json', 'utf8')));
  const zone = n => m.tree.find(z => z.name === n);
  const agg = (a, b) => FM.aggregate(m, FM.leavesOfZone(zone(a)), FM.leavesOfZone(zone(b)));
  assert.strictEqual(agg('IoT', 'Storage & Servers').state, 'policies');
  assert.strictEqual(agg('Storage & Servers', 'Management').state, 'block');
  const macs = new Set(m.tree.flatMap(z => FM.leavesOfZone(z)).filter(l => l.mac).map(l => l.mac));
  assert.strictEqual(macs.size, 6); // 7 MAC references, one MAC used by two rules
});
