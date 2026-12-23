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
const dflt = (a, b, action) => pol(`default ${a}>${b}`, 2147483647, { zone_id: a }, { zone_id: b }, { action, predefined: true });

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
const vlans = (m, zone) => m.tree.find(z => z.name === zone).vlans;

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
  assert.deepStrictEqual(m.tree.map(z => z.name), ['External', 'Lan', 'Servers']);
  const home = vlans(m, 'Lan')[0];
  assert.strictEqual(home.name, 'Home');
  assert.deepStrictEqual(home.leaves.map(l => l.label).sort(), ['10.0.1.50', MAC, 'Default']);
  assert.deepStrictEqual(vlans(m, 'Servers')[0].leaves.map(l => l.label), ['Default']); // no clients named there
  // WAN network is not a VLAN; External gets a single placeholder entry
  assert.strictEqual(vlans(m, 'External').length, 1);
  assert.strictEqual(vlans(m, 'External')[0].leaves[0].label, 'all devices');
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
  const host = vlans(m, 'Lan')[0].leaves.find(l => l.ip !== null);
  assert.strictEqual(FM.effect(m, host, leaf(m, 'other:' + N.srv)).state, 'allow');
});

test('allow-all rule makes Allow all; disabled rules are ignored', () => {
  const m = model();
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.home), leaf(m, 'other:' + zoneExt(m))).state, 'allow');
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.srv), leaf(m, 'other:' + zoneExt(m))).state, 'block'); // disabled block ignored -> default block
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.srv), leaf(m, 'other:' + N.home)).state, 'return'); // new connections blocked, replies allowed
});
const zoneExt = () => Z.ext;

test('a block ahead of the return rule wins over it', () => {
  const d = fixture();
  d.sites[0].v2.firewall_policies.push(pol('block all', 0, { zone_id: Z.srv }, { zone_id: Z.lan }, { action: 'BLOCK' }));
  const m = FM.buildModel(d);
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.srv), leaf(m, 'other:' + N.home)).state, 'block');
});

test('exported clients appear only where a policy names them, per side, by name', () => {
  const d = fixture();
  d.sites[0].legacy.clients = [{ mac: 'AA:BB:CC:00:00:02', network_id: N.srv, ip: '10.0.2.9', hostname: 'nas' }];
  assert.deepStrictEqual(vlans(FM.buildModel(d), 'Servers')[0].leaves.map(l => l.label), ['Default']); // not named
  d.sites[0].v2.firewall_policies.push(pol('to nas', 100, { zone_id: Z.lan },
    { zone_id: Z.srv, matching_target: 'CLIENT', client_macs: ['aa:bb:cc:00:00:02'] }));
  const v = vlans(FM.buildModel(d), 'Servers')[0];
  assert.deepStrictEqual(FM.leavesOfVlan(v, 'dst').map(l => l.label), ['Default', 'nas']);
  assert.deepStrictEqual(FM.leavesOfVlan(v, 'src').map(l => l.label), ['Default']);
});

test('zones follow the fixed order, unlisted ones last', () => {
  const d = fixture();
  d.sites[0].v2.firewall_zones = ['Hotspot', 'Custom', 'Internal', 'External'].map(n => ({ _id: n, name: n }));
  d.sites[0].v2.firewall_policies = [];
  assert.deepStrictEqual(FM.buildModel(d).tree.map(z => z.name), ['External', 'Internal', 'Hotspot', 'Custom']);
});

test('a client has an explicit rule only for the combinations a rule names it in', () => {
  const m = model();
  const client = leaf(m, 'mac:' + MAC.toLowerCase());
  assert.strictEqual(FM.hasExplicitRule(m, client, leaf(m, 'other:' + N.srv)), true);
  assert.strictEqual(FM.hasExplicitRule(m, client, leaf(m, 'other:' + Z.ext)), false); // only zone-wide rules
  assert.strictEqual(FM.hasExplicitRule(m, leaf(m, 'other:' + N.home), leaf(m, 'other:' + N.srv)), false);
});

test('a rule covered by an earlier one is unreachable; a narrower earlier rule does not hide it', () => {
  const build = (first, second) => {
    const d = fixture();
    d.sites[0].v2.firewall_policies.push(
      pol('first', 100, { zone_id: Z.srv }, Object.assign({ zone_id: Z.ext }, first), { action: 'BLOCK' }),
      pol('second', 200, { zone_id: Z.srv }, Object.assign({ zone_id: Z.ext }, second)));
    const m = FM.buildModel(d);
    return { m, names: [...m.unreachable.keys()].map(p => p.name) };
  };
  const ports = port => ({ port_matching_type: 'SPECIFIC', port });
  assert.deepStrictEqual(build({}, ports('22')).names, ['second']);
  assert.deepStrictEqual(build(ports('20-30,443'), ports('22,443')).names, ['second']);
  assert.deepStrictEqual(build(ports('22'), ports('22,80')).names, []);
  assert.deepStrictEqual(build(ports('22'), {}).names, []);
  const { m } = build({}, {});
  const found = FM.flaggedFor(m, leaf(m, 'other:' + N.srv), leaf(m, 'other:' + Z.ext));
  assert.deepStrictEqual(found.map(p => p.name), ['first', 'second']); // first: redundant
  const narrow = build(ports('22'), ports('22')).m;
  assert.strictEqual(FM.effect(narrow, leaf(narrow, 'other:' + N.srv), leaf(narrow, 'other:' + Z.ext)).applied.some(a => a.p.name === 'second'), false);
});

test('rules behind a catch-all are still listed for the combination', () => {
  const d = fixture();
  d.sites[0].v2.firewall_policies.push(pol('block all', 100, { zone_id: Z.srv }, { zone_id: Z.ext }, { action: 'BLOCK' }));
  const m = FM.buildModel(d);
  const S = leaf(m, 'other:' + N.srv), D = leaf(m, 'other:' + Z.ext);
  assert.deepStrictEqual(FM.effect(m, S, D).applied.map(a => a.p.name), ['block all']);
  assert.deepStrictEqual(FM.rulesFor(m, S, D).map(p => p.name), ['block all', 'default zone-srv>zone-ext']);
});

test('a user rule that a later rule with the same action already provides is redundant', () => {
  const names = (...extra) => {
    const d = fixture();
    d.sites[0].v2.firewall_policies.push(...extra);
    return [...FM.buildModel(d).redundant.keys()].map(p => p.name).filter(n => n !== 'lan to internet'); // redundant in the fixture
  };
  const rule = (name, index, action, dst = {}) => pol(name, index, { zone_id: Z.srv }, Object.assign({ zone_id: Z.ext }, dst), { action });
  const ssh = { port_matching_type: 'SPECIFIC', port: '22' };
  const web = { port_matching_type: 'SPECIFIC', port: '443' };
  assert.deepStrictEqual(names(rule('block ssh', 100, 'BLOCK', ssh)), ['block ssh']); // default already blocks
  assert.deepStrictEqual(names(rule('allow ssh', 100, 'ALLOW', ssh)), []);
  // an allow in between matters only if it can take the same traffic
  assert.deepStrictEqual(names(rule('block ssh', 100, 'BLOCK', ssh), rule('allow web', 200, 'ALLOW', web)), ['block ssh']);
  assert.deepStrictEqual(names(rule('block ssh', 100, 'BLOCK', ssh), rule('allow all', 200, 'ALLOW')), []);
});

test('a gateway address named by a rule is not listed as a client', () => {
  const d = fixture();
  d.sites[0].v2.firewall_policies.push(pol('to gateway', 100, { zone_id: Z.lan },
    { zone_id: Z.srv, matching_target: 'IP', ips: ['10.0.2.1'] }));
  assert.deepStrictEqual(vlans(FM.buildModel(d), 'Servers')[0].leaves.map(l => l.label), ['Default']);
});

test('trust levels are guessed from names and can be overridden', () => {
  const m = model();
  assert.strictEqual(m.trust.get(N.home), 'trusted');
  assert.strictEqual(m.trust.get('zone:' + Z.ext), 'untrusted');
  FM.setTrust(m, { [N.home]: 'limited', [N.srv]: 'nonsense' });
  assert.strictEqual(m.trust.get(N.home), 'limited');
  assert.strictEqual(m.trust.get(N.srv), 'protected'); // zone 'Servers'
});

test('upward access: amber for a specific allow, red when broadly open, nothing downward or blocked', () => {
  const m = model();
  FM.setTrust(m, { [N.home]: 'limited' });
  const home = leaf(m, 'other:' + N.home), srv = leaf(m, 'other:' + N.srv);
  assert.strictEqual(FM.upward(m, home, srv), null); // blocked
  assert.strictEqual(FM.upward(m, leaf(m, 'mac:' + MAC.toLowerCase()), srv), 'amber'); // ssh only
  assert.strictEqual(FM.upward(m, m.tree.find(z => z.name === 'Lan').vlans[0].leaves.find(l => l.ip !== null), srv), 'red');
  assert.strictEqual(FM.upward(m, srv, home), null); // downward
});

test('gateway: only untrusted or limited devices reaching SSH or the web UI are flagged', () => {
  const flag = block => {
    const d = fixture();
    d.sites[0].v2.firewall_zones.push({ _id: 'gw', name: 'Gateway' });
    d.sites[0].legacy.firewall_groups = [{ _id: 'g', group_type: 'port-group', group_members: ['22', '80', '443'] }];
    d.sites[0].v2.firewall_policies.push(dflt(Z.lan, 'gw', 'ALLOW'));
    if (block) d.sites[0].v2.firewall_policies.push(pol('no admin', 100, { zone_id: Z.lan },
      { zone_id: 'gw', port_matching_type: 'OBJECT', port_group_id: 'g' }, { action: 'BLOCK', protocol: 'tcp' }));
    const m = FM.buildModel(d);
    FM.setTrust(m, { [N.home]: 'limited' });
    return FM.upward(m, leaf(m, 'other:' + N.home), leaf(m, 'other:gw'));
  };
  assert.strictEqual(flag(false), 'red');
  assert.strictEqual(flag(true), null);
});

test('protected: specific access from trusted is normal, and connections out to trusted are flagged', () => {
  const m = model();
  const client = leaf(m, 'mac:' + MAC.toLowerCase()), srv = leaf(m, 'other:' + N.srv);
  const host = m.tree.find(z => z.name === 'Lan').vlans[0].leaves.find(l => l.ip !== null);
  assert.strictEqual(FM.upward(m, client, srv), null); // trusted -> protected, ssh only
  assert.strictEqual(FM.upward(m, host, srv), 'red'); // everything allowed
  const d = fixture();
  d.sites[0].v2.firewall_policies.push(pol('srv out', 100, { zone_id: Z.srv }, { zone_id: Z.lan }));
  const out = FM.buildModel(d);
  assert.strictEqual(FM.upward(out, leaf(out, 'other:' + N.srv), leaf(out, 'other:' + N.home)), 'red');
});

test('an intended finding stops counting until the rules behind it change', () => {
  const run = (port, intended) => {
    const d = fixture();
    d.sites[0].v2.firewall_policies.find(p => p.name === 'ssh from client').destination.port = port;
    const m = FM.buildModel(d);
    FM.setTrust(m, { [N.home]: 'limited' });
    m.intended = new Set(intended);
    return FM.upwardFor(m, [leaf(m, 'mac:' + MAC.toLowerCase())], [leaf(m, 'other:' + N.srv)]);
  };
  const first = run('22');
  assert.strictEqual(first.severity, 'amber');
  const keys = first.pairs.map(p => p.key);
  assert.strictEqual(run('22', keys).severity, null);
  assert.strictEqual(run('22,23', keys).severity, 'amber');
});

test('two devices in the same VLAN are not routed', () => {
  const m = model();
  assert.strictEqual(FM.effect(m, leaf(m, 'other:' + N.home), leaf(m, 'mac:' + MAC.toLowerCase())).state, 'same');
});

test('aggregate: uniform cells stay uniform, mixed cells become Policies', () => {
  const m = model();
  const home = vlans(m, 'Lan')[0], srv = vlans(m, 'Servers')[0];
  const mixed = FM.aggregate(m, home.leaves, srv.leaves);
  assert.strictEqual(mixed.state, 'policies');
  assert.strictEqual(mixed.base, 'mixed'); // block, block-with-policy, allow
  const uniform = FM.aggregate(m, srv.leaves, vlans(m, 'Lan')[0].leaves.slice(0, 1));
  assert.strictEqual(uniform.state, 'return');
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
