/* Firewall policy matrix logic. Pure functions, no DOM, no network.
 * Loaded by firewall_matrix.html (global FirewallMatrix) and by test_matrix.js (require). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.FirewallMatrix = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------------------------------------------------------------- IPv4 --

  function ipv4ToInt(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s).trim());
    if (!m) return null;
    let n = 0;
    for (let i = 1; i <= 4; i++) {
      const o = Number(m[i]);
      if (o > 255) return null;
      n = n * 256 + o;
    }
    return n;
  }

  // "10.0.0.0/8", "10.0.0.5", "10.0.0.1-10.0.0.9" -> {lo, hi}; anything else (IPv6) -> null
  function parseRange(s) {
    if (typeof s !== 'string') return null;
    if (s.includes('-')) {
      const [a, b] = s.split('-');
      const lo = ipv4ToInt(a), hi = ipv4ToInt(b);
      return lo === null || hi === null || hi < lo ? null : { lo, hi };
    }
    const [a, p] = s.split('/');
    const base = ipv4ToInt(a);
    if (base === null) return null;
    const len = p === undefined ? 32 : Number(p);
    if (!Number.isInteger(len) || len < 0 || len > 32) return null;
    const size = Math.pow(2, 32 - len);
    const lo = Math.floor(base / size) * size;
    return { lo, hi: lo + size - 1 };
  }

  const intToIp = n => [24, 16, 8, 0].map(sh => Math.floor(n / Math.pow(2, sh)) % 256).join('.');

  // -------------------------------------------------------- unreachable --
  // A rule is unreachable when one earlier rule for the same zone pair matches all of its
  // traffic. Conservative: anything that cannot be proven covered is treated as reachable.

  const sameJson = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const subset = (a, b) => a.length > 0 && a.every(x => b.includes(x));
  const within = (r, ranges) => !!r && ranges.some(o => !!o && o.lo <= r.lo && o.hi >= r.hi);

  function parsePorts(s) {
    return String(s || '').split(',').map(part => {
      const m = /^\s*(\d+)(?:\s*-\s*(\d+))?\s*$/.exec(part);
      return m ? { lo: Number(m[1]), hi: Number(m[2] || m[1]) } : null;
    });
  }

  function portsCover(a, b) {
    if (portsAny(a)) return true;
    if (portsAny(b) || !!a.match_opposite_ports !== !!b.match_opposite_ports) return false;
    if (a.port_matching_type !== b.port_matching_type) return false;
    if (a.port_matching_type === 'OBJECT') return !!a.port_group_id && a.port_group_id === b.port_group_id;
    if (a.match_opposite_ports) return a.port === b.port;
    const outer = parsePorts(a.port);
    return parsePorts(b.port).every(r => within(r, outer));
  }

  function targetCovers(a, b, nets, macNet) {
    if (a.matching_target === 'ANY') return true;
    const field = { NETWORK: ['network_ids', 'match_opposite_networks'], CLIENT: ['client_macs', 'match_opposite_clients'],
      IP: ['ips', 'match_opposite_ips'], WEB: ['web_domains'] };
    const opposite = s => Object.values(field).some(f => f[1] && s[f[1]]);
    const [list] = field[a.matching_target] || [];
    if (opposite(a) || opposite(b)) {
      return !!list && a.matching_target === b.matching_target && opposite(a) === opposite(b) && sameJson(a[list], b[list]);
    }
    const ips = (b.ips || []);
    if (a.matching_target === 'IP') {
      const outer = (a.ips || []).map(parseRange);
      if (b.matching_target === 'IP') return ips.length > 0 && ips.every(s => (a.ips || []).includes(s) || within(parseRange(s), outer));
      return false;
    }
    if (a.matching_target === 'NETWORK') {
      const ids = a.network_ids || [];
      if (b.matching_target === 'NETWORK') return subset(b.network_ids || [], ids);
      if (b.matching_target === 'CLIENT') return subset((b.client_macs || []).map(x => macNet.get(lower(x))), ids);
      const outer = nets.filter(n => ids.includes(n.id)).map(n => n.range);
      return b.matching_target === 'IP' && ips.length > 0 && ips.every(s => within(parseRange(s), outer));
    }
    if (!list || a.matching_target !== b.matching_target) return false;
    return subset((b[list] || []).map(lower), (a[list] || []).map(lower));
  }

  const STATES = ['NEW', 'ESTABLISHED', 'RELATED', 'INVALID'];
  function statesOf(p) {
    if (p.connection_state_type === 'CUSTOM') return p.connection_states || [];
    return isReturnOnly(p) ? ['ESTABLISHED', 'RELATED'] : STATES;
  }

  function covers(a, b, nets, macNet) {
    const protocol = a.protocol === 'all' || (a.protocol === b.protocol && !!a.match_opposite_protocol === !!b.match_opposite_protocol) ||
      (a.protocol === 'tcp_udp' && !a.match_opposite_protocol && !b.match_opposite_protocol && ['tcp', 'udp'].includes(b.protocol));
    const any = v => !v || v === 'ANY' || v === 'BOTH';
    return protocol &&
      (any(a.ip_version) || a.ip_version === b.ip_version) &&
      (any(a.icmp_typename) || a.icmp_typename === b.icmp_typename) &&
      (any(a.icmp_v6_typename) || a.icmp_v6_typename === b.icmp_v6_typename) &&
      (!a.match_ip_sec || !!b.match_ip_sec) &&
      (!a.schedule || !a.schedule.mode || a.schedule.mode === 'ALWAYS' || sameJson(a.schedule, b.schedule)) &&
      subset(statesOf(b), statesOf(a)) &&
      ['source', 'destination'].every(k => targetCovers(a[k], b[k], nets, macNet) && portsCover(a[k], b[k]));
  }

  // Can both rules match the same traffic? Answers true unless they are provably disjoint.
  function overlaps(a, b) {
    const protos = p => p.protocol === 'all' || p.match_opposite_protocol ? null : p.protocol === 'tcp_udp' ? ['tcp', 'udp'] : [p.protocol];
    const disjoint = (x, y) => !!x && !!y && !x.some(v => y.includes(v));
    if (disjoint(protos(a), protos(b)) || disjoint(statesOf(a), statesOf(b))) return false;
    if ([a.ip_version, b.ip_version].sort().join() === 'IPV4,IPV6') return false;
    return ['source', 'destination'].every(k => {
      const s = a[k], t = b[k];
      if (!portsAny(s) && !portsAny(t) && !s.match_opposite_ports && !t.match_opposite_ports &&
        s.port_matching_type === 'SPECIFIC' && t.port_matching_type === 'SPECIFIC') {
        const x = parsePorts(s.port), y = parsePorts(t.port);
        if (x.every(Boolean) && y.every(Boolean) && !x.some(r => y.some(o => r.lo <= o.hi && r.hi >= o.lo))) return false;
      }
      if (s.matching_target !== t.matching_target) return true;
      if (s.matching_target === 'CLIENT' && !s.match_opposite_clients && !t.match_opposite_clients) {
        return !disjoint((s.client_macs || []).map(lower), (t.client_macs || []).map(lower));
      }
      if (s.matching_target === 'NETWORK' && !s.match_opposite_networks && !t.match_opposite_networks) {
        return !disjoint(s.network_ids || [], t.network_ids || []);
      }
      if (s.matching_target === 'IP' && !s.match_opposite_ips && !t.match_opposite_ips) {
        const x = (s.ips || []).map(parseRange), y = (t.ips || []).map(parseRange);
        return !(x.every(Boolean) && y.every(Boolean) && !x.some(r => y.some(o => r.lo <= o.hi && r.hi >= o.lo)));
      }
      return true;
    });
  }

  const onlyInvalid = p => statesOf(p).join() === 'INVALID';

  // Map of redundant policy -> the later policy that would do the same without it: a later rule
  // with the same action covers it, and no rule in between with another action can take any of
  // its traffic. Rules that only drop invalid packets are disregarded.
  function findRedundant(byPair, nets, macNet, unreachable) {
    const out = new Map();
    for (const rules of byPair.values()) {
      const live = rules.filter(p => !unreachable.has(p));
      live.forEach((p, i) => {
        if (p.predefined) return;
        for (const q of live.slice(i + 1)) {
          if (q.action === p.action) {
            if (covers(q, p, nets, macNet)) { out.set(p, q); break; }
          } else if (!onlyInvalid(q) && overlaps(q, p)) break;
        }
      });
    }
    return out;
  }

  // Map of unreachable policy -> the earlier policy that covers it. Predefined rules are not
  // reported: they cannot be edited, and user rules are expected to override them.
  function findUnreachable(byPair, nets, macNet) {
    const out = new Map();
    for (const rules of byPair.values()) {
      rules.forEach((p, i) => {
        if (p.predefined) return;
        const by = rules.slice(0, i).find(a => covers(a, p, nets, macNet));
        if (by) out.set(p, by);
      });
    }
    return out;
  }

  // Every rule that targets traffic from S to D, whether or not evaluation gets that far.
  function rulesFor(model, S, D) {
    if (S.netId && S.netId === D.netId) return [];
    return (model.byPair.get(S.zoneId + '>' + D.zoneId) || []).filter(p =>
      matchSide(p.source, S) !== 'none' && matchSide(p.destination, D) !== 'none');
  }

  // The user's rules for S -> D that are unreachable or redundant.
  const flaggedFor = (model, S, D) => rulesFor(model, S, D).filter(p => model.unreachable.has(p) || model.redundant.has(p));

  // --------------------------------------------------------------- trust --

  const LEVELS = ['untrusted', 'limited', 'trusted', 'protected', 'admin']; // lowest first
  const IOT_VENDOR_RE = /sonos|miele|liebherr|philips lighting|signify|ajax|espressif|tuya|shelly|ring llc|nest labs/i;
  const UNTRUSTED_NAME_RE = /guest|hotspot/i;
  const LIMITED_NAME_RE = /iot|internet.?of.?things|unsecure|untrusted|camera|security|dmz/i;
  const ADMIN_NAME_RE = /management|mgmt/i;
  const PROTECTED_NAME_RE = /server|storage|\bsrv\b|\bnas\b|backup/i;

  // A first guess only; the user corrects it on the Networks page.
  function guessTrust(zoneName, net, vendors) {
    const names = zoneName + ' ' + (net ? net.name : '');
    if (lower(zoneName) === 'external' || UNTRUSTED_NAME_RE.test(names) || (net && net.guest)) return 'untrusted';
    if (lower(zoneName) === 'gateway' || ADMIN_NAME_RE.test(names)) return 'admin';
    if (LIMITED_NAME_RE.test(names)) return 'limited';
    if (PROTECTED_NAME_RE.test(names)) return 'protected';
    const iot = vendors.filter(v => IOT_VENDOR_RE.test(v)).length;
    return iot * 2 > vendors.length ? 'limited' : 'trusted';
  }

  // One entry per network, plus one per zone that has no network of its own.
  function guessAll(zones, nets, vendorsByNet) {
    const out = new Map();
    for (const z of zones) {
      const own = nets.filter(n => n.zoneId === z.id);
      for (const n of own) out.set(n.id, guessTrust(z.name, n, vendorsByNet.get(n.id) || []));
      if (!own.length) out.set('zone:' + z.id, guessTrust(z.name, null, []));
    }
    return out;
  }

  // overrides: {key: level} chosen by the user; anything else keeps the guess.
  function setTrust(model, overrides) {
    model.trust = new Map([...model.guesses].map(([k, v]) => [k, overrides && LEVELS.includes(overrides[k]) ? overrides[k] : v]));
  }

  function levelOf(model, leaf) {
    const key = leaf.netId || 'zone:' + leaf.zoneId;
    if (model.trust.has(key)) return LEVELS.indexOf(model.trust.get(key));
    // Listed directly under a zone with several networks: assume the least trusted of them.
    return Math.min(...model.nets.filter(n => n.zoneId === leaf.zoneId).map(n => LEVELS.indexOf(model.trust.get(n.id))));
  }

  // ------------------------------------------------------- upward access --

  const ADMIN_PORTS = [22, 80, 443]; // SSH and the web interface

  function portMatches(model, side, port) {
    if (portsAny(side)) return true;
    const list = side.port_matching_type === 'OBJECT' ? model.portGroups.get(side.port_group_id) : side.port;
    if (list === undefined) return false;
    return parsePorts(list).some(r => r && port >= r.lo && port <= r.hi) !== !!side.match_opposite_ports;
  }

  // Can S open a new TCP connection to this port on D?
  function reachesPort(model, S, D, port) {
    for (const p of model.byPair.get(S.zoneId + '>' + D.zoneId) || []) {
      if (!['all', 'tcp', 'tcp_udp'].includes(p.protocol) || p.ip_version === 'IPV6' || !statesOf(p).includes('NEW')) continue;
      const ms = matchSide(p.source, S), md = matchSide(p.destination, D);
      if (ms === 'none' || md === 'none' || !portsAny(p.source) || !portMatches(model, p.destination, port)) continue;
      if (!isBlockAction(p.action)) return true;
      if (ms === 'all' && md === 'all') return false;
    }
    return true; // no rule in the export decides it: allow is assumed, as elsewhere
  }

  // New connections from a less trusted S into a more trusted D: 'red' (broadly open),
  // 'amber' (specific traffic only) or null. Protected (servers) differs in two ways: specific
  // access from Trusted is normal use, and Protected opening connections to Trusted is flagged,
  // because that is the path a compromised server would take. The gateway serves DNS, DHCP and the like to
  // everyone, so there only untrusted or limited devices reaching SSH or the web UI count.
  function upward(model, S, D) {
    const from = levelOf(model, S), to = levelOf(model, D);
    const trusted = LEVELS.indexOf('trusted'), guarded = LEVELS.indexOf('protected');
    const outOfProtected = from === guarded && to === trusted;
    if (!(from < to) && !outOfProtected) return null;
    const e = effect(model, S, D);
    if (e.state === 'same') return null;
    if (lower(model.zoneById.get(D.zoneId).name) === 'gateway') {
      if (from > LEVELS.indexOf('limited')) return null;
      if (e.state === 'allow') return 'red';
      return ADMIN_PORTS.some(port => reachesPort(model, S, D, port)) ? 'amber' : null;
    }
    if (e.state === 'allow' || (e.state === 'policies' && e.base === 'allow')) return 'red';
    const opens = e.state === 'policies' && e.deciding.some(p => !isBlockAction(p.action) && statesOf(p).includes('NEW'));
    return opens && !(from === trusted && to === guarded) ? 'amber' : null;
  }

  // ------------------------------------------------------------ intended --
  // The user can mark a finding as intended. The key includes the rules behind it, so the
  // finding comes back if they, or the severity, change.

  const ruleShape = p => [p._id, p.action, p.protocol, p.connection_state_type, p.source, p.destination];
  const ruleKey = p => 'rule:' + JSON.stringify(ruleShape(p));
  function accessKey(model, s, d, severity) {
    const allows = effect(model, s, d).applied.filter(a => !isBlockAction(a.p.action) && a.role !== 'return');
    return 'access:' + JSON.stringify([s.id, d.id, severity, allows.map(a => ruleShape(a.p))]);
  }

  // Worst upward access among all leaf pairs behind a cell, with the pairs concerned.
  // Pairs marked as intended are returned, but do not count towards the severity.
  function upwardFor(model, sLeaves, dLeaves) {
    const pairs = [];
    for (const s of sLeaves) for (const d of dLeaves) {
      const severity = upward(model, s, d);
      if (!severity) continue;
      const key = accessKey(model, s, d, severity);
      pairs.push({ s, d, severity, key, intended: model.intended.has(key) });
    }
    const open = pairs.filter(p => !p.intended);
    const severity = open.some(p => p.severity === 'red') ? 'red' : open.length ? 'amber' : null;
    return { severity, pairs };
  }

  // --------------------------------------------------------------- model --

  const lower = s => String(s).toLowerCase();
  const isBlockAction = a => a !== 'ALLOW';
  const isReturnOnly = p => p.connection_state_type === 'RESPOND_ONLY';

  const ZONE_ORDER = ['external', 'gateway', 'dmz', 'vpn', 'management', 'security',
    'storage & servers', 'internal', 'iot', 'hotspot'];
  // Unlisted (custom) zones go last, in export order.
  const zoneRank = z => { const i = ZONE_ORDER.indexOf(lower(z.name)); return i < 0 ? ZONE_ORDER.length : i; };

  function buildModel(data) {
    const site = data && Array.isArray(data.sites) ? data.sites[0] : null;
    if (!site) throw new Error('No sites[0] in the export.');
    const v2 = site.v2 || {};
    if (!Array.isArray(v2.firewall_policies)) throw new Error('Missing sites[0].v2.firewall_policies.');
    if (!Array.isArray(v2.firewall_zones)) throw new Error('Missing sites[0].v2.firewall_zones.');
    const legacy = site.legacy || {};
    const warnings = [];

    const zones = v2.firewall_zones.map(z => ({ id: z._id, name: z.name, networkIds: z.network_ids || [] }))
      .sort((a, b) => zoneRank(a) - zoneRank(b));
    const zoneById = new Map(zones.map(z => [z.id, z]));

    const nets = (Array.isArray(legacy.networks) ? legacy.networks : [])
      .filter(n => n.purpose !== 'wan')
      .map(n => {
        const z = zones.find(zz => zz.networkIds.includes(n._id));
        const zoneId = z ? z.id : n.firewall_zone_id;
        const range = parseRange(n.ip_subnet);
        return { id: n._id, name: n.name, vlan: n.vlan_enabled === false ? null : (n.vlan ?? null), zoneId, range,
          subnet: n.ip_subnet || null, guest: n.purpose === 'guest', dhcpGuard: n.dhcpguard_enabled };
      })
      .filter(n => zoneById.has(n.zoneId));
    const netById = new Map(nets.map(n => [n.id, n]));
    const allNetIds = new Set((Array.isArray(legacy.networks) ? legacy.networks : []).map(n => n._id));

    // Usable policies: enabled, both zones known.
    const policies = [];
    const unknownZone = new Set();
    v2.firewall_policies.forEach((p, order) => {
      if (!p.enabled) return;
      const sz = p.source && p.source.zone_id, dz = p.destination && p.destination.zone_id;
      if (!zoneById.has(sz) || !zoneById.has(dz)) { unknownZone.add(p.name); return; }
      for (const side of [p.source, p.destination]) {
        for (const id of side.network_ids || []) {
          if (!allNetIds.has(id)) warnings.push(`Policy "${p.name}" references unknown network ${id}.`);
        }
      }
      policies.push(Object.assign({}, p, { _order: order }));
    });
    unknownZone.forEach(n => warnings.push(`Policy "${n}" references an unknown zone and was skipped.`));
    policies.sort((a, b) => (a.index - b.index) || (a._order - b._order));
    const byPair = new Map();
    for (const p of policies) {
      const k = p.source.zone_id + '>' + p.destination.zone_id;
      if (!byPair.has(k)) byPair.set(k, []);
      byPair.get(k).push(p);
    }

    // Clients: only those a policy names, as source (rows) and/or destination (columns).
    // The export's client list (--clients) supplies their name, network and address.
    const known = new Map();
    for (const c of Array.isArray(legacy.clients) ? legacy.clients : []) {
      const net = netById.get(c.network_id);
      if (!net || !c.mac) continue;
      const mac = lower(c.mac);
      known.set(mac, { key: 'mac:' + mac, zoneId: net.zoneId, netId: net.id, mac, ip: ipv4ToInt(c.ip || c.last_ip || ''), name: c.name || c.hostname || null });
    }
    const clients = new Map();
    const addClient = (props, flag) => {
      if (!clients.has(props.key)) clients.set(props.key, Object.assign({ netId: null, name: null, src: false, dst: false }, props));
      clients.get(props.key)[flag] = true;
    };
    const multicast = n => n >= ipv4ToInt('224.0.0.0') && n <= ipv4ToInt('239.255.255.255');
    // The console's own address on each network (the host part of ip_subnet) is not a client.
    const gatewayIps = new Set((Array.isArray(legacy.networks) ? legacy.networks : [])
      .map(n => ipv4ToInt(String(n.ip_subnet || '').split('/')[0])).filter(ip => ip !== null));
    for (const p of policies) {
      for (const [side, flag] of [[p.source, 'src'], [p.destination, 'dst']]) {
        if (side.matching_target === 'CLIENT' && !side.match_opposite_clients) {
          for (const raw of side.client_macs || []) {
            const mac = lower(raw);
            addClient(known.get(mac) || { key: 'mac:' + mac, zoneId: side.zone_id, mac, ip: null }, flag);
          }
        } else if (side.matching_target === 'IP' && !side.match_opposite_ips) {
          for (const s of side.ips || []) {
            const r = parseRange(s);
            if (!r || r.lo !== r.hi || multicast(r.lo) || gatewayIps.has(r.lo)) continue;
            const match = [...known.values()].find(c => c.ip === r.lo && c.zoneId === side.zone_id);
            addClient(match || { key: 'ip:' + r.lo, zoneId: side.zone_id, mac: null, ip: r.lo }, flag);
          }
        }
      }
    }

    const tree = buildTree(zones, nets, clients);
    const macNet = new Map([...known.values()].map(c => [c.mac, c.netId]));
    const unreachable = findUnreachable(byPair, nets, macNet);
    const redundant = findRedundant(byPair, nets, macNet, unreachable);
    const vendorsByNet = new Map(), clientCount = new Map();
    for (const c of Array.isArray(legacy.clients) ? legacy.clients : []) {
      if (!vendorsByNet.has(c.network_id)) vendorsByNet.set(c.network_id, []);
      vendorsByNet.get(c.network_id).push(c.oui || '');
    }
    for (const [id, list] of vendorsByNet) clientCount.set(id, list.length);
    const guesses = guessAll(zones, nets, vendorsByNet);
    const portGroups = new Map((Array.isArray(legacy.firewall_groups) ? legacy.firewall_groups : [])
      .filter(g => g.group_type === 'port-group').map(g => [g._id, (g.group_members || []).join(',')]));
    return { intended: new Set(), guesses, trust: new Map(guesses), portGroups, clientCount, hasClients: Array.isArray(legacy.clients), zones, nets, netById, zoneById, policies, byPair, unreachable, redundant, clients, tree, warnings, meta: site.site || {} };
  }

  function buildTree(zones, nets, clients) {
    const tree = zones.map(z => ({ id: z.id, name: z.name, vlans: [] }));
    const treeZone = new Map(tree.map(t => [t.id, t]));
    for (const n of nets) {
      treeZone.get(n.zoneId).vlans.push({
        id: n.id, netId: n.id, name: n.name, vlan: n.vlan, zoneId: n.zoneId, leaves: [{
          id: 'other:' + n.id, kind: 'other', label: 'Default', zoneId: n.zoneId, netId: n.id, range: n.range, mac: null, ip: null,
        }],
      });
    }
    for (const t of tree) {
      if (t.vlans.length === 0) {
        t.vlans.push({
          id: 'none:' + t.id, netId: null, name: '—', vlan: null, zoneId: t.id, pseudo: true, leaves: [{
            id: 'other:' + t.id, kind: 'other', label: 'all devices', zoneId: t.id, netId: null, range: null, mac: null, ip: null,
          }],
        });
      }
    }
    for (const c of clients.values()) {
      const t = treeZone.get(c.zoneId);
      const real = t.vlans.filter(v => v.netId);
      let vlan = real.find(v => v.netId === c.netId) || null;
      if (!vlan && c.ip !== null) vlan = real.find(v => { const r = nets.find(n => n.id === v.netId).range; return r && c.ip >= r.lo && c.ip <= r.hi; }) || null;
      if (!vlan && real.length === 1) vlan = real[0];
      if (!vlan && real.length === 0) vlan = t.vlans[0];
      if (!vlan) {
        // Several networks and no way to tell which: list the client directly under its zone.
        vlan = t.vlans.find(v => v.direct);
        if (!vlan) { vlan = { id: 'direct:' + t.id, netId: null, name: '', vlan: null, zoneId: t.id, pseudo: true, direct: true, leaves: [] }; t.vlans.push(vlan); }
      }
      const net = nets.find(n => n.id === vlan.netId);
      vlan.leaves.push({
        id: c.key, kind: 'client', label: c.name || (c.mac ? c.mac.toUpperCase() : intToIp(c.ip)), zoneId: c.zoneId,
        netId: vlan.netId, range: net ? net.range : null, mac: c.mac, ip: c.ip, src: c.src, dst: c.dst,
      });
    }
    return tree;
  }

  // side: 'src' (rows) or 'dst' (columns) hides clients no policy names on that side; omit for all.
  const leavesOfVlan = (v, side) => v.leaves.filter(l => !side || l.kind !== 'client' || l[side]);
  const leavesOfZone = (z, side) => z.vlans.flatMap(v => leavesOfVlan(v, side));

  // ------------------------------------------------------------ matching --

  // How much of the leaf's traffic does one side of a policy cover? 'all' | 'some' | 'none'
  function matchSide(t, leaf) {
    if (t.zone_id !== leaf.zoneId) return 'none';
    switch (t.matching_target) {
      case 'ANY':
        return 'all';
      case 'NETWORK': {
        const opp = !!t.match_opposite_networks;
        if (!leaf.netId) return opp ? 'some' : 'none';
        return (new Set(t.network_ids || []).has(leaf.netId) !== opp) ? 'all' : 'none';
      }
      case 'CLIENT': {
        const opp = !!t.match_opposite_clients;
        if (leaf.kind === 'client') {
          if (!leaf.mac) return opp ? 'some' : 'none';
          const hit = (t.client_macs || []).map(lower).includes(leaf.mac);
          return hit !== opp ? 'all' : 'none';
        }
        return opp ? 'all' : 'none'; // unnamed devices are never the named client
      }
      case 'IP': {
        const opp = !!t.match_opposite_ips;
        let ranges = (t.ips || []).map(parseRange).filter(Boolean);
        const hadOther = ranges.length !== (t.ips || []).length;
        let res;
        if (leaf.kind === 'client' && leaf.ip !== null) {
          res = ranges.some(r => leaf.ip >= r.lo && leaf.ip <= r.hi) ? 'all' : 'none';
        } else if (leaf.range) {
          ranges = ranges.filter(r => r.lo !== r.hi); // single hosts are separately named clients
          if (ranges.some(r => r.lo <= leaf.range.lo && r.hi >= leaf.range.hi)) res = 'all';
          else if (ranges.some(r => r.lo <= leaf.range.hi && r.hi >= leaf.range.lo)) res = 'some';
          else res = 'none';
        } else if (leaf.kind === 'client') {
          return 'none'; // address unknown
        } else {
          res = (ranges.length || hadOther) ? 'some' : 'none'; // zone without subnet info
        }
        return opp ? (res === 'all' ? 'none' : res === 'none' ? 'all' : 'some') : res;
      }
      case 'WEB':
        return 'some'; // limited to named domains
      default:
        return 'some';
    }
  }

  const portsAny = s => !s.port_matching_type || s.port_matching_type === 'ANY';

  function coversAllTraffic(p, ms, md) {
    return ms === 'all' && md === 'all' && p.protocol === 'all' && portsAny(p.source) && portsAny(p.destination) &&
      (p.connection_state_type || 'ALL') === 'ALL' && !p.match_ip_sec &&
      !(p.schedule && p.schedule.mode && p.schedule.mode !== 'ALWAYS');
  }

  // Does this side of a policy name the client itself (its MAC or its address)?
  function names(t, leaf) {
    if (leaf.kind !== 'client') return false;
    if (t.matching_target === 'CLIENT') return !t.match_opposite_clients && !!leaf.mac && (t.client_macs || []).map(lower).includes(leaf.mac);
    if (t.matching_target === 'IP') {
      return !t.match_opposite_ips && leaf.ip !== null &&
        (t.ips || []).map(parseRange).some(r => r && r.lo === leaf.ip && r.hi === leaf.ip);
    }
    return false;
  }

  // Is there a rule that names S or D and applies to this combination?
  function hasExplicitRule(model, S, D) {
    return (model.byPair.get(S.zoneId + '>' + D.zoneId) || []).some(p =>
      (names(p.source, S) || names(p.destination, D)) &&
      matchSide(p.source, S) !== 'none' && matchSide(p.destination, D) !== 'none');
  }

  // --------------------------------------------------------------- effect --

  // Net effect of policies for traffic from leaf S to leaf D.
  // state: 'allow' | 'block' | 'return' | 'policies' (with base 'allow'|'block') | 'same'
  // 'return': new connections are blocked, but a return-traffic rule lets replies through.
  function effect(model, S, D) {
    if (S.netId && S.netId === D.netId) return { state: 'same', applied: [], deciding: [] };
    const rules = model.byPair.get(S.zoneId + '>' + D.zoneId) || [];
    const applied = [];
    let terminal = null;
    for (const p of rules) {
      if (model.unreachable.has(p)) continue; // never matches; reported separately
      const ms = matchSide(p.source, S), md = matchSide(p.destination, D);
      if (ms === 'none' || md === 'none') continue;
      // Return-only rules never decide new connections, so they neither end nor narrow the evaluation.
      if (isReturnOnly(p)) { applied.push({ p, role: 'return' }); continue; }
      if (coversAllTraffic(p, ms, md)) { applied.push({ p, role: 'terminal' }); terminal = p; break; }
      applied.push({ p, role: 'narrow' });
    }
    const assumed = !terminal;
    const base = terminal && isBlockAction(terminal.action) ? 'block' : 'allow';
    const deciding = applied.filter(a => a.role === 'narrow' && (isBlockAction(a.p.action) ? 'block' : 'allow') !== base);
    for (const a of applied) if (a.role === 'narrow' && !deciding.includes(a)) a.role = 'redundant';
    if (deciding.length === 0) {
      const returns = base === 'block' && applied.some(a => a.role === 'return' && !isBlockAction(a.p.action));
      return { state: returns ? 'return' : base, applied, deciding: [], assumed };
    }
    return { state: 'policies', base, count: deciding.length, applied, deciding: deciding.map(d => d.p), assumed };
  }

  // Combine the leaf-level effects of every (source leaf, destination leaf) pair.
  function aggregate(model, sLeaves, dLeaves) {
    const cells = [];
    for (const s of sLeaves) for (const d of dLeaves) {
      const e = effect(model, s, d);
      if (e.state !== 'same') cells.push({ s, d, e });
    }
    if (cells.length === 0) return { state: 'same', cells };
    const states = new Set(cells.map(c => c.e.state));
    if (states.size === 1 && !states.has('policies')) return { state: [...states][0], cells };
    if ([...states].every(s => s === 'block' || s === 'return')) return { state: 'return', cells };
    const bases = new Set(cells.map(c => c.e.base || (c.e.state === 'return' ? 'block' : c.e.state)));
    const ids = new Set();
    cells.forEach(c => c.e.deciding.forEach(p => ids.add(p._id + '|' + p.index)));
    return { state: 'policies', base: bases.size === 1 ? [...bases][0] : 'mixed', count: ids.size, cells };
  }

  return { ruleKey, LEVELS, setTrust, upward, upwardFor, parseRange, ipv4ToInt, intToIp, buildModel, matchSide, hasExplicitRule, rulesFor, flaggedFor, effect, aggregate, leavesOfVlan, leavesOfZone };
});
