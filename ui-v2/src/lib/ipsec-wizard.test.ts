import { describe, expect, it } from 'vitest';
import { identityError, type DeviceIface, type Finding, type IpsecHints } from './ipsec';
import {
  CUSTOM_CHOICE,
  addressOptions,
  anchorFindings,
  autoTickLan,
  capabilitySummary,
  designBadge,
  findingSlot,
  linkNode,
  linkSpanLabel,
  pathsBadge,
  phaseBadgeLabel,
  selectChoice,
  worstSeverity,
  egressPeerAddress,
  fallbackHints,
  groupLanes,
  ifaceDetail,
  isPrivateIPv4,
  laneFlagFor,
  laneFlags,
  lanCarriers,
  sanitizeFqdnIdentity,
  toggleLaneGroup,
  trafficMatrix,
} from './ipsec-wizard';

const IFACES: DeviceIface[] = [
  { name: 'wan1', is_lan: false, addresses: [{ ip: '203.0.113.9', cidr: '203.0.113.9/30', public: true }] },
  { name: 'port2', is_lan: true, type_name: 'ethernet', status: 'up', addresses: [{ ip: '192.0.2.1', cidr: '192.0.2.1/25' }] },
  { name: 'port3', is_lan: true, addresses: [{ ip: '192.0.2.129', cidr: '192.0.2.129/25' }] },
  { name: 'port4', is_lan: true, addresses: [] },
];

describe('isPrivateIPv4', () => {
  it('knows the addresses a peer across the internet cannot reach', () => {
    for (const ip of ['10.1.2.3', '172.16.0.1', '172.31.255.254', '192.168.1.1', '100.64.0.1', '100.127.255.254', '127.0.0.1', '169.254.1.1']) {
      expect(isPrivateIPv4(ip)).toBe(true);
    }
  });

  it('leaves public and documentation addresses alone', () => {
    for (const ip of ['203.0.113.9', '198.51.100.7', '172.32.0.1', '100.128.0.1', '', 'not-an-ip', '2001:db8::1']) {
      expect(isPrivateIPv4(ip)).toBe(false);
    }
  });
});

describe('lanCarriers', () => {
  it('finds the inside ports whose networks overlap the protected subnets', () => {
    expect(lanCarriers(IFACES, ['192.0.2.0/25'])).toEqual(['port2']);
    expect(lanCarriers(IFACES, ['192.0.2.128/25'])).toEqual(['port3']);
  });

  it('matches in either direction: the port may hold the wider or the narrower network', () => {
    // A /24 protected subnet covers both /25 ports…
    expect(lanCarriers(IFACES, ['192.0.2.0/24'])).toEqual(['port2', 'port3']);
    // …and a /28 inside a port's /25 is carried by that port.
    expect(lanCarriers(IFACES, ['192.0.2.16/28'])).toEqual(['port2']);
  });

  it('never offers a WAN interface, and ignores what it cannot parse', () => {
    expect(lanCarriers(IFACES, ['203.0.113.8/30'])).toEqual([]);
    expect(lanCarriers(IFACES, ['2001:db8::/64', 'garbage'])).toEqual([]);
    expect(lanCarriers(null, ['192.0.2.0/24'])).toEqual([]);
    expect(lanCarriers(IFACES, [])).toEqual([]);
  });
});

describe('autoTickLan', () => {
  it('adds the carriers and never unticks a port already chosen', () => {
    expect(autoTickLan(['port4'], IFACES, ['192.0.2.0/25'], new Set())).toEqual(['port4', 'port2']);
  });

  it('leaves a port the operator unticked alone', () => {
    expect(autoTickLan([], IFACES, ['192.0.2.0/24'], new Set(['port3']))).toEqual(['port2']);
  });

  it('returns the SAME list when nothing changes, so the form is not marked edited', () => {
    const current = ['port2'];
    expect(autoTickLan(current, IFACES, ['192.0.2.0/25'], new Set())).toBe(current);
  });
});

describe('device addresses', () => {
  const hints: IpsecHints = { interfaces: IFACES, lan_subnets: [], wan_ip: '198.51.100.5' };

  it('labels each detected address and appends an unlisted management address', () => {
    expect(addressOptions(hints)).toEqual([
      { ip: '203.0.113.9', label: 'wan1 (WAN)' },
      { ip: '192.0.2.1', label: 'port2 (LAN)' },
      { ip: '192.0.2.129', label: 'port3 (LAN)' },
      { ip: '198.51.100.5', label: 'management IP' },
    ]);
  });

  it('does not repeat a management address an interface already reports', () => {
    expect(addressOptions({ ...hints, wan_ip: '203.0.113.9' })).toHaveLength(3);
    expect(addressOptions(null)).toEqual([]);
  });

  it('describes an interface the way an operator checks it', () => {
    expect(ifaceDetail(IFACES[1])).toBe('ethernet · up — 192.0.2.1/25');
    expect(ifaceDetail(IFACES[3])).toBe('');
  });

  it('derives the peer address an egress interface implies', () => {
    expect(egressPeerAddress(hints, 'wan1')).toBe('203.0.113.9');
    expect(egressPeerAddress(hints, 'port4')).toBeNull();
    expect(egressPeerAddress(hints, 'never-polled')).toBeNull();
  });

  it('keeps the management address on offer when the hints could not be read', () => {
    expect(fallbackHints('198.51.100.5')).toEqual({
      interfaces: [],
      lan_subnets: [],
      wan_ip: '198.51.100.5',
      suggested_peer_ip: '198.51.100.5',
    });
  });
});

describe('sanitizeFqdnIdentity', () => {
  it('turns a device name into an identity the server accepts', () => {
    for (const name of ['Branch FW #2', 'hq_fw.example', '--Edge--']) {
      const identity = sanitizeFqdnIdentity(name, 'site-a');
      expect(identityError({ type: 'fqdn', value: identity })).toBeNull();
    }
    expect(sanitizeFqdnIdentity('Branch FW #2', 'site-a')).toBe('branch-fw-2');
  });

  it('never produces an IP-shaped or empty identity', () => {
    expect(sanitizeFqdnIdentity('192.0.2.7', 'site-a')).toBe('site-a');
    expect(sanitizeFqdnIdentity('192.0.2.7-192.0.2.9', 'site-b')).toBe('site-b');
    expect(sanitizeFqdnIdentity('###', 'site-a')).toBe('site-a');
    expect(sanitizeFqdnIdentity(undefined, 'site-a')).toBe('site-a');
  });

  it('caps the length at the identity limit', () => {
    expect(sanitizeFqdnIdentity('x'.repeat(200), 'site-a')).toHaveLength(63);
  });
});

describe('trafficMatrix', () => {
  const A = ['192.0.2.0/25', '192.0.2.128/25'];
  const B = ['198.51.100.0/24'];

  it('policy-based: one child SA per ENABLED pair', () => {
    const matrix = trafficMatrix(A, B, 'policy-based', { '192.0.2.128/25|198.51.100.0/24': true });
    expect(matrix.routed).toBe(false);
    expect(matrix.lanes).toHaveLength(2);
    expect(matrix.lanes.map((lane) => lane.enabled)).toEqual([true, false]);
    // What the device will actually hold - not the number of pairs.
    expect(matrix.childCount).toBe(1);
  });

  it('route-based: ONE child whatever is switched off, and a route per remote network', () => {
    const matrix = trafficMatrix(A, B, 'route-based', { '192.0.2.128/25|198.51.100.0/24': true });
    expect(matrix.routed).toBe(true);
    expect(matrix.childCount).toBe(1);
    expect(matrix.lanes.every((lane) => lane.enabled)).toBe(true);
    // A installs routes TO B's networks, and B to A's.
    expect(matrix.aRoutes).toEqual(B);
    expect(matrix.bRoutes).toEqual(A);
  });

  it('carries nothing while a side has no network', () => {
    expect(trafficMatrix(A, [], 'route-based', {}).childCount).toBe(0);
    expect(trafficMatrix([], B, 'policy-based', {}).lanes).toEqual([]);
  });

  it('keeps a pair that cannot be keyed carried: the server could not switch it off', () => {
    const matrix = trafficMatrix(['2001:db8::/64'], B, 'policy-based', {});
    expect(matrix.lanes[0]).toMatchObject({ key: '', enabled: true });
    expect(matrix.childCount).toBe(1);
  });

  it('groups lanes by their site-A network and toggles a whole group', () => {
    const B2 = ['198.51.100.0/25', '198.51.100.128/25'];
    const matrix = trafficMatrix(A, B2, 'policy-based', { '192.0.2.0/25|198.51.100.0/25': true });
    const groups = groupLanes(matrix.lanes);
    expect(groups.map((g) => [g.a, g.on, g.lanes.length])).toEqual([
      ['192.0.2.0/25', 1, 2],
      ['192.0.2.128/25', 2, 2],
    ]);

    // A partly-disabled group resolves toward CARRYING.
    expect(toggleLaneGroup({ '192.0.2.0/25|198.51.100.0/25': true }, groups[0].lanes)).toEqual({});
    // A fully-enabled group is switched off as a whole.
    expect(toggleLaneGroup({}, groups[1].lanes)).toEqual({
      '192.0.2.128/25|198.51.100.0/25': true,
      '192.0.2.128/25|198.51.100.128/25': true,
    });
  });
});

describe('laneFlags', () => {
  const findings: Finding[] = [
    { severity: 'warn', code: 'lan_subnet_mismatch', message: 'not on any chosen port', end: 0, subject: '192.0.2.0/25' },
    { severity: 'block', code: 'default_route_over_vti', message: 'a default route', end: 1, subject: '0.0.0.0/0' },
    { severity: 'warn', code: 'dpd_off', message: 'tunnel-wide', subject: 'ignored' },
    { severity: 'info', code: 'note', message: 'not a problem', end: 0, subject: '192.0.2.128/25' },
  ];

  it('keys a finding by the end and the subnet it names - end A is 0, which is falsy', () => {
    const flags = laneFlags(findings);
    expect(Object.keys(flags).sort()).toEqual(['0:192.0.2.0/25', '1:0.0.0.0/0']);
  });

  it('finds the flag of a lane from either of its ends', () => {
    const flags = laneFlags(findings);
    expect(laneFlagFor(flags, { a: '192.0.2.0/25', b: '198.51.100.0/24' })?.code).toBe('lan_subnet_mismatch');
    expect(laneFlagFor(flags, { a: '192.0.2.128/25', b: '0.0.0.0/0' })?.code).toBe('default_route_over_vti');
    expect(laneFlagFor(flags, { a: '192.0.2.128/25', b: '198.51.100.0/24' })).toBeNull();
    expect(laneFlags(null)).toEqual({});
  });
});

describe('capabilitySummary', () => {
  it('states what both ends support', () => {
    expect(
      capabilitySummary({
        ike_versions: ['ikev2'],
        modes: ['policy-based'],
        encryption: ['aes256gcm16', 'aes256'],
        dh_groups: ['14', '19'],
      }),
    ).toBe('ikev2 · policy-based · aes256gcm16, aes256 · DH 14, 19');
  });

  it('is empty before the capabilities load, and survives null lists', () => {
    expect(capabilitySummary(null)).toBe('');
    expect(capabilitySummary({ ike_versions: null, modes: null, encryption: null, dh_groups: null })).toBe('');
  });
});

describe('identityError: the server\'s type rules', () => {
  it('caps every identity at 63 characters', () => {
    expect(identityError({ type: 'fqdn', value: 'a'.repeat(63) })).toBeNull();
    expect(identityError({ type: 'fqdn', value: 'a'.repeat(64) })).toMatch(/63/);
    expect(identityError({ type: 'keyid', value: 'k'.repeat(64) })).toMatch(/63/);
  });

  it('refuses an FQDN identity that is an address or an address range', () => {
    expect(identityError({ type: 'fqdn', value: '203.0.113.9' })).toMatch(/IP address/);
    expect(identityError({ type: 'fqdn', value: '2001:db8::1' })).toMatch(/IP address/);
    expect(identityError({ type: 'fqdn', value: '192.0.2.1-192.0.2.9' })).toMatch(/range/);
  });

  it('does not mistake a hyphenated hostname for a range', () => {
    expect(identityError({ type: 'fqdn', value: 'my-fw.example.com' })).toBeNull();
    expect(identityError({ type: 'fqdn', value: 'fwm-0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d' })).toBeNull();
  });

  it('holds an FQDN identity to [A-Za-z0-9._-]', () => {
    expect(identityError({ type: 'fqdn', value: 'prince_1.example.com' })).toBeNull();
    expect(identityError({ type: 'fqdn', value: 'OSPREY' })).toBeNull();
    expect(identityError({ type: 'fqdn', value: 'fw:site' })).toBeTruthy();
    expect(identityError({ type: 'fqdn', value: 'user@example.com' })).toBeTruthy();
    expect(identityError({ type: 'fqdn', value: 'two words' })).toBeTruthy();
  });

  it('accepts what the server accepts for an FQDN that only looks numeric', () => {
    // net.ParseIP refuses 256.1.1.1, so the server reads it as a name.
    expect(identityError({ type: 'fqdn', value: '256.1.1.1' })).toBeNull();
  });

  it('holds a key id to the safe token set, which allows a colon', () => {
    expect(identityError({ type: 'keyid', value: 'site:a-1' })).toBeNull();
    expect(identityError({ type: 'keyid', value: 'site a' })).toBeTruthy();
    expect(identityError({ type: 'keyid', value: 'site"a' })).toBeTruthy();
  });

  it('refuses a space at either end - the server checks the value untrimmed', () => {
    expect(identityError({ type: 'fqdn', value: 'fw.example.com ' })).toBeTruthy();
    expect(identityError({ type: 'keyid', value: ' site-a' })).toBeTruthy();
    expect(identityError({ type: 'ip', value: ' 2001:db8::1' })).toBeTruthy();
    expect(identityError({ type: 'ip', value: '203.0.113.9 ' })).toBeTruthy();
    expect(identityError({ type: 'fqdn', value: '   ' })).toMatch(/required/);
  });
});

describe('findings on the field they are about', () => {
  const f = (code: string, severity: string, end?: number, subject?: string): Finding => ({
    code,
    severity,
    message: `${code} message`,
    ...(end === undefined ? {} : { end }),
    ...(subject ? { subject } : {}),
  });

  it('maps each code to its field, and end A (0) is an end, not "no end"', () => {
    expect(findingSlot(f('peer_unroutable', 'block', 0))).toBe('peer');
    expect(findingSlot(f('egress_missing', 'block', 1))).toBe('egress');
    expect(findingSlot(f('lan_subnet_mismatch', 'warn', 0))).toBe('inside');
    expect(findingSlot(f('id_fqdn_is_ip', 'block', 0))).toBe('id');
    expect(findingSlot(f('self_lockout', 'warn', 1, '192.0.2.0/24'))).toBe('subnets');
    expect(findingSlot(f('gateway_invalid', 'block', 0))).toBe('gateway');
    expect(findingSlot(f('psk_invalid', 'block'))).toBe('psk');
  });

  it('puts reserved_token on the identity when it names an end, on the PSK when it does not', () => {
    expect(findingSlot(f('reserved_token', 'block', 0))).toBe('id');
    expect(findingSlot(f('reserved_token', 'block'))).toBe('psk');
  });

  it('leaves an unmapped code, or an end field code with no end, to the lists', () => {
    expect(findingSlot(f('weak_dhgroup', 'warn'))).toBeNull();
    expect(findingSlot(f('mode_unsupported', 'block', 1))).toBeNull();
    expect(findingSlot(f('peer_private', 'warn'))).toBeNull();
  });

  it('sorts every finding onto a field, its end, the PSK or the tunnel, and drops none', () => {
    const findings = [
      f('peer_unroutable', 'block', 0),
      f('peer_private', 'warn', 0),
      f('mode_unsupported', 'block', 1),
      f('psk_invalid', 'block'),
      f('subnet_overlap', 'block'),
      f('id_missing', 'block', 1),
      f('note', 'info', 0),
    ];
    const anchored = anchorFindings(findings);
    expect(anchored.ends[0].fields.peer?.map((x) => x.code)).toEqual(['peer_unroutable', 'peer_private']);
    expect(anchored.ends[0].other).toEqual([]);
    expect(anchored.ends[1].fields.id?.map((x) => x.code)).toEqual(['id_missing']);
    expect(anchored.ends[1].other.map((x) => x.code)).toEqual(['mode_unsupported']);
    expect(anchored.psk.map((x) => x.code)).toEqual(['psk_invalid']);
    expect(anchored.tunnel.map((x) => x.code)).toEqual(['subnet_overlap']);
    expect(anchorFindings(null).tunnel).toEqual([]);
  });
});

describe('tab badges tell blocking from warning', () => {
  it('rates a list by its worst finding', () => {
    expect(worstSeverity([{ severity: 'warn' }, { severity: 'block' }])).toBe('block');
    expect(worstSeverity([{ severity: 'warn' }])).toBe('warn');
    expect(worstSeverity([{ severity: 'info' }])).toBeNull();
    expect(worstSeverity(null)).toBeNull();
  });

  it('badges Design with every finding, red when one blocks', () => {
    expect(designBadge([])).toBeNull();
    expect(
      designBadge([
        { severity: 'warn', code: 'a', message: '' },
        { severity: 'block', code: 'b', message: '' },
      ]),
    ).toEqual({ count: 2, tone: 'block' });
    expect(designBadge([{ severity: 'warn', code: 'a', message: '' }])).toEqual({ count: 1, tone: 'warn' });
  });

  it('says what a badge means', () => {
    expect(phaseBadgeLabel({ count: 2, tone: 'block' }, 'finding')).toBe('2 findings, at least one blocking');
    expect(phaseBadgeLabel({ count: 1, tone: 'warn' }, 'flagged path')).toBe('1 flagged path, warnings only');
  });

  it('badges Paths with the flagged paths, and never in route-based mode', () => {
    const block: Finding = { severity: 'block', code: 'default_route_over_vti', message: '', end: 1, subject: '0.0.0.0/0' };
    const warn: Finding = { severity: 'warn', code: 'self_lockout', message: '', end: 0, subject: '192.0.2.0/25' };
    const flags = laneFlags([block, warn]);
    const policy = trafficMatrix(['192.0.2.0/25', '192.0.2.128/25'], ['0.0.0.0/0'], 'policy-based', {});
    expect(pathsBadge(policy, flags)).toEqual({ count: 2, tone: 'block' });
    const onlyWarn = laneFlags([warn]);
    expect(pathsBadge(policy, onlyWarn)).toEqual({ count: 1, tone: 'warn' });
    const routed = trafficMatrix(['192.0.2.0/25'], ['0.0.0.0/0'], 'route-based', {});
    expect(pathsBadge(routed, flags)).toBeNull();
  });
});

describe('selectChoice', () => {
  const listed = ['203.0.113.9', '192.0.2.1'];

  it('selects a listed value as itself', () => {
    expect(selectChoice('203.0.113.9', listed, false)).toBe('203.0.113.9');
  });

  it('keeps a stored value the device no longer reports, as Custom…', () => {
    expect(selectChoice('198.51.100.7', listed, false)).toBe(CUSTOM_CHOICE);
  });

  it('asks for a choice when nothing is chosen, and goes to Custom… when nothing is listed', () => {
    expect(selectChoice('', listed, false)).toBe('');
    expect(selectChoice('', [], false)).toBe(CUSTOM_CHOICE);
  });

  it('stays on Custom… once the operator picked it, even on a listed value', () => {
    expect(selectChoice('203.0.113.9', listed, true)).toBe(CUSTOM_CHOICE);
  });
});

describe('the link diagram', () => {
  it('shows the address and how the end leaves', () => {
    expect(
      linkNode(
        { peerIp: '203.0.113.9', egressIface: 'wan1', dynamic: false },
        { name: 'FW-A', vendor: 'fortigate' },
      ),
    ).toEqual({ vendor: 'fortigate', name: 'FW-A', address: '203.0.113.9', meta: ['out via wan1'] });
  });

  it('says a dynamic end has no fixed address and dials out', () => {
    const node = linkNode({ peerIp: '', egressIface: '', dynamic: true, vendor: 'opnsense' }, null);
    expect(node.address).toBe('no fixed address');
    expect(node.meta).toEqual(['behind NAT · dials out']);
    expect(node.vendor).toBe('opnsense');
    expect(linkNode({ peerIp: ' ', egressIface: '', dynamic: false }, { name: 'B' }).address).toBe('—');
  });

  it('labels the span with the IKE version and the mode', () => {
    expect(linkSpanLabel('ikev1', 'policy-based')).toBe('ikev1 · policy-based');
    expect(linkSpanLabel('', 'route-based')).toBe('ikev2 · route-based');
  });
});
