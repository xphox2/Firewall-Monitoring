import { describe, expect, it } from 'vitest';
import { identityError, type DeviceIface, type Finding, type IpsecHints } from './ipsec';
import {
  addressOptions,
  autoTickLan,
  capabilitySummary,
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
