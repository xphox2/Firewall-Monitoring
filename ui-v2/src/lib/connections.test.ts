import { describe, expect, it } from 'vitest';
import {
  connectionTypeBadge,
  CONNECTION_TRAFFIC_RANGES,
  buildTunnelPathModel,
  connectionDeviceName,
  countLogicalTunnels,
  tunnelClaim,
  tunnelGroupClaim,
  tunnelLogicalKey,
} from './connections';

describe('connectionDeviceName', () => {
  it('reads the NESTED endpoint object, which is what the server sends', () => {
    const row = {
      source_device_id: 7,
      dest_device_id: 9,
      source_device: { id: 7, name: 'lab-fgt-02' },
      dest_device: { id: 9, name: 'branch-fw' },
    };
    expect(connectionDeviceName(row, 'source')).toBe('lab-fgt-02');
    expect(connectionDeviceName(row, 'destination')).toBe('branch-fw');
  });

  it('falls back to the flat name for an older server', () => {
    const row = {
      source_device_id: 7,
      dest_device_id: 9,
      source_device_name: 'lab-fgt-02',
      dest_device_name: 'branch-fw',
    };
    expect(connectionDeviceName(row, 'source')).toBe('lab-fgt-02');
    expect(connectionDeviceName(row, 'destination')).toBe('branch-fw');
  });

  it('falls back to "Device #N" only when the server named neither', () => {
    const row = { source_device_id: 7, dest_device_id: 9 };
    expect(connectionDeviceName(row, 'source')).toBe('Device #7');
    expect(connectionDeviceName(row, 'destination')).toBe('Device #9');
  });

  it('survives a null endpoint object', () => {
    const row = {
      source_device_id: 7,
      dest_device_id: 9,
      source_device: null,
      dest_device: null,
    };
    expect(connectionDeviceName(row, 'source')).toBe('Device #7');
  });
});

describe('the traffic ranges', () => {
  it('offers the ten windows the legacy console offered', () => {
    expect(CONNECTION_TRAFFIC_RANGES.map((range) => range.label)).toEqual([
      '15m',
      '30m',
      '1h',
      '6h',
      '12h',
      '24h',
      '1w',
      '1m',
      '3m',
      '1y',
    ]);
  });

  it('sends NUMBERS of hours, because the handler parses a float', () => {
    // parseTrafficRangeHours accepts "6" but not "6h".
    for (const range of CONNECTION_TRAFFIC_RANGES) {
      expect(Number.isFinite(Number(range.value))).toBe(true);
      expect(range.value).not.toContain('h');
      expect(range.value).not.toContain('d');
    }
    expect(CONNECTION_TRAFFIC_RANGES.find((range) => range.label === '15m')?.value).toBe('0.25');
    expect(CONNECTION_TRAFFIC_RANGES.find((range) => range.label === '1y')?.value).toBe('8760');
  });
});

describe('the logical tunnel count', () => {
  it('counts the UNION of both ends, not the raw rows', () => {
    // A FortiGate reports one tunnel as several rows, and each end reports
    // its own set: four rows, ONE tunnel.
    const source = [
      { tunnel_name: 'fwm-t15', tunnel_group: 'fwm-t15', phase1_name: 'fwm-t15' },
      { tunnel_name: 'fwm-t15', tunnel_group: 'fwm-t15', phase1_name: 'fwm-t15' },
    ];
    const dest = [
      { tunnel_name: 'dialup-198.51.100.7', tunnel_group: 'fwm-t15', phase1_name: 'fwm-t15' },
      { tunnel_name: 'dialup-198.51.100.8', tunnel_group: 'fwm-t15', phase1_name: 'fwm-t15' },
    ];
    expect(countLogicalTunnels(source, dest)).toBe(1);
  });

  it('counts two tunnels between one pair as two', () => {
    expect(
      countLogicalTunnels(
        [{ tunnel_name: 'a', tunnel_group: 'a' }],
        [{ tunnel_name: 'b', tunnel_group: 'b' }],
      ),
    ).toBe(2);
  });

  it('is zero for no tunnels at all', () => {
    expect(countLogicalTunnels(undefined, null)).toBe(0);
  });

  it('falls back to the phase 1, then to the row name', () => {
    expect(tunnelLogicalKey({ phase1_name: 'FCT', tunnel_name: 'x' })).toBe('fct');
    expect(tunnelLogicalKey({ tunnel_name: 'HQ-BR' })).toBe('hq-br');
  });
});

describe('tunnelGroupClaim', () => {
  it('is up when any member observes up, whatever its config siblings say', () => {
    expect(tunnelGroupClaim([{ status: 'unknown' }, { status: 'up' }, { status: 'down' }])).toBe('up');
  });

  it('is down only when somebody claims down and nobody claims up', () => {
    expect(tunnelGroupClaim([{ status: 'unknown' }, { status: 'down' }])).toBe('down');
  });

  it('makes no claim when no member does', () => {
    expect(tunnelGroupClaim([{ status: 'unknown' }, { status: '' }])).toBe('');
    expect(tunnelClaim(undefined)).toBe('');
  });
});

describe('buildTunnelPathModel', () => {
  // One provisioned tunnel: a FortiGate (config rows + one dial-up instance
  // that carries the counters) and an OPNsense (one child per selector).
  const provisioned = {
    source_tunnels: [
      { tunnel_name: 'fwm-t7-1', tunnel_group: 'fwm-t7', status: 'unknown', local_subnet: '10.0.1.0/24', remote_subnet: '10.0.9.0/24' },
      { tunnel_name: 'fwm-t7-2', tunnel_group: 'fwm-t7', status: 'unknown', local_subnet: '10.0.2.0/24', remote_subnet: '10.0.9.0/24' },
      { tunnel_name: 'dialup-198.51.100.7', tunnel_group: 'fwm-t7', tunnel_type: 'ipsec-dialup', status: 'up', remote_ip: '198.51.100.7', local_subnet: '10.0.1.0/24', remote_subnet: '10.0.9.0/24' },
    ],
    dest_tunnels: [
      { tunnel_name: 'fwm-t7:a', tunnel_group: 'fwm-t7', status: 'up', remote_ip: '203.0.113.9', local_subnet: '10.0.9.0/24', remote_subnet: '10.0.1.0/24' },
      { tunnel_name: 'fwm-t7:b', tunnel_group: 'fwm-t7', status: 'down', remote_ip: '203.0.113.9', local_subnet: '10.0.9.0/24', remote_subnet: '10.0.2.0/24' },
    ],
    phase2_matches: [{ source_tunnel: 'fwm-t7-1', dest_tunnel: 'fwm-t7:a' }],
    source_window: { in_bytes: 700, out_bytes: 300 },
    dest_window: { in_bytes: 60, out_bytes: 40 },
    dest_path_totals: { 'fwm-t7:a': { in_bytes: 60, out_bytes: 40 } },
    source_provenance: { shared_counter: true },
    dest_provenance: { shared_counter: false },
  };

  it('draws one group per logical tunnel with one line per path', () => {
    const model = buildTunnelPathModel(provisioned);
    expect(model).toHaveLength(1);
    const [group] = model;
    expect(group.label).toBe('fwm-t7');
    // The dial-up instance is a PEER, not a selector: two paths, not three.
    expect(group.paths).toHaveLength(2);
    expect(group.sourceClaim).toBe('up');
    expect(group.destClaim).toBe('up');
    expect(group.remoteIps).toEqual(['198.51.100.7', '203.0.113.9']);
  });

  it('pairs by the server match first, then by mirrored selectors (inferred)', () => {
    const [group] = buildTunnelPathModel(provisioned);
    expect(group.paths[0].dest?.tunnel_name).toBe('fwm-t7:a');
    expect(group.paths[0].inferred).toBe(false);
    expect(group.paths[1].dest?.tunnel_name).toBe('fwm-t7:b');
    expect(group.paths[1].inferred).toBe(true);
    expect(group.paths[1].localSubnet).toBe('10.0.2.0/24');
    expect(group.paths[1].remoteSubnet).toBe('10.0.9.0/24');
  });

  it('never shows a per-path figure from an end that shares one counter', () => {
    const [group] = buildTunnelPathModel(provisioned);
    // Path 1: the destination has its own figure.
    expect(group.paths[0].traffic).toEqual({ bytes: 100, origin: 'dest' });
    // Path 2: the destination row is down with no window entry - an observed
    // zero, tagged with the end that said so.
    expect(group.paths[1].traffic).toEqual({ bytes: 0, origin: 'dest' });
    // The only group on a shared-counter end: its side total IS this tunnel.
    expect(group.traffic).toEqual({ bytes: 1000, origin: 'source' });
  });

  it('says "shared" when no end can attribute a path', () => {
    const [group] = buildTunnelPathModel({
      ...provisioned,
      dest_tunnels: [],
      phase2_matches: null,
      dest_path_totals: undefined,
    });
    expect(group.destClaim).toBeNull();
    expect(group.paths[0].dest).toBeNull();
    expect(group.paths[0].traffic).toEqual({ bytes: null, shared: true });
  });

  it('does not stamp the side total on each of several tunnels', () => {
    const model = buildTunnelPathModel({
      source_tunnels: [
        { tunnel_name: 'a', tunnel_group: 'a', status: 'up' },
        { tunnel_name: 'b', tunnel_group: 'b', status: 'up' },
      ],
      dest_tunnels: [],
      source_window: { in_bytes: 500, out_bytes: 500 },
      source_provenance: { shared_counter: true },
    });
    expect(model.map((group) => group.traffic)).toEqual([
      { bytes: null, shared: true },
      { bytes: null, shared: true },
    ]);
  });

  it('pairs an unprovisioned tunnel the two ends name differently', () => {
    // Each end falls back to its own name for the group. Deciding group by
    // group would list the path twice, each time "not reported" by the peer.
    const model = buildTunnelPathModel({
      source_tunnels: [
        { tunnel_name: 'to-branch', phase1_name: 'to-branch', status: 'up', local_subnet: '10.0.1.0/24', remote_subnet: '10.0.9.0/24' },
      ],
      dest_tunnels: [
        { tunnel_name: 'con1', phase1_name: 'con1', status: 'down', local_subnet: '10.0.9.0/24', remote_subnet: '10.0.1.0/24' },
      ],
    });
    expect(model).toHaveLength(1);
    expect(model[0].paths).toHaveLength(1);
    expect(model[0].paths[0].inferred).toBe(true);
    expect(model[0].sourceClaim).toBe('up');
    expect(model[0].destClaim).toBe('down');
  });

  it('lists a tunnel only the far end reported, flipped to the source view', () => {
    const model = buildTunnelPathModel({
      source_tunnels: [],
      dest_tunnels: [
        { tunnel_name: 'con2', phase1_name: 'con2', status: 'up', local_subnet: '10.0.9.0/24', remote_subnet: '10.0.3.0/24' },
      ],
      dest_path_totals: { con2: { in_bytes: 5, out_bytes: 6 } },
    });
    expect(model).toHaveLength(1);
    expect(model[0].sourceClaim).toBeNull();
    expect(model[0].destClaim).toBe('up');
    expect(model[0].paths[0].localSubnet).toBe('10.0.3.0/24');
    expect(model[0].paths[0].remoteSubnet).toBe('10.0.9.0/24');
    expect(model[0].paths[0].traffic).toEqual({ bytes: 11, origin: 'dest' });
  });

  it('keeps two route-based tunnels between one pair apart', () => {
    // Both report 0.0.0.0/0 and mirror each other exactly; only the group
    // tells them apart.
    const row = (name: string, group: string) => ({
      tunnel_name: name,
      tunnel_group: group,
      status: 'up',
      local_subnet: '0.0.0.0/0',
      remote_subnet: '0.0.0.0/0',
    });
    const model = buildTunnelPathModel({
      source_tunnels: [row('s1', 't1'), row('s2', 't2')],
      dest_tunnels: [row('d2', 't2'), row('d1', 't1')],
      phase2_matches: [
        { source_tunnel: 's1', dest_tunnel: 'd1' },
        { source_tunnel: 's1', dest_tunnel: 'd2' },
        { source_tunnel: 's2', dest_tunnel: 'd1' },
        { source_tunnel: 's2', dest_tunnel: 'd2' },
      ],
    });
    expect(model.map((group) => [group.label, group.paths[0].dest?.tunnel_name])).toEqual([
      ['t1', 'd1'],
      ['t2', 'd2'],
    ]);
  });

  it('is empty for no detail and for null lists', () => {
    expect(buildTunnelPathModel(undefined)).toEqual([]);
    expect(buildTunnelPathModel({ source_tunnels: null, dest_tunnels: null, phase2_matches: null })).toEqual([]);
  });
});

describe('connectionTypeBadge', () => {
  it('names the types the way the classic console did', () => {
    expect(connectionTypeBadge('ipsec').label).toBe('IPSec');
    expect(connectionTypeBadge('ssl').label).toBe('SSL VPN');
    expect(connectionTypeBadge('L2VLAN').label).toBe('L2VLAN');
    expect(connectionTypeBadge('l3ipvlan').label).toBe('L3IPVLAN');
  });

  it('colours a type with a theme token, never a raw hex', () => {
    expect(connectionTypeBadge('ipsec').colour).toMatch(/^var\(--fwmon-/);
    expect(connectionTypeBadge('mystery').colour).toMatch(/^var\(--fwmon-/);
  });

  it('keeps an unknown type as written and an empty one as Unknown', () => {
    expect(connectionTypeBadge('mystery').label).toBe('mystery');
    expect(connectionTypeBadge('').label).toBe('Unknown');
    expect(connectionTypeBadge(null).label).toBe('Unknown');
  });
});
