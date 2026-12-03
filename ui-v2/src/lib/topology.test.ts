import { describe, expect, it } from 'vitest';
import {
  activeTopologyDevices,
  buildOffnetEdges,
  buildTunnelEdges,
  deviceOpenAlertsPath,
  deviceTapTarget,
  isConnectedOffnetTunnel,
  logicalTunnelStatus,
  mapTypeFilterFor,
  offnetConnectedCount,
  tunnelCountersObserved,
  tunnelEdgeType,
  type VpnMapData,
  bundleEdges,
  linkColour,
  linkState,
  normalizePositions,
  type BundleableEdge,
} from './topology';

describe('activeTopologyDevices', () => {
  it('drops retired devices', () => {
    const devices = [
      { id: 1, retired_at: null },
      { id: 2, retired_at: '2026-10-20T10:00:00Z' },
      { id: 3, retired_at: undefined },
    ];
    expect(activeTopologyDevices(devices).map((d) => d.id)).toEqual([1, 3]);
  });

  it('keeps a device whose retirement is absent, not just null', () => {
    // The field is optional on the wire: a device that was never retired has
    // no retired_at key at all. Treating "absent" as retired would empty the
    // map for every fleet that predates the column.
    const devices = [{ id: 7 }, { id: 8, retired_at: '' }];
    expect(activeTopologyDevices(devices).map((d) => d.id)).toEqual([7, 8]);
  });

  it('returns an empty list for missing data', () => {
    expect(activeTopologyDevices(undefined)).toEqual([]);
    expect(activeTopologyDevices(null)).toEqual([]);
    expect(activeTopologyDevices([])).toEqual([]);
  });

  it('does not mutate the input', () => {
    const devices = [{ id: 1, retired_at: null }, { id: 2, retired_at: '2026-10-20T10:00:00Z' }];
    activeTopologyDevices(devices);
    expect(devices).toHaveLength(2);
  });
});

describe('linkState', () => {
  it('classifies healthy link states', () => {
    for (const value of ['up', 'UP', 'online', 'active', 'ok', 'healthy', 'established']) {
      expect(linkState(value)).toBe('up');
    }
  });

  it('classifies failure states', () => {
    for (const value of ['down', 'offline', 'failed', 'error', 'critical']) {
      expect(linkState(value)).toBe('down');
    }
  });

  it('treats unknown/stale/empty as neither up nor down', () => {
    for (const value of ['', null, undefined, 'unknown', 'stale', 'pending', 'backup']) {
      expect(linkState(value)).toBe('unknown');
    }
  });

  it('maps states to legend colours', () => {
    expect(linkColour('up')).toBe('#4ade80');
    expect(linkColour('down')).toBe('#f87171');
    expect(linkColour('stale')).toBe('#94a3b8');
  });
});

describe('bundleEdges', () => {
  const edge = (over: Partial<BundleableEdge>) => ({
    id: '1',
    source: 'dev-a',
    target: 'dev-b',
    kind: 'tunnel' as const,
    status: 'up',
    ...over,
  });

  it('draws a single edge directly instead of a one-item bundle', () => {
    const [result] = bundleEdges([edge({ id: 't1' })], true);
    expect(result.id).toBe('t1');
    expect(result.bundle).toBeUndefined();
    expect(result.members).toBeUndefined();
  });

  it('groups parallel tunnels and marks the members as sublanes', () => {
    const result = bundleEdges(
      [edge({ id: 't1' }), edge({ id: 't2' })],
      true,
    );
    const bundle = result.find((item) => item.bundle);
    const sublanes = result.filter((item) => item.sublane);
    expect(bundle?.id).toBe('bundle-tunnel|dev-a|dev-b');
    expect(bundle?.label).toBe('2 tunnels');
    expect(bundle?.members).toEqual(['edge-t1', 'edge-t2']);
    expect(sublanes.map((item) => item.id).sort()).toEqual(['t1', 't2']);
  });

  it('never merges a link bundle with a tunnel bundle on the same pair', () => {
    const result = bundleEdges(
      [
        edge({ id: 't1' }),
        edge({ id: 't2' }),
        edge({ id: 'c1', kind: 'connection', connectionId: 10 }),
        edge({ id: 'c2', kind: 'connection', connectionId: 11 }),
      ],
      true,
    );
    const bundles = result.filter((item) => item.bundle);
    expect(bundles.map((item) => item.label).sort()).toEqual(['2 links', '2 tunnels']);
    expect(new Set(bundles.map((item) => item.id)).size).toBe(2);
  });

  it('groups by unordered pair and uses the first edge as the carrier direction', () => {
    const result = bundleEdges(
      [edge({ id: 't1', source: 'dev-b', target: 'dev-a' }), edge({ id: 't2' })],
      true,
    );
    const bundle = result.find((item) => item.bundle);
    expect(bundle?.id).toBe('bundle-tunnel|dev-a|dev-b');
    expect(bundle?.source).toBe('dev-b');
    expect(bundle?.target).toBe('dev-a');
  });

  it('is down if any member is down, else up if any is up', () => {
    const down = bundleEdges(
      [edge({ id: 't1', status: 'down' }), edge({ id: 't2', status: 'up' })],
      true,
    ).find((item) => item.bundle);
    expect(down?.status).toBe('down');

    const up = bundleEdges(
      [edge({ id: 't1', status: 'unknown' }), edge({ id: 't2', status: 'up' })],
      true,
    ).find((item) => item.bundle);
    expect(up?.status).toBe('up');
  });

  it('keeps the original status when every member is unknown', () => {
    const bundle = bundleEdges(
      [edge({ id: 't1', status: 'stale' }), edge({ id: 't2', status: 'pending' })],
      true,
    ).find((item) => item.bundle);
    expect(bundle?.status).toBe('stale');
  });

  it('keeps connection ids on members but never on the carrier', () => {
    const result = bundleEdges(
      [
        edge({ id: 'c1', kind: 'connection', connectionId: 10 }),
        edge({ id: 'c2', kind: 'connection', connectionId: 11 }),
      ],
      true,
    );
    const bundle = result.find((item) => item.bundle);
    expect(bundle?.connectionId).toBeUndefined();
    expect(result.filter((item) => item.sublane).map((item) => item.connectionId)).toEqual([
      10, 11,
    ]);
  });

  it('returns every edge untouched when bundling is off', () => {
    const input = [edge({ id: 't1' }), edge({ id: 't2' })];
    const result = bundleEdges(input, false);
    expect(result).toHaveLength(2);
    expect(result.every((item) => !item.bundle && !item.sublane)).toBe(true);
  });
});

describe('normalizePositions', () => {
  it('keeps finite x/y points and drops everything else', () => {
    expect(
      normalizePositions({
        'dev-1': { x: 12.5, y: -4 },
        'dev-2': { x: '12', y: 4 },
        'dev-3': { x: Number.NaN, y: 4 },
        'dev-4': null,
        'dev-5': [10, 20],
      }),
    ).toEqual({ 'dev-1': { x: 12.5, y: -4 } });
  });

  it('returns an empty map for malformed payloads', () => {
    for (const value of [null, undefined, 'nope', 42, []]) {
      expect(normalizePositions(value)).toEqual({});
    }
  });
});

// Owner report, 2026-11-30: one provisioned dial-up tunnel (fwm-t15, the hub is
// the dial-up server) was drawn as two same-named tunnels — one gray, one
// green — plus a phantom external node. These pin one line per LOGICAL tunnel
// per endpoint pair, and that genuine dial-up users still draw as dial-up.
describe('buildTunnelEdges', () => {
  const devices = new Map([
    ['9', { name: 'lab-fgt-02' }],
    ['10', { name: 'lab-fgt-01' }],
    ['4', { name: 'branch-fw' }],
  ]);

  // The live rows after the server fix: the dial-up instance is attributed to
  // the far end, and the hub's config row carries the instance's (inferred) "up".
  const haMap: VpnMapData = {
    '9': {
      tunnels: [
        { tunnel_name: 'fwm-t15', status: 'up', fresh: true, matched_device_id: 10, tunnel_group: 'fwm-t15', remote_ip: '203.0.113.5' },
      ],
    },
    '10': {
      tunnels: [
        { tunnel_name: 'fwm-t15', status: 'up', status_inferred: true, fresh: true, matched_device_id: 9, tunnel_group: 'fwm-t15' },
        { tunnel_name: 'dialup-198.51.100.7', status: 'up', fresh: true, matched_device_id: 9, tunnel_group: 'fwm-t15', remote_ip: '198.51.100.7' },
      ],
    },
  };

  it('draws the provisioned dial-up tunnel as exactly one green line, no phantom node', () => {
    const { edges, external } = buildTunnelEdges(haMap, devices);
    expect(edges).toHaveLength(1);
    expect(edges[0].label).toBe('fwm-t15');
    expect(edges[0].status).toBe('up');
    expect([edges[0].source, edges[0].target].sort()).toEqual(['10', '9']);
    expect(external).toHaveLength(0);
  });

  it('merges the two ends of an ordinary site-to-site tunnel', () => {
    const { edges } = buildTunnelEdges(
      {
        '9': { tunnels: [{ tunnel_name: 'HQ-BR', status: 'up', fresh: true, matched_device_id: 10 }] },
        '10': { tunnels: [{ tunnel_name: 'HQ-BR', status: 'up', fresh: true, matched_device_id: 9 }] },
      },
      devices,
    );
    expect(edges).toHaveLength(1);
  });

  it('keeps two genuine dial-up users as two dial-up lines to two external nodes', () => {
    // The off-net peers are NOT drawn per peer: the legacy console draws ONE
    // "N connected" line per device to the Internet cloud. See buildOffnetEdges.
    const { edges, external } = buildTunnelEdges(
      {
        '4': {
          tunnels: [
            { tunnel_name: 'dialup-198.51.100.7', status: 'up', fresh: true, remote_ip: '198.51.100.7' },
            { tunnel_name: 'dialup-198.51.100.8', status: 'up', fresh: true, remote_ip: '198.51.100.8' },
          ],
        },
      },
      devices,
    );
    expect(edges).toHaveLength(0);
    expect(external).toHaveLength(0);

    const offNet = buildOffnetEdges(
      {
        '4': {
          tunnels: [
            { tunnel_name: 'dialup-198.51.100.7', status: 'up', fresh: true, remote_ip: '198.51.100.7' },
            { tunnel_name: 'dialup-198.51.100.8', status: 'up', fresh: true, remote_ip: '198.51.100.8' },
          ],
        },
      },
      devices,
    );
    expect(offNet.edges).toHaveLength(1);
    expect(offNet.edges[0].label).toBe('2 connected');
    expect(offNet.edges[0].status).toBe('up');
    expect(offNet.edges[0].type).toBe('offnet');
    expect(offNet.edges[0].target).toBe('cloud-internet');
    expect(offNet.cloud?.label).toBe('Internet');
  });

  it('keeps an unprovisioned dial-up user separate even when it shares a group name', () => {
    // Two users on one dial-up phase1 (same group), different addresses: they
    // are two CONNECTED peers, so the count is two.
    const { edges } = buildTunnelEdges(
      {
        '4': {
          tunnels: [
            { tunnel_name: 'u1', phase1_name: 'FCT', status: 'up', fresh: true, remote_ip: '198.51.100.7' },
            { tunnel_name: 'u2', phase1_name: 'FCT', status: 'up', fresh: true, remote_ip: '198.51.100.8' },
          ],
        },
      },
      devices,
    );
    expect(edges).toHaveLength(0);
    const offNet = buildOffnetEdges(
      {
        '4': {
          tunnels: [
            { tunnel_name: 'u1', phase1_name: 'FCT', status: 'up', fresh: true, remote_ip: '198.51.100.7' },
            { tunnel_name: 'u2', phase1_name: 'FCT', status: 'up', fresh: true, remote_ip: '198.51.100.8' },
          ],
        },
      },
      devices,
    );
    expect(offNet.edges[0].label).toBe('2 connected');
  });

  it('builds ids from the key, so a reordered poll keeps them', () => {
    const reordered: VpnMapData = {
      '10': { tunnels: [...(haMap['10'].tunnels ?? [])].reverse() },
      '9': haMap['9'],
    };
    expect(buildTunnelEdges(reordered, devices).edges.map((e) => e.id)).toEqual(
      buildTunnelEdges(haMap, devices).edges.map((e) => e.id),
    );
  });

  it('never puts a comma in an id (bundle members are comma-joined)', () => {
    const { edges } = buildTunnelEdges(
      {
        '4': {
          tunnels: [
            { tunnel_name: 'a,b', status: 'up', matched_device_id: 9, matched_name: 'x,y' },
          ],
        },
      },
      devices,
    );
    expect(edges).toHaveLength(1);
    expect(edges[0].id).not.toContain(',');
    const bundled = bundleEdges([...edges, { ...edges[0], id: `${edges[0].id}-2` }], true);
    const carrier = bundled.find((e) => e.bundle);
    expect(carrier?.members?.join(',').split(',')).toEqual([`edge-${edges[0].id}`, `edge-${edges[0].id}-2`]);
  });

  it('lists a retired peer once per tunnel, under the logical name', () => {
    const { edges, deadPeers } = buildTunnelEdges(
      {
        '10': {
          tunnels: [
            { tunnel_name: 'fwm-t15', status: 'up', tunnel_group: 'fwm-t15', peer_state: 'retired', peer_name: 'old-fw' },
            { tunnel_name: 'dialup-198.51.100.7', status: 'up', tunnel_group: 'fwm-t15', peer_state: 'retired', peer_name: 'old-fw' },
          ],
        },
      },
      devices,
    );
    expect(edges).toHaveLength(0);
    expect(deadPeers).toEqual([
      { deviceName: 'lab-fgt-01', tunnelName: 'fwm-t15', peerName: 'old-fw', peerState: 'retired' },
    ]);
  });
});

describe('the off-net rule', () => {
  // The legacy console's rule (diagram-cytoscape.js:80-105): an unmatched
  // tunnel is drawn only while somebody is CONNECTED, and the line to the
  // Internet cloud is never DOWN.
  const devices = new Map([
    ['4', { name: 'branch-fw' }],
    ['9', { name: 'lab-fgt-02' }],
  ]);

  it('counts an unmatched, up, observed row', () => {
    expect(
      isConnectedOffnetTunnel({ status: 'up', matched_device_id: 0 }),
    ).toBe(true);
  });

  it('does not count an idle (down) unmatched row', () => {
    expect(
      isConnectedOffnetTunnel({ status: 'down', matched_device_id: 0 }),
    ).toBe(false);
  });

  it('does not count an unmatched row whose status is unknown', () => {
    expect(
      isConnectedOffnetTunnel({ status: 'unknown', matched_device_id: 0 }),
    ).toBe(false);
  });

  it('does not count a status_inferred row (a config row that borrowed its up)', () => {
    expect(
      isConnectedOffnetTunnel({ status: 'up', status_inferred: true, matched_device_id: 0 }),
    ).toBe(false);
  });

  it('does not count a row matched to a monitored device', () => {
    expect(
      isConnectedOffnetTunnel({ status: 'up', matched_device_id: 9 }),
    ).toBe(false);
  });

  it('draws one "N connected" line to the cloud for the connected peers', () => {
    const { edges, cloud } = buildOffnetEdges(
      {
        '4': {
          tunnels: [
            { tunnel_name: 'dialup-a', status: 'up', remote_ip: '198.51.100.7' },
            { tunnel_name: 'dialup-b', status: 'up', remote_ip: '198.51.100.8' },
            // An idle dial-up phase 1: a config row with no SA.
            { tunnel_name: 'remote-access', status: 'down', remote_ip: '198.51.100.9' },
            // A config row whose "up" was borrowed from a connected instance.
            { tunnel_name: 'fwm-t15', status: 'up', status_inferred: true },
          ],
        },
      },
      devices,
    );
    expect(edges).toHaveLength(1);
    expect(edges[0].label).toBe('2 connected');
    expect(edges[0].status).toBe('up');
    expect(edges[0].source).toBe('4');
    expect(cloud?.id).toBe('cloud-internet');
  });

  it('draws nothing at all when nobody is connected', () => {
    const { edges, cloud } = buildOffnetEdges(
      {
        '4': {
          tunnels: [
            { tunnel_name: 'remote-access', status: 'down', remote_ip: '198.51.100.9' },
            { tunnel_name: 'fwm-t15', status: 'up', status_inferred: true },
          ],
        },
      },
      devices,
    );
    expect(edges).toHaveLength(0);
    expect(cloud).toBeNull();
  });

  it('never counts an idle unmatched row as a down link', () => {
    // The idle row draws nothing, so it cannot reach the Down KPI either.
    const { edges } = buildTunnelEdges(
      {
        '4': {
          tunnels: [{ tunnel_name: 'remote-access', status: 'down', remote_ip: '198.51.100.9' }],
        },
      },
      devices,
    );
    expect(edges).toHaveLength(0);
    expect(offnetConnectedCount([{ status: 'down', matched_device_id: 0 }])).toBe(0);
  });
});

describe('tunnelEdgeType', () => {
  it('folds every IPSec variant into the ipsec filter', () => {
    expect(tunnelEdgeType('ipsec')).toBe('ipsec');
    expect(tunnelEdgeType('ipsec-dialup')).toBe('ipsec');
    expect(tunnelEdgeType('IPSec-Dialup')).toBe('ipsec');
  });

  it('keeps another protocol as it is', () => {
    expect(tunnelEdgeType('ssl')).toBe('ssl');
  });

  it('is empty for an unknown type', () => {
    expect(tunnelEdgeType(undefined)).toBe('');
    expect(tunnelEdgeType('')).toBe('');
  });
});

describe('mapTypeFilterFor', () => {
  it('maps every connection type the server accepts to a button', () => {
    // The server's allowlist (internal/api/handlers/handlers_connections.go).
    for (const type of [
      'ipsec',
      'ssl',
      'gre',
      'tunnel',
      'vxlan',
      'l3ipvlan',
      'ethernet',
      'lag',
      'l2vlan',
      'bridge',
      'wan',
      'offnet',
    ]) {
      expect(mapTypeFilterFor(type)).not.toBe('');
    }
  });

  it('is empty for a type no button covers', () => {
    expect(mapTypeFilterFor('something-else')).toBe('');
    expect(mapTypeFilterFor(undefined)).toBe('');
  });
});

describe('logicalTunnelStatus', () => {
  it('a fresh up wins over an idle down phase2', () => {
    expect(logicalTunnelStatus([{ status: 'up', fresh: true }, { status: 'down', fresh: true }])).toBe('up');
  });
  it('a fresh down beats a STALE up (a dial-up peer that left is still "up" until grace)', () => {
    expect(logicalTunnelStatus([{ status: 'down', fresh: true }, { status: 'up', fresh: false }])).toBe('down');
  });
  it('all down is down', () => {
    expect(logicalTunnelStatus([{ status: 'down' }, { status: 'down' }])).toBe('down');
  });
  it('unknown plus a fresh up is up', () => {
    expect(logicalTunnelStatus([{ status: 'unknown' }, { status: 'up', fresh: true }])).toBe('up');
  });
  it('a lone stale up is still up (what its own row said)', () => {
    expect(logicalTunnelStatus([{ status: 'up', fresh: false }])).toBe('up');
  });
  it('known limit: a FRESH dial-up up outvotes a fresh down for up to the fresh window', () => {
    expect(logicalTunnelStatus([{ status: 'down', fresh: true }, { status: 'up', fresh: true }])).toBe('up');
  });
  it('distinct tunnels in one bundle keep down-over-up', () => {
    const bundled = bundleEdges(
      [
        { id: 'a', source: '1', target: '2', kind: 'tunnel', status: 'up' },
        { id: 'b', source: '1', target: '2', kind: 'tunnel', status: 'down' },
      ],
      true,
    );
    expect(bundled.find((e) => e.bundle)?.status).toBe('down');
  });
});

describe('tunnelCountersObserved', () => {
  it('a config row whose up was inferred counts nothing', () => {
    expect(tunnelCountersObserved({ status: 'up', status_inferred: true, bytes_in: 0, bytes_out: 0 })).toBe(false);
  });
  it('a plain config row counts nothing', () => {
    expect(tunnelCountersObserved({ status: 'unknown', bytes_in: 0, bytes_out: 0 })).toBe(false);
  });
  it('an observed up with zero traffic is a real zero', () => {
    expect(tunnelCountersObserved({ status: 'up', bytes_in: 0, bytes_out: 0 })).toBe(true);
  });
  it('non-zero counters are always an observation', () => {
    expect(tunnelCountersObserved({ status: 'unknown', bytes_in: 5 })).toBe(true);
  });
});

describe('deviceTapTarget', () => {
  // A three-line label (name, address, "VPN 2/3") from y=20 to y=50.
  const label = { top: 20, bottom: 50, lines: 3 };

  it('opens the tunnel panel from the VPN line, the last line of the label', () => {
    expect(deviceTapTarget(45, label, true)).toBe('tunnels');
    expect(deviceTapTarget(40, label, true)).toBe('tunnels');
  });

  it('goes to the open alerts from the device itself, its name or its address', () => {
    expect(deviceTapTarget(0, label, true)).toBe('alerts');
    expect(deviceTapTarget(25, label, true)).toBe('alerts');
    expect(deviceTapTarget(39, label, true)).toBe('alerts');
  });

  it('always goes to the alerts for a device with no tunnels or no label', () => {
    expect(deviceTapTarget(45, label, false)).toBe('alerts');
    expect(deviceTapTarget(45, null, true)).toBe('alerts');
    expect(deviceTapTarget(45, { top: 50, bottom: 50, lines: 3 }, true)).toBe('alerts');
  });

  it('links to the device\'s unacknowledged alerts', () => {
    expect(deviceOpenAlertsPath(7)).toBe('/alerts?device_id=7&acknowledged=false');
  });
});
