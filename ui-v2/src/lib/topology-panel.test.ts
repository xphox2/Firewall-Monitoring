import { describe, expect, it } from 'vitest';
import {
  bundleEdges,
  deviceMatchedTunnels,
  deviceVpnBadge,
  formatUpDuration,
  hideDownEdges,
  isStaleLink,
  offnetConnectedCount,
  offnetPeers,
  parseMapFocus,
  tunnelUpSeconds,
  type BundleableEdge,
  type VpnMapTunnel,
} from './topology';

function edge(over: Partial<BundleableEdge> & { id: string }): BundleableEdge {
  return { source: 'a', target: 'b', kind: 'tunnel', status: 'up', ...over };
}

describe('parseMapFocus', () => {
  it('reads the three forms a link can carry', () => {
    expect(parseMapFocus('site:3')).toEqual({ kind: 'site', id: '3' });
    expect(parseMapFocus('device:12')).toEqual({ kind: 'device', id: '12' });
    expect(parseMapFocus('site:unassigned')).toEqual({ kind: 'site', id: 'unassigned' });
  });

  it('is forgiving about case and spaces, which a typed URL may carry', () => {
    expect(parseMapFocus(' Site:3 ')).toEqual({ kind: 'site', id: '3' });
    expect(parseMapFocus('DEVICE:7')).toEqual({ kind: 'device', id: '7' });
  });

  it('is no focus at all for anything else', () => {
    for (const raw of [null, undefined, '', 'site', 'site:', ':3', 'device:unassigned', 'device:abc', 'rack:3', 'site:3;drop', 'site:-1', 'device:1.5']) {
      expect(parseMapFocus(raw)).toBeNull();
    }
  });
});

describe('hideDownEdges', () => {
  it('returns the edges untouched when the toggle is off', () => {
    const drawn = bundleEdges([edge({ id: 't1', status: 'down' })], true);
    expect(hideDownEdges(drawn, false)).toBe(drawn);
  });

  it('hides a single down edge and keeps an up or unknown one', () => {
    const drawn = bundleEdges(
      [
        edge({ id: 't1', status: 'down' }),
        edge({ id: 't2', status: 'up', target: 'c' }),
        edge({ id: 't3', status: 'unknown', target: 'd' }),
      ],
      true,
    );
    expect(hideDownEdges(drawn, true).map((e) => e.id).sort()).toEqual(['t2', 't3']);
  });

  it('hides a WHOLE bundle with no working member, sublanes included', () => {
    const drawn = bundleEdges(
      [edge({ id: 't1', status: 'down' }), edge({ id: 't2', status: 'unknown' })],
      true,
    );
    expect(drawn.find((e) => e.bundle)?.status).toBe('down');
    expect(hideDownEdges(drawn, true)).toEqual([]);
  });

  it('never hides a working tunnel along with a down one in its bundle', () => {
    // The bundle is PAINTED down (one member is down), but the classic map
    // rolls a bundle with an up member up to up and keeps it - "Hide DOWN"
    // must not take the working tunnel off the map.
    const drawn = bundleEdges(
      [edge({ id: 't1', status: 'down' }), edge({ id: 't2', status: 'up' })],
      true,
    );
    expect(drawn.find((e) => e.bundle)?.status).toBe('down');
    expect(hideDownEdges(drawn, true)).toHaveLength(3);
  });

  it('keeps every sublane of a bundle that is not down', () => {
    const drawn = bundleEdges(
      [
        edge({ id: 'c1', kind: 'connection', status: 'stale' }),
        edge({ id: 'c2', kind: 'connection', status: 'down' }),
      ],
      true,
    );
    // Stale outranks down in a bundle of direct links.
    expect(drawn.find((e) => e.bundle)?.status).toBe('stale');
    expect(hideDownEdges(drawn, true).map((e) => e.id)).toHaveLength(3);
  });

  it('does not let one pair hide another pair\'s bundle', () => {
    const drawn = bundleEdges(
      [
        edge({ id: 't1', status: 'down' }),
        edge({ id: 't2', status: 'down' }),
        edge({ id: 't3', status: 'up', target: 'c' }),
        edge({ id: 't4', status: 'up', target: 'c' }),
      ],
      true,
    );
    const kept = hideDownEdges(drawn, true);
    expect(kept.filter((e) => e.sublane).map((e) => e.id).sort()).toEqual(['t3', 't4']);
    expect(kept.filter((e) => e.bundle)).toHaveLength(1);
  });
});

describe('bundleEdges: stale', () => {
  it('rolls a tunnel bundle up down-over-up even beside a stale member', () => {
    const bundle = bundleEdges(
      [edge({ id: 't1', status: 'stale' }), edge({ id: 't2', status: 'down' })],
      true,
    ).find((e) => e.bundle);
    expect(bundle?.status).toBe('down');
  });

  it('rolls a direct-link bundle up up > stale > down, like the classic map', () => {
    const roll = (...statuses: string[]) =>
      bundleEdges(
        statuses.map((status, i) => edge({ id: `c${i}`, kind: 'connection', status })),
        true,
      ).find((e) => e.bundle)?.status;
    expect(roll('stale', 'up')).toBe('up');
    expect(roll('up', 'stale', 'down')).toBe('up');
    expect(roll('down', 'stale')).toBe('stale');
    expect(roll('down', 'unknown')).toBe('down');
    expect(roll('unknown', 'pending')).toBe('unknown');
  });

  it('knows stale from unknown', () => {
    expect(isStaleLink('stale')).toBe(true);
    expect(isStaleLink(' STALE ')).toBe(true);
    expect(isStaleLink('unknown')).toBe(false);
    expect(isStaleLink(undefined)).toBe(false);
  });
});

describe('tunnelUpSeconds', () => {
  it('is a duration on OPNsense only', () => {
    expect(tunnelUpSeconds({ tunnel_uptime: 3700, status: 'up' }, 'opnsense')).toBe(3700);
    expect(tunnelUpSeconds({ tunnel_uptime: 3700, status: 'up' }, 'OPNsense')).toBe(3700);
  });

  it('is never an age on a FortiGate: the value is an SA lifetime, or 0/1', () => {
    expect(tunnelUpSeconds({ tunnel_uptime: 43200, status: 'up' }, 'fortigate')).toBeNull();
    expect(tunnelUpSeconds({ tunnel_uptime: 7200, status: 'up' }, 'fortigate')).toBeNull();
    expect(tunnelUpSeconds({ tunnel_uptime: 1, status: 'up' }, 'fortigate')).toBeNull();
  });

  it('is unknown for any other or missing vendor', () => {
    expect(tunnelUpSeconds({ tunnel_uptime: 500, status: 'up' }, undefined)).toBeNull();
    expect(tunnelUpSeconds({ tunnel_uptime: 500, status: 'up' }, 'generic')).toBeNull();
  });

  it('is nothing for a tunnel that is not up, or reports no time', () => {
    expect(tunnelUpSeconds({ tunnel_uptime: 500, status: 'down' }, 'opnsense')).toBeNull();
    expect(tunnelUpSeconds({ tunnel_uptime: 0, status: 'up' }, 'opnsense')).toBeNull();
    expect(tunnelUpSeconds({ status: 'up' }, 'opnsense')).toBeNull();
  });

  it('formats a duration', () => {
    expect(formatUpDuration(90061)).toBe('1d 1h');
    expect(formatUpDuration(3700)).toBe('1h 1m');
    expect(formatUpDuration(125)).toBe('2m');
    expect(formatUpDuration(null)).toBe('');
    expect(formatUpDuration(0)).toBe('');
  });
});

const DIALUP: VpnMapTunnel[] = [
  // The dial-up phase 1's config row: idle, nobody behind it.
  { tunnel_name: 'ra-vpn', status: 'down', tunnel_type: 'ipsec', phase1_name: 'ra-vpn' },
  // Two connected users.
  { tunnel_name: 'ra-vpn_0', status: 'up', remote_ip: '198.51.100.7', tunnel_type: 'ipsec-dialup', tunnel_group: 'ra-vpn', tunnel_uptime: 43200 },
  { tunnel_name: 'ra-vpn_1', status: 'up', remote_ip: '198.51.100.9', tunnel_type: 'ipsec-dialup', tunnel_group: 'ra-vpn', tunnel_uptime: 43200 },
  // A config row whose "up" was borrowed from an instance: not a peer.
  { tunnel_name: 'fwm-t5', status: 'up', status_inferred: true, tunnel_type: 'ipsec' },
  // A tunnel to a monitored device: not off-net.
  { tunnel_name: 'to-branch', status: 'up', matched_device_id: 9, matched_name: 'branch-fw', remote_ip: '203.0.113.20' },
];

describe('offnetPeers', () => {
  it('lists exactly the peers the "N connected" line counts', () => {
    const peers = offnetPeers(DIALUP, 'fortigate');
    expect(peers).toHaveLength(offnetConnectedCount(DIALUP));
    expect(peers.map((p) => p.remoteIp)).toEqual(['198.51.100.7', '198.51.100.9']);
    expect(peers[0].tunnelName).toBe('ra-vpn_0');
    expect(peers[0].tunnelGroup).toBe('ra-vpn');
  });

  it('shows no "connected for" on a FortiGate: its value is the SA lifetime', () => {
    expect(offnetPeers(DIALUP, 'fortigate').every((p) => p.upSeconds === null)).toBe(true);
  });

  it('shows a real duration on OPNsense', () => {
    const peers = offnetPeers(
      [{ tunnel_name: 'rw-1', status: 'up', remote_ip: '198.51.100.30', tunnel_uptime: 600 }],
      'opnsense',
    );
    expect(peers[0].upSeconds).toBe(600);
  });

  it('survives a null or missing list', () => {
    expect(offnetPeers(null, 'opnsense')).toEqual([]);
    expect(offnetPeers(undefined, undefined)).toEqual([]);
  });
});

describe('deviceMatchedTunnels', () => {
  it('lists one entry per logical tunnel to a monitored peer', () => {
    const rows: VpnMapTunnel[] = [
      { tunnel_name: 'fwm-t5', status: 'unknown', tunnel_group: 'fwm-t5', matched_device_id: 9, matched_name: 'branch-fw', interface_name: 'wan1' },
      { tunnel_name: 'fwm-t5_0', status: 'up', tunnel_group: 'fwm-t5', matched_device_id: 9, matched_name: 'branch-fw', remote_ip: '203.0.113.20', fresh: true },
      { tunnel_name: 'ra-vpn', status: 'down' },
    ];
    const tunnels = deviceMatchedTunnels(rows, 'fortigate');
    expect(tunnels).toHaveLength(1);
    expect(tunnels[0]).toMatchObject({
      label: 'fwm-t5',
      status: 'up',
      peerDeviceId: 9,
      peerName: 'branch-fw',
      // The first NON-EMPTY address, not row 0's empty one.
      remoteIp: '203.0.113.20',
      interfaceName: 'wan1',
      rows: 2,
      upSeconds: null,
    });
  });
});

describe('deviceVpnBadge', () => {
  it('counts logical tunnels plus the off-net line, never rows', () => {
    expect(deviceVpnBadge(DIALUP)).toEqual({ up: 2, total: 2 });
  });

  it('does not count an idle dial-up phase 1 as a tunnel that is down', () => {
    expect(deviceVpnBadge([{ tunnel_name: 'ra-vpn', status: 'down' }])).toEqual({ up: 0, total: 0 });
  });

  it('counts a matched tunnel that is down', () => {
    expect(
      deviceVpnBadge([{ tunnel_name: 't1', status: 'down', matched_device_id: 4 }]),
    ).toEqual({ up: 0, total: 1 });
  });
});
