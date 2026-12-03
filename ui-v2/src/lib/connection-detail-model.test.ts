import { describe, expect, it } from 'vitest';
import {
  bridgeSubtitle,
  buildTunnelPathModel,
  connectionDetailTabs,
  discoveryKind,
  discoveryMethodLabel,
  groupSideTunnels,
  headlineBytes,
  isArpInferred,
  normalizeIfName,
  pairLinkInterfaces,
  resolveDetailTab,
} from './connections';

describe('discoveryKind', () => {
  it('is Manual for a link an operator declared, whatever its stored method', () => {
    // The column default is "ip_match": a manual link must not read "Direct".
    expect(discoveryKind({ auto_detected: false, match_method: 'ip_match' })).toBe('manual');
    expect(discoveryKind({})).toBe('manual');
  });

  it('tells a direct match from an inferred pairing', () => {
    for (const method of ['ip_match', 'interface_ip', 'bidirectional', 'provisioned', 'lldp_neighbor']) {
      expect(discoveryKind({ auto_detected: true, match_method: method })).toBe('direct');
    }
    for (const method of ['tunnel_indirect', 'wan_inferred', 'name_match', 'overlay_name']) {
      expect(discoveryKind({ auto_detected: true, match_method: method })).toBe('indirect');
    }
  });
});

describe('discoveryMethodLabel', () => {
  it('names how a link was found', () => {
    expect(discoveryMethodLabel({ auto_detected: true, match_method: 'provisioned' })).toBe('Provisioned');
    expect(discoveryMethodLabel({ auto_detected: true, match_method: 'tunnel_overlay' })).toBe('Tunnel subnet');
    expect(discoveryMethodLabel({ auto_detected: true, match_method: 'fdb_match' })).toBe('MAC-table matched');
    expect(discoveryMethodLabel({ auto_detected: true, match_method: 'arp_match' })).toBe('ARP inferred');
  });

  it('shows an unknown method as sent, and Manual for a declared link', () => {
    expect(discoveryMethodLabel({ auto_detected: true, match_method: 'future_method' })).toBe('future_method');
    expect(discoveryMethodLabel({ auto_detected: false, match_method: 'ip_match' })).toBe('Manual');
    expect(discoveryMethodLabel(null)).toBe('');
  });

  it('marks only the ARP tier as inferred for the map', () => {
    expect(isArpInferred({ match_method: 'arp_match' })).toBe(true);
    expect(isArpInferred({ match_method: 'lldp_neighbor' })).toBe(false);
  });
});

describe('bridgeSubtitle', () => {
  it('is nothing for a VPN link: no ports, no L2 method', () => {
    expect(bridgeSubtitle({ match_method: 'provisioned', status: 'up' })).toBeNull();
    expect(bridgeSubtitle(null)).toBeNull();
  });

  it('carries the ports, the method, the VLANs and the stale flag', () => {
    expect(
      bridgeSubtitle({
        source_if_name: 'port5',
        dest_if_name: 'lan3',
        match_method: 'lldp_neighbor',
        vlan_ids: '10,20',
        status: 'stale',
      }),
    ).toEqual({
      ports: { source: 'port5', dest: 'lan3' },
      method: 'LLDP confirmed',
      vlans: '10,20',
      stale: true,
    });
  });

  it('reads "?" for the end whose port is unknown (one-sided evidence)', () => {
    const subtitle = bridgeSubtitle({ source_if_name: 'dmz', match_method: 'arp_match', status: 'up' });
    expect(subtitle?.ports).toEqual({ source: 'dmz', dest: '?' });
    expect(subtitle?.method).toBe('ARP inferred');
    expect(subtitle?.stale).toBe(false);
  });
});

describe('connectionDetailTabs', () => {
  const ids = (family: string | undefined) => connectionDetailTabs(family).map((tab) => tab.id);

  it('gives a tunnel the paired table and both ends', () => {
    expect(ids('tunnel')).toEqual(['overview', 'families', 'source', 'dest', 'evidence', 'traffic', 'events']);
  });

  it('gives a direct link interfaces and evidence, and no tunnel tabs', () => {
    expect(ids('direct')).toEqual(['overview', 'interfaces', 'evidence', 'traffic', 'events']);
  });

  it('gives an overlay one tab for the overlays and their carrier tunnels', () => {
    expect(ids('overlay')).toEqual(['overview', 'overlay', 'traffic', 'events']);
    // A link to the old per-side carrier tab falls back instead of opening an empty one.
    expect(resolveDetailTab('source', 'overlay')).toBe('overview');
  });

  it('gives an off-net link its peers only: nothing reports the far side', () => {
    expect(ids('offnet')).toEqual(['overview', 'source', 'traffic', 'events']);
  });

  it('offers only the common tabs until the family is known', () => {
    expect(ids(undefined)).toEqual(['overview', 'traffic', 'events']);
  });

  it('falls back to the overview for a tab the family lacks', () => {
    expect(resolveDetailTab('families', 'direct')).toBe('overview');
    expect(resolveDetailTab('interfaces', 'direct')).toBe('interfaces');
    expect(resolveDetailTab('events', undefined)).toBe('events');
  });
});

describe('groupSideTunnels', () => {
  it('groups one end\'s rows by logical tunnel and keeps the first real address', () => {
    const groups = groupSideTunnels([
      { tunnel_name: 'fwm-t5', tunnel_group: 'fwm-t5', status: 'unknown' },
      { tunnel_name: 'dialup-0', tunnel_group: 'fwm-t5', status: 'up', remote_ip: '203.0.113.20' },
      { tunnel_name: 'other', phase1_name: 'other', status: 'down', last_up_at: '2026-11-30T10:00:00Z' },
      { tunnel_name: 'other-2', phase1_name: 'other', status: 'down', last_up_at: '2026-11-30T12:00:00Z' },
    ]);
    expect(groups.map((g) => g.label)).toEqual(['fwm-t5', 'other']);
    expect(groups[0]).toMatchObject({ claim: 'up', remoteIp: '203.0.113.20', chartGroup: 'fwm-t5' });
    expect(groups[0].rows).toHaveLength(2);
    // The MOST RECENT time any member was seen up.
    expect(groups[1]).toMatchObject({ claim: 'down', lastUpAt: '2026-11-30T12:00:00Z' });
  });

  it('survives a null list', () => {
    expect(groupSideTunnels(null)).toEqual([]);
  });
});

describe('buildTunnelPathModel chart groups', () => {
  it('asks each end for the tunnel by the name THAT end knows', () => {
    const model = buildTunnelPathModel({
      source_tunnels: [{ tunnel_name: 'to-b', phase1_name: 'to-b', local_subnet: '192.0.2.0/25', remote_subnet: '192.0.2.128/25', status: 'up' }],
      dest_tunnels: [{ tunnel_name: 'to-a', phase1_name: 'to-a', local_subnet: '192.0.2.128/25', remote_subnet: '192.0.2.0/25', status: 'up' }],
    });
    expect(model).toHaveLength(1);
    expect(model[0].sourceChartGroup).toBe('to-b');
    expect(model[0].destChartGroup).toBe('to-a');
  });

  it('has no chart group for an end that reported nothing', () => {
    const model = buildTunnelPathModel({
      source_tunnels: [{ tunnel_name: 'only-here', phase1_name: 'only-here', status: 'up' }],
      dest_tunnels: [],
    });
    expect(model[0].sourceChartGroup).toBe('only-here');
    expect(model[0].destChartGroup).toBe('');
  });
});

describe('pairLinkInterfaces', () => {
  const conn = { source_device_id: 1, dest_device_id: 2 };

  it('normalises the separators vendors disagree on', () => {
    expect(normalizeIfName('Port 1')).toBe('port1');
    expect(normalizeIfName('port-1')).toBe('port1');
    expect(normalizeIfName('port_1.10')).toBe('port110');
  });

  it('treats a port-level link as resolved, and reports differing subnets', () => {
    const pairing = pairLinkInterfaces(
      [
        { device_id: 1, if_name: 'dmz', subnet: '192.0.2.0/25' },
        { device_id: 2, if_name: 'lan3', subnet: '192.0.2.128/25' },
      ],
      { ...conn, source_if_name: 'dmz', dest_if_name: 'lan3' },
    );
    expect(pairing.portLevel).toBe(true);
    expect(pairing.segments).toEqual([]);
    expect(pairing.leftover.source.map((f) => f.if_name)).toEqual(['dmz']);
    expect(pairing.leftover.dest.map((f) => f.if_name)).toEqual(['lan3']);
    expect(pairing.subnets).toEqual(['192.0.2.0/25', '192.0.2.128/25']);
  });

  it('pairs the two ends of one VLAN even when they are named differently', () => {
    const pairing = pairLinkInterfaces(
      [
        { device_id: 1, if_name: 'vlan10', vlan_id: 10 },
        { device_id: 2, if_name: 'igb1.10', vlan_id: 10 },
      ],
      conn,
    );
    expect(pairing.segments).toHaveLength(1);
    expect(pairing.segments[0]).toMatchObject({ label: 'VLAN 10', kind: 'vlan' });
    expect(pairing.leftover).toEqual({ source: [], dest: [] });
  });

  it('pairs by shared network, and by a sub-interface with its listed parent', () => {
    const pairing = pairLinkInterfaces(
      [
        { device_id: 1, if_name: 'br0', kind: 'bridge', subnet: '198.51.100.0/24' },
        { device_id: 1, if_name: 'br0.20', parent: 'br0', vlan_id: 20 },
        { device_id: 2, if_name: 'lan', subnet: '198.51.100.0/24' },
      ],
      conn,
    );
    expect(pairing.segments).toHaveLength(1);
    expect(pairing.segments[0].label).toBe('br0');
    expect(pairing.segments[0].source).toHaveLength(2);
    expect(pairing.segments[0].dest).toHaveLength(1);
  });

  it('does not merge two VLANs just because they share an unlisted parent', () => {
    const pairing = pairLinkInterfaces(
      [
        { device_id: 1, if_name: 'trunk.10', parent: 'trunk', vlan_id: 10 },
        { device_id: 2, if_name: 'trunk.20', parent: 'trunk', vlan_id: 20 },
      ],
      conn,
    );
    expect(pairing.segments).toEqual([]);
    expect(pairing.leftover.source).toHaveLength(1);
    expect(pairing.leftover.dest).toHaveLength(1);
  });

  it('survives a null list', () => {
    expect(pairLinkInterfaces(null, conn)).toEqual({
      portLevel: false,
      segments: [],
      leftover: { source: [], dest: [] },
      subnets: [],
    });
  });
});

describe('headlineBytes', () => {
  it('uses the source window for a tunnel, never the lifetime counters', () => {
    const headline = headlineBytes({
      family: 'tunnel',
      window_hours: 24,
      source_window: { in_bytes: 100, out_bytes: 200 },
      dest_window: { in_bytes: 190, out_bytes: 110 },
      total_bytes_in: 999_999,
      total_bytes_out: 888_888,
    });
    expect(headline).toMatchObject({ inBytes: 100, outBytes: 200, inLabel: 'In (24h)', outLabel: 'Out (24h)' });
    expect(headline.note).toContain('destination counted 190 bytes in');
  });

  it('keeps the lifetime counters, labelled as such, for every other family', () => {
    for (const family of ['direct', 'overlay', 'offnet']) {
      const headline = headlineBytes({
        family,
        window_hours: 24,
        source_window: { in_bytes: 1, out_bytes: 2 },
        total_bytes_in: 50,
        total_bytes_out: 60,
      });
      expect(headline).toMatchObject({ inBytes: 50, outBytes: 60, inLabel: 'Cumulative in' });
    }
  });

  it('falls back to the lifetime counters for a tunnel with no window', () => {
    expect(headlineBytes({ family: 'tunnel', total_bytes_in: 5, total_bytes_out: 6 })).toMatchObject({
      inBytes: 5,
      outBytes: 6,
      inLabel: 'Cumulative in',
    });
  });
});
