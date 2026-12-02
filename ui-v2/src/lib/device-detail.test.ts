import { describe, expect, it } from 'vitest';
import {
  deviceHeaderTiles,
  filterInterfaces,
  filterTunnels,
  formatDeviceUptime,
  formatInterfaceSpeed,
  formatTunnelUptime,
  groupSensors,
  interfaceAdminState,
  interfaceErrorCount,
  interfaceFilters,
  interfaceOperState,
  interfaceTypeLabel,
  isHaPrimary,
  relativeAge,
  sensorInAlarm,
  sensorKind,
  sortInterfaces,
  tunnelClaim,
  tunnelCountersObserved,
  tunnelFilters,
  tunnelUptimeCell,
  tunnelUptimeIsAge,
  type DeviceInterface,
  type DeviceSensor,
  type DeviceTunnel,
} from './device-detail';

describe('formatDeviceUptime', () => {
  it('divides the raw SNMP ticks by 100 once', () => {
    // system_status.uptime is stored in HUNDREDTHS of a second (the raw
    // sysUpTime ticks) — internal/snmp/vendor_generic.go:79.
    expect(formatDeviceUptime(3_600_000)).toBe('10h 0m');
    expect(formatDeviceUptime(8_640_000)).toBe('1d 0h');
    expect(formatDeviceUptime(300_000)).toBe('50m');
  });

  it('renders a dash when there is no uptime', () => {
    expect(formatDeviceUptime(0)).toBe('—');
    expect(formatDeviceUptime(null)).toBe('—');
    expect(formatDeviceUptime(undefined)).toBe('—');
  });
});

describe('deviceHeaderTiles', () => {
  it('shows sessions and uptime for a bare device', () => {
    const tiles = deviceHeaderTiles({ session_count: 12, uptime: 300_000 });
    expect(tiles.map((t) => t.key)).toEqual(['sessions', 'uptime']);
    expect(tiles[0].value).toBe('12');
  });

  it('hides the firmware tile for a device that reports no version', () => {
    const tiles = deviceHeaderTiles({ session_count: 1, uptime: 1000 });
    expect(tiles.map((t) => t.key)).not.toContain('firmware');
  });

  it('shows the firmware tile when the version is present', () => {
    const tiles = deviceHeaderTiles({ version: 'v7.2.4', session_count: 1, uptime: 1000 });
    const firmware = tiles.find((t) => t.key === 'firmware');
    expect(firmware?.value).toBe('v7.2.4');
  });

  it('shows the session rates only when one of them is non-zero', () => {
    const none = deviceHeaderTiles({ session_rate_1: 0, session_rate_10: 0 });
    expect(none.map((t) => t.key)).not.toContain('session-rate');
    const some = deviceHeaderTiles({ session_rate_1: 4, session_rate_60: 9 });
    const rate = some.find((t) => t.key === 'session-rate');
    expect(rate?.value).toContain('1m 4');
    expect(rate?.value).toContain('60m 9');
  });

  it('shows IPv6 sessions only when there are some', () => {
    expect(deviceHeaderTiles({ session_count_6: 0 }).map((t) => t.key)).not.toContain('ipv6');
    expect(deviceHeaderTiles({ session_count_6: 7 }).map((t) => t.key)).toContain('ipv6');
  });

  it('shows SSL-VPN only when there are users or tunnels', () => {
    expect(deviceHeaderTiles({ sslvpn_users: 0, sslvpn_tunnels: 0 }).map((t) => t.key)).not.toContain(
      'sslvpn',
    );
    const tiles = deviceHeaderTiles({ sslvpn_users: 2, sslvpn_tunnels: 1 });
    expect(tiles.find((t) => t.key === 'sslvpn')?.value).toBe('2 users / 1 tunnels');
  });

  it('shows the AV and IPS signature versions only when present', () => {
    expect(deviceHeaderTiles({}).map((t) => t.key)).not.toContain('av');
    expect(deviceHeaderTiles({}).map((t) => t.key)).not.toContain('ips');
    const tiles = deviceHeaderTiles({ av_version: '58.0', ips_version: '7.0' });
    expect(tiles.find((t) => t.key === 'av')?.value).toBe('58.0');
    expect(tiles.find((t) => t.key === 'ips')?.value).toBe('7.0');
  });

  it('returns nothing when there is no system status at all', () => {
    expect(deviceHeaderTiles(null)).toEqual([]);
    expect(deviceHeaderTiles(undefined)).toEqual([]);
  });
});

describe('formatInterfaceSpeed', () => {
  it('prefers high_speed, which is in megabits', () => {
    expect(formatInterfaceSpeed({ high_speed: 1000, speed: 1_000_000_000 })).toBe('1 Gbps');
    expect(formatInterfaceSpeed({ high_speed: 100 })).toBe('100 Mbps');
  });

  it('falls back to speed, which is in bits per second', () => {
    expect(formatInterfaceSpeed({ speed: 1_000_000_000 })).toBe('1 Gbps');
    expect(formatInterfaceSpeed({ speed: 100_000_000 })).toBe('100 Mbps');
    expect(formatInterfaceSpeed({ speed: 100 })).toBe('100 bps');
  });

  it('renders a dash when the device reports no speed', () => {
    expect(formatInterfaceSpeed({})).toBe('—');
  });
});

describe('interface states', () => {
  it('separates the admin state from the operational one', () => {
    const iface: DeviceInterface = { status: 'down', admin_status: 'up' };
    expect(interfaceOperState(iface)).toBe('down');
    expect(interfaceAdminState(iface)).toBe('up');
  });

  it('reports an unknown state for anything it does not know', () => {
    expect(interfaceOperState({ status: 'weird' })).toBe('unknown');
    expect(interfaceAdminState({})).toBe('unknown');
  });

  it('adds the in and out error counts', () => {
    expect(interfaceErrorCount({ in_errors: 2, out_errors: 3 })).toBe(5);
    expect(interfaceErrorCount({})).toBe(0);
  });

  it('names the interface type', () => {
    expect(interfaceTypeLabel({ type_name: 'ethernetCsmacd' })).toBe('ethernetCsmacd');
    expect(interfaceTypeLabel({ type: 6 })).toBe('Type 6');
    expect(interfaceTypeLabel({})).toBe('—');
  });
});

describe('interfaceFilters', () => {
  const interfaces: DeviceInterface[] = [
    { index: 1, name: 'wan1', status: 'up', type_name: 'ethernetCsmacd' },
    { index: 2, name: 'wan2', status: 'down', type_name: 'ethernetCsmacd' },
    { index: 3, name: 'lan', status: 'up', type_name: 'propVirtual' },
  ];

  it('counts All, Up and Down', () => {
    const filters = interfaceFilters(interfaces);
    expect(filters[0]).toEqual({ key: 'all', label: 'All', count: 3 });
    expect(filters[1]).toEqual({ key: 'up', label: 'Up', count: 2 });
    expect(filters[2]).toEqual({ key: 'down', label: 'Down', count: 1 });
  });

  it('adds one pill per interface type', () => {
    const filters = interfaceFilters(interfaces);
    expect(filters.find((f) => f.key === 'ethernetcsmacd')?.count).toBe(2);
    expect(filters.find((f) => f.key === 'propvirtual')?.count).toBe(1);
  });

  it('filters by state, by type and by the search box', () => {
    expect(filterInterfaces(interfaces, 'up', '')).toHaveLength(2);
    expect(filterInterfaces(interfaces, 'down', '')).toHaveLength(1);
    expect(filterInterfaces(interfaces, 'propvirtual', '')).toHaveLength(1);
    expect(filterInterfaces(interfaces, 'all', 'wan1')).toHaveLength(1);
  });

  it('searches the alias too', () => {
    const aliased: DeviceInterface[] = [{ index: 9, name: 'port9', alias: 'WAN uplink' }];
    expect(filterInterfaces(aliased, 'all', 'uplink')).toHaveLength(1);
  });

  it('sorts the up interfaces first, then by name', () => {
    const sorted = sortInterfaces(interfaces).map((i) => i.name);
    expect(sorted).toEqual(['lan', 'wan1', 'wan2']);
  });
});

describe('formatTunnelUptime', () => {
  it('reads tunnel_uptime as seconds', () => {
    expect(formatTunnelUptime(90)).toBe('1m');
    expect(formatTunnelUptime(3600)).toBe('1h 0m');
    expect(formatTunnelUptime(90_000)).toBe('1d 1h');
  });

  it('renders a dash for a tunnel that reports no uptime', () => {
    expect(formatTunnelUptime(0)).toBe('—');
    expect(formatTunnelUptime(undefined)).toBe('—');
  });
});

describe('tunnelClaim', () => {
  it('claims up or down from either the status or the state', () => {
    expect(tunnelClaim({ status: 'up' })).toBe('up');
    expect(tunnelClaim({ state: 'up' })).toBe('up');
    expect(tunnelClaim({ status: 'down' })).toBe('down');
    expect(tunnelClaim({ status: 'configured' })).toBe('');
  });
});

describe('tunnelCountersObserved', () => {
  it('is true when the row reports bytes', () => {
    expect(tunnelCountersObserved({ bytes_in: 1 })).toBe(true);
    expect(tunnelCountersObserved({ bytes_out: 1 })).toBe(true);
  });

  it('is false for a config-only row that claims nothing', () => {
    expect(tunnelCountersObserved({ status: 'configured' })).toBe(false);
  });

  it('is false for an INFERRED up row that reports no bytes', () => {
    expect(tunnelCountersObserved({ status: 'up', status_inferred: true })).toBe(false);
  });

  it('is true for an up row that claims liveness', () => {
    expect(tunnelCountersObserved({ status: 'up' })).toBe(true);
  });
});

describe('tunnelUptimeCell', () => {
  const NOW = Date.parse('2026-11-20T12:00:00Z');

  it('shows the uptime of an up tunnel only for a vendor that reports an age', () => {
    expect(tunnelUptimeCell({ status: 'up', tunnel_uptime: 3600 }, true, NOW).text).toBe('1h 0m');
  });

  it('never shows a FortiGate SA lifetime as an age', () => {
    // A dial-up row carries the configured lifetime (43200), a static one 0/1.
    expect(tunnelUptimeIsAge('fortigate')).toBe(false);
    expect(tunnelUptimeIsAge('opnsense')).toBe(true);
    expect(tunnelUptimeIsAge(undefined)).toBe(false);
    const cell = tunnelUptimeCell({ status: 'up', tunnel_uptime: 43_200 }, false, NOW);
    expect(cell.text).toBe('—');
  });

  it('shows "last up" for a down tunnel, never an age', () => {
    // A FortiGate dial-up row carries the configured SA lifetime, not an
    // age. The "last up" chip is the honest answer.
    const cell = tunnelUptimeCell(
      { status: 'down', tunnel_uptime: 43_200, last_up_at: '2026-11-20T10:00:00Z' },
      true,
      NOW,
    );
    expect(cell.text).toBe('last up 2h ago');
    expect(cell.text).not.toContain('12h');
  });

  it('shows a dash for a down tunnel with no known up', () => {
    expect(tunnelUptimeCell({ status: 'down' }, false, NOW).text).toBe('—');
  });
});

describe('relativeAge', () => {
  const NOW = Date.parse('2026-11-20T12:00:00Z');
  it('describes the distance from now', () => {
    expect(relativeAge('2026-11-20T11:59:30Z', NOW)).toBe('just now');
    expect(relativeAge('2026-11-20T11:55:00Z', NOW)).toBe('5m ago');
    expect(relativeAge('2026-11-20T09:00:00Z', NOW)).toBe('3h ago');
    expect(relativeAge('2026-11-17T12:00:00Z', NOW)).toBe('3d ago');
  });
});

describe('tunnelFilters', () => {
  const tunnels: DeviceTunnel[] = [
    { tunnel_name: 'a', status: 'up' },
    { tunnel_name: 'b', status: 'down' },
    { tunnel_name: 'c', status: 'down' },
  ];

  it('counts All, Up and Down', () => {
    expect(tunnelFilters(tunnels)).toEqual([
      { key: 'all', label: 'All', count: 3 },
      { key: 'up', label: 'Up', count: 1 },
      { key: 'down', label: 'Down', count: 2 },
    ]);
  });

  it('filters by state and searches four fields', () => {
    expect(filterTunnels(tunnels, 'down', '')).toHaveLength(2);
    const named: DeviceTunnel[] = [
      { tunnel_name: 'dialup-10.0.0.1', phase1_name: 'p1', interface_name: 'wan1', remote_ip: '192.0.2.4' },
    ];
    expect(filterTunnels(named, 'all', 'p1')).toHaveLength(1);
    expect(filterTunnels(named, 'all', 'wan1')).toHaveLength(1);
    expect(filterTunnels(named, 'all', '192.0.2.4')).toHaveLength(1);
  });
});

describe('sensors', () => {
  const sensors: DeviceSensor[] = [
    { name: 'CPU LM75 Temp', value: 52.5, unit: 'C', status: 'normal' },
    { name: 'System Fan 1', value: 4200, unit: 'RPM', status: 'alarm' },
    { name: 'PSU 1', value: 1, unit: '', status: 'normal' },
    { name: 'VBAT', value: 12.4, unit: 'V', status: 'normal' },
    { name: 'Something else', value: 1, unit: '', status: 'normal' },
  ];

  it('derives the kind of a sensor from its name and unit', () => {
    expect(sensorKind(sensors[0])).toBe('temperature');
    expect(sensorKind(sensors[1])).toBe('fan');
    expect(sensorKind(sensors[2])).toBe('psu');
    expect(sensorKind(sensors[3])).toBe('voltage');
    expect(sensorKind(sensors[4])).toBe('other');
  });

  it('groups the sensors by kind', () => {
    const groups = groupSensors(sensors);
    expect(groups.map((g) => g.kind)).toEqual([
      'temperature',
      'fan',
      'psu',
      'voltage',
      'other',
    ]);
    expect(groups[0].sensors).toHaveLength(1);
  });

  it('marks an alarm sensor', () => {
    expect(sensorInAlarm(sensors[1])).toBe(true);
    expect(sensorInAlarm(sensors[0])).toBe(false);
  });
});

describe('isHaPrimary', () => {
  it('is true when the member serial is the master serial', () => {
    expect(isHaPrimary({ member_serial: 'FG100', master_serial: 'FG100' })).toBe(true);
    expect(isHaPrimary({ member_serial: 'FG101', master_serial: 'FG100' })).toBe(false);
  });

  it('is false when either serial is missing', () => {
    expect(isHaPrimary({ member_serial: 'FG100' })).toBe(false);
    expect(isHaPrimary({ master_serial: 'FG100' })).toBe(false);
    expect(isHaPrimary(null)).toBe(false);
  });
});
