/**
 * Pure helpers for the device detail page.
 *
 * Everything here is a FUNCTION OF THE SERVER'S DATA, with no React and no
 * fetching, so it can be pinned by a unit test:
 *
 *   - the device page's header tiles, which V1 rendered only for the
 *     vendors that actually report the field
 *     (cmd/api/static/js/admin-device-detail.js:336-420);
 *   - the interface table's speed, admin state and expanded detail;
 *   - the tunnel table's uptime and counter columns, including the rule
 *     that a FortiGate `tunnel_uptime` is NOT an age
 *     (cmd/api/static/js/admin-common.js:2188-2216);
 *   - the sensor grouping and the HA primary marker.
 */

import { formatDateTime } from '@/lib/utils';
import { syncTone } from '@/lib/device-status';

/** The system_status block of the device detail payload. */
export interface DeviceSystemStatus {
  session_count?: number;
  uptime?: number;
  version?: string;
  session_rate_1?: number;
  session_rate_10?: number;
  session_rate_30?: number;
  session_rate_60?: number;
  session_count_6?: number;
  sslvpn_users?: number;
  sslvpn_tunnels?: number;
  av_version?: string;
  ips_version?: string;
  cpu_usage?: number;
  memory_usage?: number;
  disk_usage?: number;
  disk_total?: number;
  timestamp?: string;
}

/** One interface_stats row. */
export interface DeviceInterface {
  index?: number;
  name?: string;
  alias?: string;
  type?: number;
  type_name?: string;
  speed?: number;
  high_speed?: number;
  status?: string;
  admin_status?: string;
  description?: string;
  mtu?: number;
  mac_address?: string;
  vlan_id?: number;
  in_bytes?: number;
  out_bytes?: number;
  in_packets?: number;
  out_packets?: number;
  in_errors?: number;
  out_errors?: number;
  in_discards?: number;
  out_discards?: number;
}

/** One vpn_status row. */
export interface DeviceTunnel {
  tunnel_name?: string;
  tunnel_group?: string;
  tunnel_type?: string;
  phase1_name?: string;
  interface_name?: string;
  remote_ip?: string;
  remote_subnet?: string;
  local_subnet?: string;
  mode?: string;
  status?: string;
  state?: string;
  status_inferred?: boolean;
  bytes_in?: number;
  bytes_out?: number;
  tunnel_uptime?: number;
  last_up_at?: string | null;
  /** The monitored device at the far end, when the server resolved one. */
  remote_device_id?: number | null;
}

/** One hardware_sensors row. */
export interface DeviceSensor {
  name?: string;
  type?: string;
  value?: number;
  unit?: string;
  status?: string;
}

/** One ha_status row. */
export interface HaMember {
  member_serial?: string;
  master_serial?: string;
  member_hostname?: string;
  system_mode?: string;
  group_name?: string;
  sync_status?: string;
}

/** A header tile: a label, a value and an optional hint. */
export interface HeaderTile {
  key: string;
  label: string;
  value: string;
  /** A short explanatory line under the value. */
  hint?: string;
}

// ---------------------------------------------------------------------------
// Header tiles
// ---------------------------------------------------------------------------

/**
 * The device uptime, formatted.
 *
 * `system_status.uptime` is stored in HUNDREDTHS of a second — the raw SNMP
 * sysUpTime ticks (internal/snmp/vendor_generic.go:79 and every other vendor
 * profile: "store RAW hundredths, the consumer divides by 100 once"). V1
 * divided by 100 for the same reason
 * (cmd/api/static/js/admin-device-detail.js:2858-2867).
 */
export function formatDeviceUptime(ticks: number | null | undefined): string {
  if (ticks === null || ticks === undefined || !isFinite(ticks) || ticks <= 0) return '—';
  const totalSec = Math.floor(ticks / 100);
  if (totalSec <= 0) return '—';
  const days = Math.floor(totalSec / 86400);
  const hours = Math.floor((totalSec % 86400) / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

/**
 * The tiles above the device page's tabs.
 *
 * A tile is rendered ONLY when the field is present for that device, exactly
 * as V1 did: a FortiGate reports firmware, an OPNsense does not, and showing
 * an empty "Firmware —" tile on every device is noise. The rules below are
 * V1's (cmd/api/static/js/admin-device-detail.js:336-420):
 *
 *   - sessions and uptime are always shown;
 *   - firmware only when `version` is set;
 *   - the session RATES only when at least one of them is non-zero;
 *   - IPv6 sessions only when non-zero;
 *   - SSL-VPN only when users or tunnels are non-zero;
 *   - the AV and IPS signature versions only when set.
 */
export function deviceHeaderTiles(status: DeviceSystemStatus | null | undefined): HeaderTile[] {
  if (!status) return [];
  const tiles: HeaderTile[] = [];

  tiles.push({
    key: 'sessions',
    label: 'Active sessions',
    value: formatCount(status.session_count),
  });

  tiles.push({
    key: 'uptime',
    label: 'Uptime',
    value: formatDeviceUptime(status.uptime),
    hint: 'Since the last reboot',
  });

  if (status.version) {
    tiles.push({ key: 'firmware', label: 'Firmware', value: status.version });
  }

  const rates = [
    status.session_rate_1,
    status.session_rate_10,
    status.session_rate_30,
    status.session_rate_60,
  ];
  if (rates.some((r) => Number(r) > 0)) {
    tiles.push({
      key: 'session-rate',
      label: 'Session rate',
      value: `1m ${status.session_rate_1 ?? 0} · 10m ${status.session_rate_10 ?? 0} · 30m ${
        status.session_rate_30 ?? 0
      } · 60m ${status.session_rate_60 ?? 0}`,
    });
  }

  if (Number(status.session_count_6) > 0) {
    tiles.push({
      key: 'ipv6',
      label: 'IPv6 sessions',
      value: formatCount(status.session_count_6),
    });
  }

  if (Number(status.sslvpn_users) > 0 || Number(status.sslvpn_tunnels) > 0) {
    tiles.push({
      key: 'sslvpn',
      label: 'SSL-VPN',
      value: `${status.sslvpn_users ?? 0} users / ${status.sslvpn_tunnels ?? 0} tunnels`,
    });
  }

  if (status.av_version) {
    tiles.push({ key: 'av', label: 'AV signatures', value: status.av_version });
  }

  if (status.ips_version) {
    tiles.push({ key: 'ips', label: 'IPS signatures', value: status.ips_version });
  }

  return tiles;
}

function formatCount(n: number | null | undefined): string {
  if (n === null || n === undefined || !isFinite(n)) return '—';
  return new Intl.NumberFormat('en-US').format(n);
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

/**
 * The interface link speed.
 *
 * `high_speed` is in MEGABITS (SNMP ifHighSpeed), `speed` in bits per
 * second — V1 preferred high_speed and fell back to speed
 * (cmd/api/static/js/admin-device-detail.js:2844-2856).
 */
export function formatInterfaceSpeed(iface: DeviceInterface): string {
  const high = Number(iface.high_speed ?? 0);
  if (high > 0) {
    return high >= 1000 ? `${Math.round(high / 1000)} Gbps` : `${high} Mbps`;
  }
  const speed = Number(iface.speed ?? 0);
  if (speed > 0) {
    const mbps = speed / 1_000_000;
    if (mbps >= 1000) return `${Math.round(mbps / 1000)} Gbps`;
    if (mbps >= 1) return `${Math.round(mbps)} Mbps`;
    return `${speed} bps`;
  }
  return '—';
}

/**
 * The interface's ADMIN state.
 *
 * `status` is the OPERATIONAL state (the link is up) and `admin_status` is
 * the configured one (the interface is enabled). A port that is enabled but
 * unplugged is admin-up and oper-down, and V1 showed both columns so the two
 * could not be confused.
 */
export function interfaceAdminState(
  iface: DeviceInterface,
): 'up' | 'down' | 'unknown' {
  const admin = (iface.admin_status ?? '').toLowerCase();
  if (admin === 'up' || admin === 'down') return admin;
  return 'unknown';
}

/** The interface's OPERATIONAL state. */
export function interfaceOperState(iface: DeviceInterface): 'up' | 'down' | 'unknown' {
  const oper = (iface.status ?? '').toLowerCase();
  if (oper === 'up' || oper === 'down') return oper;
  return 'unknown';
}

/** The interface's total error count (in + out). */
export function interfaceErrorCount(iface: DeviceInterface): number {
  return Number(iface.in_errors ?? 0) + Number(iface.out_errors ?? 0);
}

/** The interface type label: the reported name, or the raw type id. */
export function interfaceTypeLabel(iface: DeviceInterface): string {
  if (iface.type_name) return iface.type_name;
  if (iface.type !== undefined && iface.type !== null) return `Type ${iface.type}`;
  return '—';
}

/**
 * The filter pills of the interface table: All, Up, Down and one per
 * interface TYPE (V1: cmd/api/static/js/admin-device-detail.js:688-726).
 */
export interface InterfaceFilter {
  key: string;
  label: string;
  count: number;
}

export function interfaceFilters(interfaces: DeviceInterface[]): InterfaceFilter[] {
  const list = interfaces ?? [];
  const up = list.filter((i) => interfaceOperState(i) === 'up').length;
  const down = list.filter((i) => interfaceOperState(i) === 'down').length;
  const byType = new Map<string, number>();
  for (const iface of list) {
    const key = (iface.type_name || 'other').toLowerCase();
    byType.set(key, (byType.get(key) ?? 0) + 1);
  }
  const filters: InterfaceFilter[] = [
    { key: 'all', label: 'All', count: list.length },
    { key: 'up', label: 'Up', count: up },
    { key: 'down', label: 'Down', count: down },
  ];
  for (const key of [...byType.keys()].sort()) {
    filters.push({
      key,
      label: key.charAt(0).toUpperCase() + key.slice(1),
      count: byType.get(key) ?? 0,
    });
  }
  return filters;
}

/**
 * The interfaces that pass the pill and the search box.
 *
 * The search matches the interface NAME and its ALIAS (V1:
 * cmd/api/static/js/admin-device-detail.js:740-746).
 */
export function filterInterfaces(
  interfaces: DeviceInterface[],
  filter: string,
  search: string,
): DeviceInterface[] {
  const list = interfaces ?? [];
  let filtered = list;
  if (filter === 'up') filtered = list.filter((i) => interfaceOperState(i) === 'up');
  else if (filter === 'down') filtered = list.filter((i) => interfaceOperState(i) === 'down');
  else if (filter !== 'all') {
    filtered = list.filter((i) => (i.type_name || 'other').toLowerCase() === filter);
  }
  const q = search.trim().toLowerCase();
  if (!q) return filtered;
  return filtered.filter(
    (i) =>
      (i.name ?? '').toLowerCase().includes(q) ||
      (i.alias ?? '').toLowerCase().includes(q),
  );
}

/** The interfaces in V1's order: the up ones first, then by name. */
export function sortInterfaces(interfaces: DeviceInterface[]): DeviceInterface[] {
  return [...(interfaces ?? [])].sort((a, b) => {
    const aUp = interfaceOperState(a) === 'up';
    const bUp = interfaceOperState(b) === 'up';
    if (aUp && !bUp) return -1;
    if (!aUp && bUp) return 1;
    return (a.name ?? '').localeCompare(b.name ?? '');
  });
}

// ---------------------------------------------------------------------------
// Tunnels
// ---------------------------------------------------------------------------

/**
 * The tunnel's uptime, in seconds.
 *
 * `tunnel_uptime` is in SECONDS where it is an uptime at all
 * (cmd/api/static/js/admin-common.js:2188-2216). It is NOT an age for every
 * vendor: a FortiGate DIALUP row carries the configured SA lifetime (a
 * constant 43200 or 7200) and a FortiGate STATIC tunnel reports 0 or 1. V1
 * therefore showed `last_up_at` — a timestamp derived from rows that really
 * reported 'up' — instead of an age, and the legacy console asked for the
 * same rule here.
 */
export function formatTunnelUptime(seconds: number | null | undefined): string {
  const s = Number(seconds) || 0;
  if (s <= 0) return '—';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

/** The tunnel's liveness claim: 'up', 'down' or '' (it claims nothing). */
export function tunnelClaim(row: DeviceTunnel | null | undefined): 'up' | 'down' | '' {
  if (!row) return '';
  const status = (row.status ?? '').toLowerCase();
  const state = (row.state ?? '').toLowerCase();
  if (status === 'up' || state === 'up') return 'up';
  if (status === 'down' || state === 'down') return 'down';
  return '';
}

/**
 * Whether the row's byte counters are an OBSERVATION.
 *
 * A row that reads configuration and reports no counters must show a dash,
 * not "0 B" (cmd/api/static/js/admin-common.js:2174-2179): an inferred
 * status is not an observation either, and a row that claims nothing has
 * nothing to report.
 */
export function tunnelCountersObserved(row: DeviceTunnel | null | undefined): boolean {
  if (!row) return false;
  if ((row.bytes_in || 0) !== 0 || (row.bytes_out || 0) !== 0) return true;
  if (row.status_inferred) return false;
  return tunnelClaim(row) !== '';
}

/**
 * Whether a vendor's `tunnel_uptime` is a real age.
 *
 * Only OPNsense writes a monotonic uptime in seconds. A FortiGate dial-up row
 * carries the configured SA lifetime (a constant 43200 or 7200) and a
 * FortiGate static tunnel reports 0 or 1, and no other vendor profile is
 * confirmed — so anything but OPNsense would print a permanent "12h 0m" on a
 * tunnel that bounced a minute ago
 * (cmd/api/static/js/admin-common.js:2188-2206).
 */
export function tunnelUptimeIsAge(vendor: string | null | undefined): boolean {
  return (vendor ?? '').toLowerCase() === 'opnsense';
}

/**
 * The uptime cell of a tunnel row.
 *
 * An UP tunnel shows its uptime ONLY when the vendor reports a real age
 * (`uptimeIsAge`, see tunnelUptimeIsAge); otherwise it shows a dash rather
 * than a number that is not an age. A DOWN tunnel shows "last up <relative>"
 * from `last_up_at` — the timestamp the server derives from the rows that
 * really reported 'up' (internal/models/models.go, VPNStatus.LastUpAt). A
 * down tunnel with no known 'up' shows a dash.
 */
export function tunnelUptimeCell(
  row: DeviceTunnel | null | undefined,
  uptimeIsAge: boolean,
  now: number = Date.now(),
): { text: string; title?: string } {
  if (!row) return { text: '—' };
  if (tunnelClaim(row) === 'up') {
    if (!uptimeIsAge) {
      return { text: '—', title: 'This vendor does not report how long a tunnel has been up.' };
    }
    return { text: formatTunnelUptime(row.tunnel_uptime) };
  }
  const lastUp = row.last_up_at;
  if (lastUp) {
    const ms = new Date(lastUp).getTime();
    if (!isNaN(ms)) {
      return {
        text: `last up ${relativeAge(lastUp, now)}`,
        title: `Last observed up: ${formatDateTime(lastUp)}`,
      };
    }
  }
  return { text: '—' };
}

/** A compact relative age: "just now", "5m ago", "2h ago", "3d ago". */
export function relativeAge(iso: string | number | null | undefined, now: number = Date.now()): string {
  if (iso === null || iso === undefined) return 'never';
  const ms = typeof iso === 'number' ? iso : new Date(iso).getTime();
  if (isNaN(ms)) return 'never';
  const diffSec = Math.round((now - ms) / 1000);
  if (diffSec < 60) return 'just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

/** The filter pills of the tunnel table: All, Up, Down (V1). */
export interface TunnelFilter {
  key: string;
  label: string;
  count: number;
}

export function tunnelFilters(tunnels: DeviceTunnel[]): TunnelFilter[] {
  const list = tunnels ?? [];
  const up = list.filter((t) => tunnelClaim(t) === 'up').length;
  const down = list.filter((t) => tunnelClaim(t) === 'down').length;
  return [
    { key: 'all', label: 'All', count: list.length },
    { key: 'up', label: 'Up', count: up },
    { key: 'down', label: 'Down', count: down },
  ];
}

/** The tunnels that pass the pill and the search box (V1's four fields). */
export function filterTunnels(
  tunnels: DeviceTunnel[],
  filter: string,
  search: string,
): DeviceTunnel[] {
  const list = tunnels ?? [];
  let filtered = list;
  if (filter === 'up') filtered = list.filter((t) => tunnelClaim(t) === 'up');
  else if (filter === 'down') filtered = list.filter((t) => tunnelClaim(t) === 'down');
  const q = search.trim().toLowerCase();
  if (!q) return filtered;
  return filtered.filter(
    (t) =>
      (t.tunnel_name ?? '').toLowerCase().includes(q) ||
      (t.phase1_name ?? '').toLowerCase().includes(q) ||
      (t.interface_name ?? '').toLowerCase().includes(q) ||
      (t.remote_ip ?? '').toLowerCase().includes(q),
  );
}

// ---------------------------------------------------------------------------
// Sensors
// ---------------------------------------------------------------------------

export type SensorKind = 'temperature' | 'fan' | 'psu' | 'voltage' | 'other';

export interface SensorGroup {
  kind: SensorKind;
  label: string;
  sensors: DeviceSensor[];
}

/**
 * The kind of a sensor, derived from its reported type, name and unit.
 *
 * The collector leaves `type` empty for most vendors (the FortiGate profile
 * only fills name/value/status/unit), so the kind is derived the same way
 * V1 derived its icon (cmd/api/static/js/admin-device-detail.js:1462-1475).
 */
export function sensorKind(sensor: DeviceSensor): SensorKind {
  const type = (sensor.type ?? '').toLowerCase();
  const name = (sensor.name ?? '').toLowerCase();
  const unit = (sensor.unit ?? '').toLowerCase();

  if (type.includes('temp') || unit === 'c' || unit === '°c' || name.includes('temp')) {
    return 'temperature';
  }
  if (type.includes('fan') || name.includes('fan') || unit === 'rpm') return 'fan';
  if (type.includes('psu') || type.includes('power') || name.includes('psu') || name.includes('power')) {
    return 'psu';
  }
  if (type.includes('volt') || unit === 'v' || unit === 'volt' || name.includes('volt')) {
    return 'voltage';
  }
  return 'other';
}

/** The sensors grouped by kind, in a stable order. */
export function groupSensors(sensors: DeviceSensor[]): SensorGroup[] {
  const list = sensors ?? [];
  const order: SensorKind[] = ['temperature', 'fan', 'psu', 'voltage', 'other'];
  const labels: Record<SensorKind, string> = {
    temperature: 'Temperature',
    fan: 'Fans',
    psu: 'Power',
    voltage: 'Voltage',
    other: 'Other',
  };
  const buckets = new Map<SensorKind, DeviceSensor[]>();
  for (const sensor of list) {
    const kind = sensorKind(sensor);
    const bucket = buckets.get(kind);
    if (bucket) bucket.push(sensor);
    else buckets.set(kind, [sensor]);
  }
  return order
    .filter((kind) => (buckets.get(kind)?.length ?? 0) > 0)
    .map((kind) => ({
      kind,
      label: labels[kind],
      sensors: buckets.get(kind) ?? [],
    }));
}

/** Whether a sensor is in alarm. */
export function sensorInAlarm(sensor: DeviceSensor): boolean {
  return (sensor.status ?? '').toLowerCase() === 'alarm';
}

// ---------------------------------------------------------------------------
// HA
// ---------------------------------------------------------------------------

/**
 * Whether an HA member is the PRIMARY one.
 *
 * The server reports the primary's serial in `master_serial` on every member
 * row (internal/models/models.go:318), so the primary is the row whose
 * `member_serial` equals it (V1: cmd/api/static/js/admin-device-detail.js:1623).
 */
export function isHaPrimary(member: HaMember | null | undefined): boolean {
  if (!member) return false;
  const master = (member.master_serial ?? '').trim();
  const serial = (member.member_serial ?? '').trim();
  if (!master || !serial) return false;
  return master === serial;
}

// ---------------------------------------------------------------------------
// Tunnel identity and state
// ---------------------------------------------------------------------------

/**
 * The key a tunnel row is expanded and charted by.
 *
 * A row may carry NO tunnel name (a dial-up session a vendor reports by its
 * phase 1 only, or a configuration row). The key then falls back to the
 * logical group, the phase 1 and finally the row's position in the FULL
 * list — never its position in a filtered list, which changes with every
 * keystroke in the search box.
 */
export function tunnelKey(row: DeviceTunnel | null | undefined, index: number): string {
  return row?.tunnel_name || row?.tunnel_group || row?.phase1_name || `#${index + 1}`;
}

/** The name a tunnel row is shown under. */
export function tunnelDisplayName(row: DeviceTunnel | null | undefined): string {
  if (!row) return 'Unnamed tunnel';
  if (row.tunnel_name) return row.tunnel_name;
  const fallback = row.tunnel_group || row.phase1_name;
  if (fallback) return fallback;
  return row.remote_ip ? `Unnamed tunnel (${row.remote_ip})` : 'Unnamed tunnel';
}

/** The row a key names, with its position in the full list. */
export function findTunnel(
  tunnels: DeviceTunnel[],
  key: string | null | undefined,
): DeviceTunnel | null {
  if (!key) return null;
  const list = tunnels ?? [];
  for (let i = 0; i < list.length; i += 1) {
    if (tunnelKey(list[i], i) === key) return list[i] ?? null;
  }
  return null;
}

/**
 * The group the tunnel chart endpoint is asked for.
 *
 * `GET /admin/api/devices/:id/vpn-group-chart?group=` sums the rows of one
 * LOGICAL tunnel, which the server names in `tunnel_group`
 * (internal/api/handlers/handlers_connections.go — GetVPNGroupChart). A row
 * with no group falls back to its phase 1 and then its own name; a row with
 * none of the three has nothing the server could chart.
 */
export function tunnelChartGroup(row: DeviceTunnel | null | undefined): string {
  return row?.tunnel_group || row?.phase1_name || row?.tunnel_name || '';
}

/** The STATE column of the tunnel table. */
export interface TunnelStateCell {
  label: string;
  tone: 'online' | 'up' | 'inactive';
}

/**
 * The tunnel's state: "Online" when it is active AND has carried traffic.
 *
 * The status column says what the device claims (up / down); the state
 * column says whether the tunnel is really in use. V1's rule
 * (cmd/api/static/js/admin-device-detail.js:1311-1315): the state is the
 * row's own `state`, or active / inactive derived from the status, and an
 * active tunnel whose byte counters are non-zero reads "Online".
 */
export function tunnelState(row: DeviceTunnel | null | undefined): TunnelStateCell {
  if (!row) return { label: '—', tone: 'inactive' };
  // A row that claims nothing (a configuration row with no status and no
  // state) has no state either: "inactive" would be a claim nobody made.
  if (!row.state && tunnelClaim(row) === '') return { label: '—', tone: 'inactive' };
  const hasTraffic = (row.bytes_in || 0) > 0 || (row.bytes_out || 0) > 0;
  const state = row.state || ((row.status ?? '').toLowerCase() === 'up' ? 'active' : 'inactive');
  if (state === 'active' && hasTraffic) return { label: 'Online', tone: 'online' };
  if (state === 'active') return { label: 'active', tone: 'up' };
  // A vendor's own word for the state ("installed" on OPNsense) is shown as
  // it is; the tone follows what the row claims, so an up tunnel is not grey.
  return { label: state, tone: tunnelClaim(row) === 'up' ? 'up' : 'inactive' };
}

/** The tone of a tunnel TYPE badge (V1: getTunnelTypeBadge). */
export function tunnelTypeTone(type: string | null | undefined): 'ipsec' | 'dialup' | 'sslvpn' | 'other' {
  switch ((type ?? '').toLowerCase()) {
    case 'ipsec':
      return 'ipsec';
    case 'ipsec-dialup':
      return 'dialup';
    case 'sslvpn':
      return 'sslvpn';
    default:
      return 'other';
  }
}

// ---------------------------------------------------------------------------
// SSH launch
// ---------------------------------------------------------------------------

/**
 * The `ssh://` link that hands a device to the operator's own SSH client.
 *
 * V1's rule (cmd/api/static/js/admin-common.js — sshLaunchButton): the user
 * is included when the device has one, the port only when it is not 22, and
 * both the user and the host are URI-encoded so a name holding `@` or `:`
 * cannot land in the wrong part of the URL. A device with no address has no
 * link.
 */
export function sshLaunchUrl(
  device:
    | { ip_address?: string | null; ssh_username?: string | null; ssh_port?: number | null }
    | null
    | undefined,
): { url: string; label: string } | null {
  const host = (device?.ip_address ?? '').trim();
  if (!host) return null;
  const user = (device?.ssh_username ?? '').trim();
  const rawPort = Number(device?.ssh_port);
  const port = Number.isInteger(rawPort) && rawPort > 0 && rawPort <= 65535 && rawPort !== 22 ? rawPort : 0;
  // An IPv6 literal goes in brackets (RFC 3986): encoded, its colons would
  // not form an address, and bare they would be read as a port.
  const urlHost = /^[0-9a-f:.]+$/i.test(host) && host.includes(':')
    ? `[${host}]`
    : encodeURIComponent(host);
  const url = `ssh://${user ? `${encodeURIComponent(user)}@` : ''}${urlHost}${port ? `:${port}` : ''}`;
  const label = `Launch SSH to ${user ? `${user}@` : ''}${host}${port ? `:${port}` : ''}`;
  return { url, label };
}

// ---------------------------------------------------------------------------
// Header status and tab badges
// ---------------------------------------------------------------------------

/**
 * The tone of the device's status badge.
 *
 * Only `offline` / `down` is a failure. A device that has not been polled
 * yet is `unknown`, and painting that red makes a new device look broken
 * (V1 coloured each status by its own class:
 * cmd/api/static/js/admin-device-detail.js:278-280).
 */
export function deviceStatusTone(
  status: string | null | undefined,
  retired = false,
): 'ok' | 'warn' | 'crit' | 'muted' {
  if (retired) return 'muted';
  switch ((status ?? '').toLowerCase()) {
    case 'online':
    case 'up':
      return 'ok';
    case 'offline':
    case 'down':
      return 'crit';
    case 'warning':
    case 'degraded':
      return 'warn';
    default:
      return 'muted';
  }
}

/** A small badge on one of the device page's tabs. */
export interface TabBadge {
  text: string;
  tone: 'ok' | 'crit' | 'neutral';
  /** What the badge counts, for the tooltip and the accessible name. */
  title: string;
}

/** The parts of the device detail payload the tab badges read. */
export interface TabBadgeInput {
  tunnels?: DeviceTunnel[] | null;
  processors?: unknown[] | null;
  licences?: Array<{ status?: string | null; expiry_date?: string | null }> | null;
  ha?: HaMember[] | null;
  sdwan?: Array<{ state?: string | null }> | null;
  alerts?: unknown[] | null;
}

export type TabBadgeKey = 'vpn' | 'resources' | 'security' | 'diagnostics' | 'lifecycle';

/**
 * The health badges of the device page's tabs.
 *
 * V1 signalled trouble ON the tab strip, so an expired licence or an
 * unsynchronised cluster was visible without opening the tab
 * (cmd/api/static/js/admin-device-detail.js:1402-1410, 1501-1506,
 * 1567-1577, 1637-1651, 1711-1727, 1779-1791):
 *
 *   - VPN: tunnels passing traffic / tunnels up;
 *   - resources: the core count;
 *   - security: "N Exp" when a licence is expired or missing, else "N Sub";
 *   - diagnostics: "HA Sync" / "HA Warn" for a cluster, and for a device
 *     with no cluster "N Dead" SD-WAN members or "N WAN";
 *   - alerts: the number of recent alerts.
 */
export function deviceTabBadges(input: TabBadgeInput): Partial<Record<TabBadgeKey, TabBadge>> {
  const out: Partial<Record<TabBadgeKey, TabBadge>> = {};

  const tunnels = input.tunnels ?? [];
  if (tunnels.length > 0) {
    const up = tunnels.filter((t) => (t.status ?? '').toLowerCase() === 'up').length;
    const online = tunnels.filter((t) => tunnelState(t).tone === 'online').length;
    out.vpn = {
      text: `${online}/${up}`,
      tone: online > 0 ? 'ok' : 'neutral',
      title: `${online} tunnel(s) passing traffic of ${up} up`,
    };
  }

  const cores = (input.processors ?? []).length;
  if (cores > 0) {
    out.resources = { text: `${cores} Cores`, tone: 'neutral', title: `${cores} CPU core(s) reported` };
  }

  const licences = input.licences ?? [];
  if (licences.length > 0) {
    const bad = licences.filter((l) => {
      const status = (l.status ?? '').toLowerCase();
      return status === 'expired' || status === 'no_license';
    }).length;
    out.security =
      bad > 0
        ? { text: `${bad} Exp`, tone: 'crit', title: `${bad} licence(s) expired or missing` }
        : { text: `${licences.length} Sub`, tone: 'neutral', title: `${licences.length} subscription(s)` };
  }

  const ha = input.ha ?? [];
  const sdwan = input.sdwan ?? [];
  if (ha.length > 0) {
    // The vendors spell the sync state differently ("synchronized",
    // "active (Active unit)", "not in sync"); syncTone knows the vocabulary.
    // A state it cannot place carries no badge rather than a guess.
    const tone = ha[0]?.sync_status ? syncTone(ha[0].sync_status) : 'warn';
    if (tone === 'ok') {
      out.diagnostics = { text: 'HA Sync', tone: 'ok', title: 'The HA cluster is synchronized' };
    } else if (tone === 'crit') {
      out.diagnostics = { text: 'HA Warn', tone: 'crit', title: 'The HA cluster is NOT synchronized' };
    }
  } else if (sdwan.length > 0) {
    const dead = sdwan.filter((d) => (d.state ?? '').toLowerCase() === 'dead').length;
    out.diagnostics =
      dead > 0
        ? { text: `${dead} Dead`, tone: 'crit', title: `${dead} SD-WAN member(s) dead` }
        : { text: `${sdwan.length} WAN`, tone: 'neutral', title: `${sdwan.length} SD-WAN member(s)` };
  }

  const alerts = (input.alerts ?? []).length;
  if (alerts > 0) {
    out.lifecycle = { text: String(alerts), tone: 'crit', title: `${alerts} recent alert(s)` };
  }

  return out;
}
