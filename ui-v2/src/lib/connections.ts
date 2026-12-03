/**
 * The connections list and the connection detail: the pure logic the
 * Topology workspace needs.
 *
 * Two things live here because they are easy to get wrong from the wire:
 *
 *   - the DEVICE NAME. The list endpoint returns the endpoints as NESTED
 *     objects (`source_device` / `dest_device`, internal/models/models.go:
 *     1048,1051 - `DeviceConnection.SourceDevice` / `DestDevice`), not as the
 *     flat `source_device_name` the console used to read. A flat name that
 *     the server never sends is undefined for every row, so every connection
 *     read "Dev #N".
 *   - the LOGICAL tunnel count. The raw row count is not the number of
 *     tunnels: a FortiGate reports one tunnel through several rows and each
 *     end reports its own rows.
 */

import { tunnelCountersObserved } from './topology';

/** The endpoint device as the list endpoint nests it. */
export interface ConnectionDeviceRef {
  id?: number;
  name?: string;
  ip_address?: string;
}

/** One row of `GET /admin/api/connections`. */
export interface ConnectionListRow {
  id: number;
  name?: string;
  source_device_id: number;
  dest_device_id: number;
  /** The nested endpoint device - this is what the server sends. */
  source_device?: ConnectionDeviceRef | null;
  dest_device?: ConnectionDeviceRef | null;
  /** The flat name some older servers sent. */
  source_device_name?: string;
  dest_device_name?: string;
  connection_type?: string;
  status?: string;
  notes?: string;
  /** Created and removed by connection detection, not by an operator. */
  auto_detected?: boolean;
  /** How detection found the link ("ip_match", "provisioned", "lldp_neighbor", …). */
  match_method?: string;
  /** Comma-separated tunnel (or, for a direct link, interface) names. */
  tunnel_names?: string;
  source_if_name?: string;
  dest_if_name?: string;
  /** Comma-separated VLAN ids seen on an L2-inferred link. */
  vlan_ids?: string;
}

/**
 * The name of one endpoint of a connection.
 *
 * The nested object is the server's shape, so it is read FIRST. The flat
 * name is the fallback for an older server, and "Device #N" is the last
 * resort - only when the server named neither.
 */
export function connectionDeviceName(
  row: Pick<
    ConnectionListRow,
    'source_device' | 'dest_device' | 'source_device_name' | 'dest_device_name' | 'source_device_id' | 'dest_device_id'
  >,
  side: 'source' | 'destination',
): string {
  const nested = side === 'source' ? row.source_device : row.dest_device;
  const flat = side === 'source' ? row.source_device_name : row.dest_device_name;
  const id = side === 'source' ? row.source_device_id : row.dest_device_id;
  const name = nested?.name?.trim() || flat?.trim() || '';
  if (name) return name;
  return `Device #${id ?? '?'}`;
}

/** The time ranges the connection-traffic endpoint honours. */
export interface ConnectionRange {
  /** The value sent as `range`. */
  value: string;
  label: string;
  /** The lookback in HOURS - the server parses the number, not a token. */
  hours: number;
}

/**
 * The traffic ranges, in the legacy console's order.
 *
 * `parseTrafficRangeHours` (internal/api/handlers/handlers_connections.go)
 * accepts a NUMBER of hours - `strconv.ParseFloat` - and only the four
 * legacy launch tokens as words. So the windows the legacy dropdown offered
 * (15m, 30m, 6h, 12h, 3m, 1y) are reachable by sending their hours.
 *
 * The V2 console used to send the TOKENS ("6h"), which do not parse and
 * fell back to the 24h window - so six of the ten windows silently served
 * the wrong data.
 */
export const CONNECTION_TRAFFIC_RANGES: ConnectionRange[] = [
  { value: '0.25', label: '15m', hours: 0.25 },
  { value: '0.5', label: '30m', hours: 0.5 },
  { value: '1', label: '1h', hours: 1 },
  { value: '6', label: '6h', hours: 6 },
  { value: '12', label: '12h', hours: 12 },
  { value: '24', label: '24h', hours: 24 },
  { value: '168', label: '1w', hours: 168 },
  { value: '720', label: '1m', hours: 720 },
  { value: '2160', label: '3m', hours: 2160 },
  { value: '8760', label: '1y', hours: 8760 },
];

/** The default window. */
export const DEFAULT_CONNECTION_RANGE_HOURS = 24;

/**
 * One end's view of a logical tunnel.
 *
 * The row shape is the server's `models.VPNStatus` (internal/models).
 */
export interface TunnelRowLike {
  tunnel_name?: string;
  tunnel_group?: string;
  phase1_name?: string;
  local_subnet?: string;
  remote_subnet?: string;
  remote_ip?: string;
  status?: string;
  bytes_in?: number;
  bytes_out?: number;
  packets_in?: number;
  packets_out?: number;
  tunnel_uptime?: number;
  status_inferred?: boolean;
  /** "ipsec", "ipsec-dialup", … - a dial-up row is a PEER, not a selector. */
  tunnel_type?: string;
}

/**
 * The logical key a tunnel row belongs to.
 *
 * Mirrors the legacy console (admin-connection-detail.js
 * countLogicalTunnels): the provisioning group, else the phase 1, else the
 * row name.
 */
export function tunnelLogicalKey(row: TunnelRowLike): string {
  return (
    row.tunnel_group?.trim() ||
    row.phase1_name?.trim() ||
    row.tunnel_name?.trim() ||
    ''
  ).toLowerCase();
}

/**
 * How many LOGICAL tunnels the two ends describe.
 *
 * The union of BOTH ends' groups, so a device pair with ONE tunnel reads as
 * one tunnel and not as four rows (a FortiGate reports its SSH config row,
 * its SNMP state row and one dial-up instance row per connected peer - and
 * each end reports its own set).
 */
export function countLogicalTunnels(
  source: TunnelRowLike[] | undefined | null,
  dest: TunnelRowLike[] | undefined | null,
): number {
  const keys = new Set<string>();
  for (const row of source ?? []) {
    const key = tunnelLogicalKey(row);
    if (key) keys.add(key);
  }
  for (const row of dest ?? []) {
    const key = tunnelLogicalKey(row);
    if (key) keys.add(key);
  }
  return keys.size;
}

/**
 * What a tunnel row SAYS about its state.
 *
 * Only "up" and "down" are claims. A config-derived row (a FortiGate's SSH
 * row) cannot observe liveness and reports "unknown": that is the ABSENCE of
 * a claim, and painting it DOWN would state something the device never said.
 * Mirrors the legacy console's AC.tunnelClaim.
 */
export type TunnelClaim = 'up' | 'down' | '';

export function tunnelClaim(row: Pick<TunnelRowLike, 'status'> | null | undefined): TunnelClaim {
  const status = String(row?.status ?? '').trim().toLowerCase();
  return status === 'up' ? 'up' : status === 'down' ? 'down' : '';
}

/**
 * The claim of ONE logical tunnel from one end's rows: any member observing
 * "up" makes it up (its siblings' silence is not evidence against it), "down"
 * counts only when nobody claims up, and no claim at all stays no claim.
 */
export function tunnelGroupClaim(rows: Array<Pick<TunnelRowLike, 'status'>>): TunnelClaim {
  let sawDown = false;
  for (const row of rows) {
    const claim = tunnelClaim(row);
    if (claim === 'up') return 'up';
    if (claim === 'down') sawDown = true;
  }
  return sawDown ? 'down' : '';
}

/** A reset-safe byte delta over the detail window (database.VPNWindowTotal). */
export interface TunnelWindowTotal {
  in_bytes?: number;
  out_bytes?: number;
}

/** database.VPNCounterProvenance. */
export interface TunnelCounterProvenance {
  shared_counter?: boolean;
  interleaved?: Record<string, boolean> | null;
}

/** The part of the connection detail the path table is built from. */
export interface TunnelPathInput {
  source_tunnels?: TunnelRowLike[] | null;
  dest_tunnels?: TunnelRowLike[] | null;
  phase2_matches?: Array<{ source_tunnel?: string; dest_tunnel?: string }> | null;
  source_window?: TunnelWindowTotal | null;
  dest_window?: TunnelWindowTotal | null;
  source_path_totals?: Record<string, TunnelWindowTotal> | null;
  dest_path_totals?: Record<string, TunnelWindowTotal> | null;
  source_provenance?: TunnelCounterProvenance | null;
  dest_provenance?: TunnelCounterProvenance | null;
}

/**
 * A traffic figure and whose it is. The two ends count differently, so a
 * number always carries the end that reported it. `bytes: null` is "no
 * figure": either nothing was reported, or (`shared`) the device reports one
 * counter series for the whole tunnel and no per-path number exists.
 */
export interface TunnelTraffic {
  bytes: number | null;
  origin?: 'source' | 'dest';
  shared?: boolean;
}

/** One phase-2 path: the same selector pair as each end reported it. */
export interface TunnelPath {
  source: TunnelRowLike | null;
  dest: TunnelRowLike | null;
  /** Paired on mirrored selectors, not by the server's match. */
  inferred: boolean;
  /** The selectors, always from the SOURCE device's point of view. */
  localSubnet: string;
  remoteSubnet: string;
  traffic: TunnelTraffic;
}

/** One logical tunnel, both ends on one line. */
export interface TunnelPathGroup {
  key: string;
  label: string;
  /** Null when that end reported nothing for this tunnel at all. */
  sourceClaim: TunnelClaim | null;
  destClaim: TunnelClaim | null;
  paths: TunnelPath[];
  traffic: TunnelTraffic;
  /** Each end's remote address, source first. */
  remoteIps: string[];
  /**
   * The name each end's tunnel chart is asked for: the two ends of an
   * unprovisioned tunnel name it differently. '' when that end reported
   * nothing.
   */
  sourceChartGroup: string;
  destChartGroup: string;
}

interface RowGroup {
  key: string;
  label: string;
  rows: TunnelRowLike[];
}

function groupRows(rows: TunnelRowLike[] | null | undefined): RowGroup[] {
  const groups = new Map<string, RowGroup>();
  for (const row of rows ?? []) {
    const key = tunnelLogicalKey(row);
    if (!key) continue;
    let group = groups.get(key);
    if (!group) {
      group = {
        key,
        label: row.tunnel_group?.trim() || row.phase1_name?.trim() || row.tunnel_name?.trim() || key,
        rows: [],
      };
      groups.set(key, group);
    }
    group.rows.push(row);
  }
  return [...groups.values()];
}

/**
 * The rows of one group that ARE paths (they carry a selector).
 *
 * FortiOS reports one dial-up entry per PEER, not per selector, so listing it
 * beside the real children invents a path. It is demoted only when real
 * children exist: an unprovisioned dial-up tunnel has no other source of
 * selectors. Per GROUP on purpose - another tunnel's named rows must not
 * demote this tunnel's only row.
 */
function pathRows(rows: TunnelRowLike[]): TunnelRowLike[] {
  const withSelectors = rows.filter((row) => row.local_subnet || row.remote_subnet);
  const named = withSelectors.filter((row) => row.tunnel_type !== 'ipsec-dialup');
  return named.length ? named : withSelectors;
}

/** The group name the chart endpoint knows one end's rows by. */
function chartGroupOf(rows: TunnelRowLike[]): string {
  const row = rows[0];
  if (!row) return '';
  return row.tunnel_group?.trim() || row.phase1_name?.trim() || row.tunnel_name?.trim() || '';
}

/** Each row's local side is the other's remote side. */
function mirrors(source: TunnelRowLike, dest: TunnelRowLike): boolean {
  return (
    Boolean(source.local_subnet) &&
    Boolean(source.remote_subnet) &&
    source.local_subnet === dest.remote_subnet &&
    source.remote_subnet === dest.local_subnet
  );
}

/**
 * At most ONE destination row per source row, chosen deterministically: the
 * same logical tunnel first (two route-based tunnels between one pair both
 * report 0.0.0.0/0 and mirror each other exactly), then mirrored selectors,
 * then a non-conflicting remote address, then the name.
 */
function bestDest(source: TunnelRowLike, candidates: TunnelRowLike[]): TunnelRowLike {
  const rank = (dest: TunnelRowLike) =>
    (source.tunnel_group && source.tunnel_group === dest.tunnel_group ? 8 : 0) +
    (mirrors(source, dest) ? 4 : 0) +
    (source.remote_ip && dest.remote_ip && source.remote_ip !== dest.remote_ip ? 0 : 1);
  return [...candidates].sort((a, b) => {
    const diff = rank(b) - rank(a);
    return diff !== 0 ? diff : String(a.tunnel_name).localeCompare(String(b.tunnel_name));
  })[0];
}

function windowBytes(total: TunnelWindowTotal | null | undefined): number {
  return (total?.in_bytes ?? 0) + (total?.out_bytes ?? 0);
}

interface EndView {
  origin: 'source' | 'dest';
  totals: Record<string, TunnelWindowTotal>;
  provenance: TunnelCounterProvenance;
  window: TunnelWindowTotal | null | undefined;
}

function endViews(detail: TunnelPathInput): [EndView, EndView] {
  return [
    {
      origin: 'source',
      totals: detail.source_path_totals ?? {},
      provenance: detail.source_provenance ?? {},
      window: detail.source_window,
    },
    {
      origin: 'dest',
      totals: detail.dest_path_totals ?? {},
      provenance: detail.dest_provenance ?? {},
      window: detail.dest_window,
    },
  ];
}

/**
 * The traffic of one PATH. The first end with a per-path figure wins; an end
 * that replicates one series across its names (shared_counter, or two
 * children under one name) has no per-path figure at all. A row that claims
 * a state but has no window entry carried nothing: that is zero, not unknown.
 */
function pathTraffic(
  source: TunnelRowLike | null,
  dest: TunnelRowLike | null,
  ends: [EndView, EndView],
): TunnelTraffic {
  let sawShared = false;
  let claimedZero: TunnelTraffic | null = null;
  for (const [index, row] of [source, dest].entries()) {
    const end = ends[index];
    const name = row?.tunnel_name;
    if (!row || !name) continue;
    if (end.provenance.shared_counter || end.provenance.interleaved?.[name]) {
      sawShared = true;
      continue;
    }
    const total = end.totals[name];
    if (total) return { bytes: windowBytes(total), origin: end.origin };
    if (!claimedZero && tunnelCountersObserved(row)) {
      claimedZero = { bytes: 0, origin: end.origin };
    }
  }
  return claimedZero ?? { bytes: null, shared: sawShared };
}

/**
 * The traffic of one LOGICAL tunnel: the sum of its OWN rows on the first end
 * that has any. Never the side total - that covers every tunnel between the
 * pair, and stamping it on each group makes an idle tunnel read as its busy
 * neighbour - except when the group is the only one, where the two are the
 * same set (the one figure a shared-counter end can give).
 */
function groupTraffic(
  sourceRows: TunnelRowLike[],
  destRows: TunnelRowLike[],
  ends: [EndView, EndView],
  groupCount: number,
): TunnelTraffic {
  let sawShared = false;
  for (const [index, rows] of [sourceRows, destRows].entries()) {
    const end = ends[index];
    if (rows.length === 0) continue;
    if (end.provenance.shared_counter) {
      sawShared = true;
      if (groupCount === 1) return { bytes: windowBytes(end.window), origin: end.origin };
      continue;
    }
    let sum = 0;
    let found = false;
    let claims = false;
    for (const row of rows) {
      const name = row.tunnel_name ?? '';
      if (end.provenance.interleaved?.[name]) {
        sawShared = true;
        continue;
      }
      if (tunnelCountersObserved(row)) claims = true;
      const total = end.totals[name];
      if (total) {
        sum += windowBytes(total);
        found = true;
      }
    }
    if (found) return { bytes: sum, origin: end.origin };
    if (claims) return { bytes: 0, origin: end.origin };
  }
  return { bytes: null, shared: sawShared };
}

/**
 * The paired path table: one group per LOGICAL tunnel, one line per path,
 * both ends' state on the same line. A port of the legacy console's
 * renderPanelPathTable model (cmd/api/static/js/diagram-panels.js).
 *
 * Two independent per-side tables put unrelated rows on one visual line: the
 * ends name a path differently and describe it from opposite perspectives.
 *
 * Pairing uses the server's phase2_matches first (emitted only when BOTH
 * devices described the path themselves), then mirrored selectors. It reaches
 * ACROSS groups: the two ends of an unprovisioned tunnel fall back to
 * device-local names for their group, so deciding group by group would list
 * the path once per end and say, falsely, that each peer never reported it.
 */
export function buildTunnelPathModel(detail: TunnelPathInput | null | undefined): TunnelPathGroup[] {
  if (!detail) return [];
  const ends = endViews(detail);
  const matchesBySource = new Map<string, string[]>();
  for (const match of detail.phase2_matches ?? []) {
    if (!match.source_tunnel || !match.dest_tunnel) continue;
    const list = matchesBySource.get(match.source_tunnel) ?? [];
    list.push(match.dest_tunnel);
    matchesBySource.set(match.source_tunnel, list);
  }

  const sourceGroups = groupRows(detail.source_tunnels);
  const destGroups = groupRows(detail.dest_tunnels);
  const destByKey = new Map(destGroups.map((group) => [group.key, group]));
  const claimed = new Set<TunnelRowLike>();

  interface Draft {
    source: RowGroup | null;
    dest: RowGroup | null;
    paths: Array<{ source: TunnelRowLike | null; dest: TunnelRowLike | null; inferred: boolean }>;
  }
  const drafts: Draft[] = [];

  for (const sourceGroup of sourceGroups) {
    const destGroup = destByKey.get(sourceGroup.key) ?? null;
    const destChildren = destGroup ? pathRows(destGroup.rows) : [];
    const paths: Draft['paths'] = pathRows(sourceGroup.rows).map((source) => {
      const names = matchesBySource.get(source.tunnel_name ?? '') ?? [];
      const candidates = destChildren.filter(
        (dest) => !claimed.has(dest) && names.includes(dest.tunnel_name ?? ''),
      );
      const dest = candidates.length ? bestDest(source, candidates) : null;
      if (dest) claimed.add(dest);
      return { source, dest, inferred: false };
    });
    // A row whose selectors were cross-filled from the peer is excluded from
    // the server's matching by design, so its mirror is the only evidence.
    for (const dest of destChildren) {
      if (claimed.has(dest)) continue;
      const hit = paths.find((path) => !path.dest && path.source && mirrors(path.source, dest));
      if (hit) {
        hit.dest = dest;
        hit.inferred = true;
        claimed.add(dest);
      }
    }
    drafts.push({ source: sourceGroup, dest: destGroup, paths });
  }

  // The destination groups no source group shares a name with. Their paths
  // may still be listed already, under a differently-named source group.
  const sourceKeys = new Set(sourceGroups.map((group) => group.key));
  for (const destGroup of destGroups) {
    if (sourceKeys.has(destGroup.key)) continue;
    const orphan: Draft = { source: null, dest: destGroup, paths: [] };
    let adopted = false;
    for (const dest of pathRows(destGroup.rows)) {
      if (claimed.has(dest)) {
        adopted = true;
        continue;
      }
      let merged = false;
      for (const draft of drafts) {
        const hit = draft.paths.find((path) => !path.dest && path.source && mirrors(path.source, dest));
        if (hit) {
          hit.dest = dest;
          hit.inferred = true;
          claimed.add(dest);
          merged = true;
          break;
        }
      }
      if (merged) adopted = true;
      else orphan.paths.push({ source: null, dest, inferred: false });
    }
    // A group with no selector rows at all (a bare phase 1) is still a tunnel
    // only the far end reported; one whose every path was adopted is not.
    if (orphan.paths.length > 0 || !adopted) drafts.push(orphan);
  }

  // A source path paired across groups means the far end DID report: its
  // state is the claim of the rows it was paired with.
  return drafts.map((draft) => {
    const sourceRows = draft.source?.rows ?? [];
    const destRows = draft.dest?.rows ?? [];
    const present = (row: TunnelRowLike | null): row is TunnelRowLike => row !== null;
    const pairedSource = draft.paths.map((path) => path.source).filter(present);
    const pairedDest = draft.paths.map((path) => path.dest).filter(present);
    const sourceSeen = draft.source ? sourceRows : pairedSource;
    const destSeen = draft.dest ? destRows : pairedDest;
    const remoteIps = [sourceSeen, destSeen]
      .map((rows) => rows.find((row) => row.remote_ip)?.remote_ip ?? '')
      .filter(Boolean);
    return {
      key: `${draft.source ? 's' : 'd'}:${(draft.source ?? draft.dest)?.key ?? ''}`,
      label: (draft.source ?? draft.dest)?.label ?? '',
      sourceClaim: sourceSeen.length ? tunnelGroupClaim(sourceSeen) : null,
      destClaim: destSeen.length ? tunnelGroupClaim(destSeen) : null,
      paths: draft.paths.map((path) => ({
        source: path.source,
        dest: path.dest,
        inferred: path.inferred,
        // A destination-only path is flipped, so every line reads the same
        // way down the column.
        localSubnet: (path.source ? path.source.local_subnet : path.dest?.remote_subnet) || '?',
        remoteSubnet: (path.source ? path.source.remote_subnet : path.dest?.local_subnet) || '?',
        traffic: pathTraffic(path.source, path.dest, ends),
      })),
      traffic: groupTraffic(sourceSeen, destSeen, ends, drafts.length),
      remoteIps,
      sourceChartGroup: chartGroupOf(sourceSeen),
      destChartGroup: chartGroupOf(destSeen),
    };
  });
}

// ---------------------------------------------------------------------------
// How a connection was discovered
// ---------------------------------------------------------------------------

/** The methods that pair two devices WITHOUT a direct address match. */
const INDIRECT_METHODS = new Set(['tunnel_indirect', 'wan_inferred', 'name_match', 'overlay_name']);

/** The Discovery column of the connections list. */
export type DiscoveryKind = 'manual' | 'direct' | 'indirect';

/**
 * Manual, Direct or Indirect - the legacy list's Discovery column.
 *
 * A link an operator declared is Manual whatever its stored method says (the
 * column default is "ip_match", which would read "Direct" for a link nobody
 * detected).
 */
export function discoveryKind(
  row: Pick<ConnectionListRow, 'auto_detected' | 'match_method'>,
): DiscoveryKind {
  if (!row.auto_detected) return 'manual';
  return INDIRECT_METHODS.has(String(row.match_method ?? '')) ? 'indirect' : 'direct';
}

export const DISCOVERY_LABEL: Record<DiscoveryKind, string> = {
  manual: 'Manual',
  direct: 'Direct',
  indirect: 'Indirect',
};

const METHOD_LABELS: Record<string, string> = {
  ip_match: 'Direct',
  interface_ip: 'Direct',
  bidirectional: 'Direct',
  provisioned: 'Provisioned',
  tunnel_overlay: 'Tunnel subnet',
  tunnel_indirect: 'Indirect',
  wan_inferred: 'Indirect',
  name_match: 'Indirect',
  overlay_name: 'Indirect',
  lldp_neighbor: 'LLDP confirmed',
  fdb_match: 'MAC-table matched',
  arp_match: 'ARP inferred',
};

/** The three methods that infer a port-to-port link from L2 evidence. */
const L2_METHODS = new Set(['lldp_neighbor', 'fdb_match', 'arp_match']);

/**
 * The discovery-method badge of the detail header: HOW the link was found.
 * An unknown method is shown as the server sent it rather than hidden; a
 * manual link has no method to show.
 */
export function discoveryMethodLabel(
  row: Pick<ConnectionListRow, 'auto_detected' | 'match_method'> | null | undefined,
): string {
  if (!row) return '';
  if (row.auto_detected === false) return 'Manual';
  const method = String(row.match_method ?? '').trim();
  if (!method) return '';
  return METHOD_LABELS[method] ?? method;
}

/** Whether a link was inferred from ARP alone - the map draws it dashed. */
export function isArpInferred(row: Pick<ConnectionListRow, 'match_method'>): boolean {
  return row.match_method === 'arp_match';
}

/** The line under the bridge graphic of a port-to-port (L2-inferred) link. */
export interface BridgeSubtitle {
  /** Device-qualified ports, or null when neither end's port is known. */
  ports: { source: string; dest: string } | null;
  /** "LLDP confirmed" / "MAC-table matched" / "ARP inferred", or ''. */
  method: string;
  /** The VLAN ids seen on the link, as the server lists them. */
  vlans: string;
  /** The evidence that produced the link has stopped arriving. */
  stale: boolean;
}

/**
 * What to say under the bridge, or null when there is nothing to say (a VPN
 * link has no ports and no L2 method).
 *
 * The ports are qualified with their device so ownership is unambiguous
 * ("fw-a:dmz ↔ fw-b:port3", never a bare "dmz"); an end whose port is
 * unknown (one-sided evidence) reads "?".
 */
export function bridgeSubtitle(
  conn:
    | (Pick<ConnectionListRow, 'source_if_name' | 'dest_if_name' | 'match_method' | 'vlan_ids' | 'status'>)
    | null
    | undefined,
): BridgeSubtitle | null {
  if (!conn) return null;
  const method = L2_METHODS.has(String(conn.match_method ?? ''))
    ? METHOD_LABELS[String(conn.match_method)]
    : '';
  const hasPorts = Boolean(conn.source_if_name || conn.dest_if_name);
  if (!hasPorts && !method) return null;
  return {
    ports: hasPorts
      ? { source: conn.source_if_name || '?', dest: conn.dest_if_name || '?' }
      : null,
    method,
    vlans: String(conn.vlan_ids ?? '').trim(),
    stale: String(conn.status ?? '').trim().toLowerCase() === 'stale',
  };
}

// ---------------------------------------------------------------------------
// The detail drawer's tabs
// ---------------------------------------------------------------------------

export type ConnectionDetailTab =
  | 'overview'
  | 'families'
  | 'source'
  | 'dest'
  | 'interfaces'
  | 'overlay'
  | 'evidence'
  | 'traffic'
  | 'events';

/**
 * The tabs a connection of one family has.
 *
 * The four families keep their telemetry in different places (the server's
 * connectionFamily), so a fixed tab strip showed a direct link two tunnel
 * tabs that can only ever be empty:
 *
 *   tunnel  - the paired path table, then each end's own rows;
 *   overlay - the overlay interfaces, and under them the carrier tunnel on
 *             each end (one tab, as the classic panel had it);
 *   direct  - the member interfaces and the L2 evidence, no tunnels at all;
 *   offnet  - the peers: only the source device reports, so no pairing.
 *
 * Until the detail has loaded the family is unknown and only the tabs every
 * family has are offered.
 */
export function connectionDetailTabs(
  family: string | null | undefined,
): Array<{ id: ConnectionDetailTab; label: string }> {
  const tail: Array<{ id: ConnectionDetailTab; label: string }> = [
    { id: 'traffic', label: 'Traffic & Flows' },
    { id: 'events', label: 'Events' },
  ];
  const head: Array<{ id: ConnectionDetailTab; label: string }> = [
    { id: 'overview', label: 'Overview' },
  ];
  switch (family) {
    case 'direct':
      return [
        ...head,
        { id: 'interfaces', label: 'Interfaces' },
        { id: 'evidence', label: 'Link Evidence' },
        ...tail,
      ];
    case 'overlay':
      // The carrier tunnels sit under the overlays on the one tab.
      return [...head, { id: 'overlay', label: 'Overlay' }, ...tail];
    case 'offnet':
      return [...head, { id: 'source', label: 'Peers' }, ...tail];
    case 'tunnel':
      return [
        ...head,
        { id: 'families', label: 'Tunnels' },
        { id: 'source', label: 'Source Tunnels' },
        { id: 'dest', label: 'Dest Tunnels' },
        { id: 'evidence', label: 'Phase-2 Evidence' },
        ...tail,
      ];
    default:
      return [...head, ...tail];
  }
}

/** The tab a tab id falls back to when the family does not have it. */
export function resolveDetailTab(
  wanted: ConnectionDetailTab,
  family: string | null | undefined,
): ConnectionDetailTab {
  return connectionDetailTabs(family).some((tab) => tab.id === wanted) ? wanted : 'overview';
}

// ---------------------------------------------------------------------------
// One end's tunnels, grouped by logical tunnel
// ---------------------------------------------------------------------------

/** One logical tunnel as ONE device reports it. */
export interface SideTunnelGroup<T extends TunnelRowLike = TunnelRowLike> {
  key: string;
  label: string;
  rows: T[];
  claim: TunnelClaim;
  /** The first row that carries a remote address (a config row carries none). */
  remoteIp: string;
  /** The most recent time any member was seen up, or ''. */
  lastUpAt: string;
  /** The group the tunnel chart endpoint is asked for. */
  chartGroup: string;
}

/**
 * Group one end's rows by logical tunnel, in the order the server sent them.
 *
 * A flat list shows one tunnel as several unrelated-looking rows (a config
 * row, a state row, one row per selector or per connected peer).
 */
export function groupSideTunnels<T extends TunnelRowLike & { last_up_at?: string | null }>(
  rows: T[] | null | undefined,
): Array<SideTunnelGroup<T>> {
  const groups = new Map<string, SideTunnelGroup<T>>();
  for (const row of rows ?? []) {
    const key = tunnelLogicalKey(row);
    if (!key) continue;
    let group = groups.get(key);
    if (!group) {
      const label =
        row.tunnel_group?.trim() || row.phase1_name?.trim() || row.tunnel_name?.trim() || key;
      group = { key, label, rows: [], claim: '', remoteIp: '', lastUpAt: '', chartGroup: label };
      groups.set(key, group);
    }
    group.rows.push(row);
    if (!group.remoteIp && row.remote_ip) group.remoteIp = row.remote_ip;
    const lastUp = row.last_up_at ?? '';
    if (lastUp && lastUp > group.lastUpAt) group.lastUpAt = lastUp;
  }
  const out = [...groups.values()];
  for (const group of out) group.claim = tunnelGroupClaim(group.rows);
  return out;
}

// ---------------------------------------------------------------------------
// A direct link's interfaces, paired into segments
// ---------------------------------------------------------------------------

/** The part of an interface row the pairing reads. */
export interface SegmentInterface {
  device_id?: number;
  if_name?: string;
  subnet?: string;
  kind?: string;
  vlan_id?: number;
  parent?: string;
}

/** Strip the separators vendors disagree on ("port 1" / "port-1" / "port1"). */
export function normalizeIfName(name: string | null | undefined): string {
  let out = '';
  for (const ch of String(name ?? '').toLowerCase().trim()) {
    if (ch === ' ' || ch === '.' || ch === '_' || ch === '-') continue;
    out += ch;
  }
  return out;
}

export interface InterfaceSegment<T extends SegmentInterface> {
  /** What the segment is: a bridge, a VLAN, a network, or just a name. */
  label: string;
  /** "bridge" / "vlan" / "network" / "parent interface" / "interface". */
  kind: string;
  source: T[];
  dest: T[];
}

export interface InterfacePairing<T extends SegmentInterface> {
  /**
   * The link is port-to-port: the server resolved exactly its two endpoint
   * interfaces, so nothing is paired by heuristic.
   */
  portLevel: boolean;
  /** Segments present on BOTH devices. */
  segments: Array<InterfaceSegment<T>>;
  /** Interfaces that could not be paired with the other end. */
  leftover: { source: T[]; dest: T[] };
  /** The distinct IP networks of a port-level link (more than one = L3 mismatch). */
  subnets: string[];
}

function segmentIdentity(members: SegmentInterface[]): { label: string; kind: string } {
  const bridge = members.find((m) => m.kind === 'bridge' || m.kind === 'propVirtual');
  const vlans = [...new Set(members.filter((m) => (m.vlan_id ?? 0) > 0).map((m) => m.vlan_id))];
  if (bridge) {
    return {
      label: bridge.if_name || 'bridge',
      kind: vlans.length === 1 ? `VLAN ${vlans[0]}` : 'bridge',
    };
  }
  if (vlans.length === 1) return { label: `VLAN ${vlans[0]}`, kind: 'vlan' };
  const subnet = members.find((m) => m.subnet)?.subnet;
  if (subnet) return { label: subnet, kind: 'network' };
  const parent = members.find((m) => m.parent)?.parent;
  if (parent) return { label: parent, kind: 'parent interface' };
  return { label: members[0]?.if_name || 'segment', kind: 'interface' };
}

/**
 * Pair a direct link's interfaces into the segments the two devices share.
 *
 * A port-level (L2-inferred) link is the easy case: the server already
 * resolved its two endpoint interfaces, and they may truthfully sit in
 * different subnets - which is worth a warning, not a re-pairing.
 *
 * Otherwise the interfaces are merged (union-find) when they are the same
 * logical segment: the same normalised name, a sub-interface with its parent
 * (only when the parent itself is listed - two VLANs on one trunk are not one
 * segment), the same VLAN id, or the same IP network. A segment present on
 * both devices is a pair; the rest is "could not be paired".
 */
export function pairLinkInterfaces<T extends SegmentInterface>(
  interfaces: T[] | null | undefined,
  conn: { source_device_id?: number; dest_device_id?: number; source_if_name?: string; dest_if_name?: string },
): InterfacePairing<T> {
  const list = interfaces ?? [];
  const onSource = (row: T) => row.device_id === conn.source_device_id;
  const onDest = (row: T) => row.device_id === conn.dest_device_id;

  if (conn.source_if_name || conn.dest_if_name) {
    return {
      portLevel: true,
      segments: [],
      leftover: { source: list.filter(onSource), dest: list.filter(onDest) },
      subnets: [...new Set(list.map((row) => row.subnet).filter((s): s is string => Boolean(s)))],
    };
  }

  const root = list.map((_, index) => index);
  const find = (x: number): number => {
    let at = x;
    while (root[at] !== at) {
      root[at] = root[root[at]];
      at = root[at];
    }
    return at;
  };
  const union = (a: number, b: number) => {
    root[find(a)] = find(b);
  };

  const byName = new Map<string, number>();
  list.forEach((row, index) => {
    const name = normalizeIfName(row.if_name);
    if (name && !byName.has(name)) byName.set(name, index);
  });
  const byVlan = new Map<number, number>();
  const bySubnet = new Map<string, number>();
  list.forEach((row, index) => {
    const name = normalizeIfName(row.if_name);
    const sameName = name ? byName.get(name) : undefined;
    if (sameName !== undefined) union(index, sameName);
    if (row.parent) {
      const parent = byName.get(normalizeIfName(row.parent));
      if (parent !== undefined) union(index, parent);
    }
    const vlan = row.vlan_id ?? 0;
    if (vlan > 0) {
      const seen = byVlan.get(vlan);
      if (seen !== undefined) union(index, seen);
      else byVlan.set(vlan, index);
    }
    if (row.subnet) {
      const seen = bySubnet.get(row.subnet);
      if (seen !== undefined) union(index, seen);
      else bySubnet.set(row.subnet, index);
    }
  });

  const groups = new Map<number, T[]>();
  list.forEach((row, index) => {
    const key = find(index);
    const group = groups.get(key);
    if (group) group.push(row);
    else groups.set(key, [row]);
  });

  const segments: Array<InterfaceSegment<T>> = [];
  const leftover: { source: T[]; dest: T[] } = { source: [], dest: [] };
  for (const members of groups.values()) {
    const source = members.filter(onSource);
    const dest = members.filter(onDest);
    if (source.length > 0 && dest.length > 0) {
      segments.push({ ...segmentIdentity(members), source, dest });
    } else {
      leftover.source.push(...source);
      leftover.dest.push(...dest);
    }
  }
  return { portLevel: false, segments, leftover, subnets: [] };
}

/** The headline byte figures of a connection, and what they are. */
export interface HeadlineBytes {
  inBytes: number;
  outBytes: number;
  /** "In (24h)" for a windowed figure, "Cumulative in" for a lifetime one. */
  inLabel: string;
  outLabel: string;
  /** What the figure is, for the tile's title. */
  note: string;
}

/**
 * The two byte tiles at the top of a connection.
 *
 * For a TUNNEL they are the reset-safe window totals of the source side: the
 * lifetime counters of the two ends reset at different moments (an OPNsense
 * child SA restarts its counter on every rekey), so their sum goes backwards
 * while traffic is still flowing. Every other family has no window figure and
 * keeps the lifetime counters, labelled as such.
 */
export function headlineBytes(detail: {
  family?: string;
  window_hours?: number;
  source_window?: TunnelWindowTotal | null;
  dest_window?: TunnelWindowTotal | null;
  total_bytes_in?: number;
  total_bytes_out?: number;
}): HeadlineBytes {
  const hours = detail.window_hours ?? 0;
  if (detail.family === 'tunnel' && hours > 0 && detail.source_window) {
    const peer = detail.dest_window;
    return {
      inBytes: detail.source_window.in_bytes ?? 0,
      outBytes: detail.source_window.out_bytes ?? 0,
      inLabel: `In (${hours}h)`,
      outLabel: `Out (${hours}h)`,
      note: peer
        ? `As the source device counted it over the last ${hours}h. The destination counted ${peer.in_bytes ?? 0} bytes in and ${peer.out_bytes ?? 0} out; the two ends count differently and are not expected to agree.`
        : `As the source device counted it over the last ${hours}h.`,
    };
  }
  return {
    inBytes: detail.total_bytes_in ?? 0,
    outBytes: detail.total_bytes_out ?? 0,
    inLabel: 'Cumulative in',
    outLabel: 'Cumulative out',
    note: 'The latest lifetime counters. They restart when a device or a tunnel does.',
  };
}

/**
 * A connection type's name and colour, for the badge in the connections list
 * (V1's `typeBadgeHtml`: "IPSec", "SSL VPN", "L2VLAN"… on a chip in the
 * type's colour). The colours are the theme's series tokens, so the chip
 * follows Day/Night; an unknown type keeps its own text on a neutral chip.
 */
const CONNECTION_TYPE_LABELS: Record<string, string> = {
  ipsec: 'IPSec',
  vxlan: 'VXLAN',
  ssl: 'SSL VPN',
  wan: 'WAN',
  l2vlan: 'L2VLAN',
  l3ipvlan: 'L3IPVLAN',
  gre: 'GRE',
  lag: 'LAG',
  ethernet: 'Ethernet',
  tunnel: 'Tunnel',
};

const CONNECTION_TYPE_COLOURS: Record<string, string> = {
  ipsec: 'var(--fwmon-series-1)',
  ssl: 'var(--fwmon-series-3)',
  vxlan: 'var(--fwmon-series-5)',
  l2vlan: 'var(--fwmon-series-8)',
  l3ipvlan: 'var(--fwmon-series-6)',
  gre: 'var(--fwmon-series-5)',
  wan: 'var(--fwmon-series-7)',
  lag: 'var(--fwmon-series-3)',
  ethernet: 'var(--fwmon-text-faint)',
  tunnel: 'var(--fwmon-text-dim)',
};

export function connectionTypeBadge(type: string | null | undefined): {
  label: string;
  colour: string;
} {
  const key = String(type ?? '').trim().toLowerCase();
  if (!key) return { label: 'Unknown', colour: 'var(--fwmon-text-faint)' };
  return {
    label: CONNECTION_TYPE_LABELS[key] ?? String(type),
    colour: CONNECTION_TYPE_COLOURS[key] ?? 'var(--fwmon-text-dim)',
  };
}
