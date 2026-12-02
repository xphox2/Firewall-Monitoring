export type LinkState = 'up' | 'down' | 'unknown';

/**
 * One classification for both edge colour and the KPI counters. Connection
 * statuses default to "unknown" and the poller emits "stale"; neither is a
 * failure, so they must not inflate the "down" count.
 */
export function linkState(status: string | null | undefined): LinkState {
  const value = String(status ?? '')
    .trim()
    .toLowerCase();
  if (!value) return 'unknown';
  if (/\b(up|online|active|ok|healthy|established)\b/.test(value)) return 'up';
  if (/\b(down|offline|failed|error|critical)\b/.test(value)) return 'down';
  return 'unknown';
}

/**
 * The three link colours.
 *
 * The map resolves these from the theme's CSS variables and passes them in,
 * because a hardcoded green is a DARK-theme colour: in light mode the link
 * would be a dark green on a white card.
 */
export interface LinkPalette {
  up: string;
  down: string;
  unknown: string;
}

/** The fallback palette, used when the DOM cannot be read. */
export const DEFAULT_LINK_PALETTE: LinkPalette = {
  up: '#4ade80',
  down: '#f87171',
  unknown: '#94a3b8',
};

export function linkColour(
  status: string | null | undefined,
  palette: LinkPalette = DEFAULT_LINK_PALETTE,
): string {
  switch (linkState(status)) {
    case 'up':
      return palette.up;
    case 'down':
      return palette.down;
    default:
      return palette.unknown;
  }
}

export interface TopologyDeviceLike {
  id: number;
  retired_at?: string | null;
}

/**
 * The devices that belong on the network map.
 *
 * Retirement is a SOFT delete: the row is kept (the device page, its alert
 * history and the audit trail still need it) but `retired_at` is stamped. A
 * retired device is no longer polled, so its stored status is FROZEN at retire
 * time — a device retired while online stays "online" forever. Drawing it puts
 * a decommissioned device back on the map, painted green.
 *
 * `/admin/api/devices` is deliberately UNSCOPED (internal/database/devices.go:
 * "GetDevice and GetAllDevices are deliberately NOT scoped"), so the map has
 * to apply the fleet filter itself. The legacy console did the same thing
 * client-side with its `activeDevices()` helper; without it the V2 map drew
 * deleted devices.
 */
export function activeTopologyDevices<T extends TopologyDeviceLike>(
  devices: T[] | undefined | null,
): T[] {
  return (devices ?? []).filter((device) => !device.retired_at);
}

export interface BundleableEdge {
  id: string;
  source: string;
  target: string;
  kind: 'connection' | 'tunnel';
  status?: string;
  label?: string;
  connectionId?: number;
  /** The connection type, so a bundle carrier keeps its members' type. */
  type?: string;
}

export interface BundledEdge extends BundleableEdge {
  /** Collapsed carrier; its members are hidden until expanded. */
  bundle?: boolean;
  /** Hidden member of a bundle, revealed when the bundle expands. */
  sublane?: boolean;
  /** Element ids (`edge-<id>`) of a bundle's members. */
  members?: string[];
}

/**
 * Collapse parallel edges of the SAME kind between the same device pair into
 * one bundle. A pair with a single edge is returned directly: there is nothing
 * to expand, and its label already carries the ports.
 *
 * Bundles are down if any member is down, up if any member is up, else the
 * first member's original status — the same down-over-up precedence used for
 * the KPI counters.
 */
export function bundleEdges<T extends BundleableEdge>(
  edges: T[],
  enabled: boolean,
): Array<T & BundledEdge> {
  if (!enabled) return edges.map((edge) => ({ ...edge }));

  const groups = new Map<string, T[]>();
  for (const edge of edges) {
    // Kind is part of the key: a link bundle and a tunnel bundle between the
    // same pair are separate carriers, never merged into one count.
    const key = `${edge.kind}|${[edge.source, edge.target].sort().join('|')}`;
    const group = groups.get(key);
    if (group) group.push(edge);
    else groups.set(key, [edge]);
  }

  const drawn: Array<T & BundledEdge> = [];
  for (const [key, members] of groups) {
    if (members.length === 1) {
      drawn.push({ ...members[0] });
      continue;
    }
    const first = members[0];
    const states = members.map((member) => linkState(member.status));
    const status = states.includes('down')
      ? 'down'
      : states.includes('up')
        ? 'up'
        : first.status;
    drawn.push({
      id: `bundle-${key}`,
      source: first.source,
      target: first.target,
      kind: first.kind,
      status,
      type: first.type,
      label: `${members.length} ${first.kind === 'tunnel' ? 'tunnels' : 'links'}`,
      bundle: true,
      members: members.map((member) => `edge-${member.id}`),
    } as T & BundledEdge);
    for (const member of members) drawn.push({ ...member, sublane: true });
  }
  return drawn;
}

export interface MapPosition {
  x: number;
  y: number;
}

/**
 * Validate a positions payload read from localStorage. Storage is untrusted
 * and can contain stale/partial entries from an older build; a bad point must
 * never be used to position a node, or it would land at NaN and vanish.
 */
export function normalizePositions(value: unknown): Record<string, MapPosition> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const out: Record<string, MapPosition> = {};
  for (const [id, raw] of Object.entries(value as Record<string, unknown>)) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const point = raw as { x?: unknown; y?: unknown };
    if (
      typeof point.x === 'number' &&
      Number.isFinite(point.x) &&
      typeof point.y === 'number' &&
      Number.isFinite(point.y)
    ) {
      out[id] = { x: point.x, y: point.y };
    }
  }
  return out;
}

/**
 * One tunnel row of GetVPNMapData (keyed by device id). Only the fields the
 * map reads are typed.
 */
export interface VpnMapTunnel {
  tunnel_name: string;
  status: string;
  remote_ip?: string;
  matched_name?: string;
  matched_device_id?: number;
  tunnel_group?: string;
  phase1_name?: string;
  /** The VPN protocol the row reports ("ipsec", "ipsec-dialup", …). */
  tunnel_type?: string;
  // peer_state: "active" | "retired" | "removed" (the far end's lifecycle).
  peer_state?: string;
  peer_name?: string;
  /** Evidence inside the server's fresh window. Absent (older server) = fresh. */
  fresh?: boolean;
  /** Status taken from a connected dial-up instance, not observed on this row. */
  status_inferred?: boolean;
}

export type VpnMapData = Record<string, { tunnels?: VpnMapTunnel[] }>;

export interface TunnelEdge {
  id: string;
  source: string;
  target: string;
  kind: 'tunnel';
  label: string;
  status: string;
  /**
   * The connection type this edge is filtered by on the map. A VPN row's
   * `tunnel_type` is the VPN protocol, so an IPSec row filters as `ipsec`.
   */
  type?: string;
}

export interface ExternalPeerNode {
  id: string;
  label: string;
  kind: 'external';
  status: string;
}

export interface DeadPeerTunnel {
  deviceName: string;
  tunnelName: string;
  peerName: string;
  peerState: string;
}

/**
 * The LOGICAL tunnel a row belongs to. The server resolves tunnel_group from
 * the provisioning record — the only thing that unites a FortiGate's config
 * row, its dial-up instance rows and the far end's row — and falls back to the
 * phase1 then the row name, so a row is never keyless.
 */
export function logicalTunnelKey(t: Pick<VpnMapTunnel, 'tunnel_group' | 'phase1_name' | 'tunnel_name'>): string {
  return (t.tunnel_group?.trim() || t.phase1_name?.trim() || t.tunnel_name || '').toLowerCase();
}

/**
 * Whether a tunnel row means SOMEBODY IS CONNECTED.
 *
 * A row that is up and not `status_inferred` is an observation of a live
 * tunnel. A row that is idle/down is a configuration row with no SA, and a
 * `status_inferred` row is a provisioned dial-up phase 1's CONFIG row whose
 * "up" was borrowed from its connected instance — it is not a connected user
 * on its own.
 */
export function isConnectedTunnelRow(
  row: Pick<VpnMapTunnel, 'status' | 'status_inferred'>,
): boolean {
  if (row.status_inferred) return false;
  return String(row.status ?? '').trim().toLowerCase() === 'up';
}

/**
 * Whether an UNMATCHED tunnel row is a CONNECTED remote peer.
 *
 * This is the legacy console's off-net rule (diagram-cytoscape.js
 * offnetConnected, admin-connection-detail.js:85-94), and it is the difference
 * between "somebody is dialled in" and "a config row is sitting there":
 *
 *   - the row must NOT be matched to a monitored device (matched_device_id) —
 *     a matched row is a real tunnel between two devices, not an off-net peer;
 *   - the row must be UP — an unmatched row that is not up is an idle
 *     remote-access / dial-up phase 1 (a config row with no SA), or a peer
 *     that hung up. Nobody is connected, so there is nothing to draw;
 *   - the row must NOT be status_inferred — a provisioned dial-up phase 1's
 *     CONFIG row whose "up" was borrowed from its connected instance. It is
 *     not a connected user, and counting it would add a phantom off-net peer
 *     whenever the provisioned peer is retired (and so unmatched).
 *
 * An idle unmatched row is not a FAILURE either: it must not be painted DOWN
 * and it must not be counted in the Down KPI.
 */
export function isConnectedOffnetTunnel(
  row: Pick<VpnMapTunnel, 'status' | 'status_inferred' | 'matched_device_id'>,
): boolean {
  if ((row.matched_device_id ?? 0) > 0) return false;
  return isConnectedTunnelRow(row);
}

/**
 * How many CONNECTED off-net peers a device has.
 *
 * The legacy console draws one "N connected" line from the device to the
 * Internet cloud for this count. The count is what an operator reads, so it is
 * computed the same way here: unmatched, up and not inferred.
 */
export function offnetConnectedCount(
  tunnels: Array<Pick<VpnMapTunnel, 'status' | 'status_inferred' | 'matched_device_id'>> | undefined,
): number {
  return (tunnels ?? []).filter(isConnectedOffnetTunnel).length;
}

/**
 * The connection type a VPN row is filtered by on the map.
 *
 * A VPN row's `tunnel_type` is the VPN PROTOCOL, and the dial-up variants
 * carry a suffix ("ipsec-dialup"). The map filters by connection type, so
 * every IPSec variant belongs under "ipsec" - otherwise a dial-up tunnel
 * would have no button and could never be hidden.
 */
export function tunnelEdgeType(tunnelType: string | undefined): string {
  const value = String(tunnelType ?? '').trim().toLowerCase();
  if (!value) return '';
  if (value.startsWith('ipsec')) return 'ipsec';
  return value;
}

/**
 * The map's per-type link filters.
 *
 * The list is the set of connection types the SERVER accepts (the same
 * allowlist the connection editor offers), grouped the way the legacy console
 * groups them: the four physical/same-site types share one "Direct" button,
 * because they share one colour on the map.
 */
export interface MapTypeFilter {
  id: string;
  label: string;
  /** The connection types this button controls. */
  types: string[];
}

export const MAP_TYPE_FILTERS: MapTypeFilter[] = [
  { id: 'ipsec', label: 'IPSec', types: ['ipsec'] },
  { id: 'ssl', label: 'SSL', types: ['ssl'] },
  { id: 'gre', label: 'GRE', types: ['gre'] },
  { id: 'tunnel', label: 'Tunnel', types: ['tunnel'] },
  { id: 'vxlan', label: 'VXLAN', types: ['vxlan'] },
  { id: 'l3ipvlan', label: 'L3VLAN', types: ['l3ipvlan'] },
  { id: 'direct', label: 'Direct', types: ['ethernet', 'lag', 'l2vlan', 'bridge'] },
  { id: 'wan', label: 'WAN', types: ['wan'] },
  { id: 'offnet', label: 'Off-net', types: ['offnet'] },
];

/**
 * The filter a connection type belongs to, or '' when no button covers it.
 *
 * A type with no button would be impossible to hide, so the caller keeps it
 * visible rather than dropping it silently.
 */
export function mapTypeFilterFor(type: string | undefined): string {
  const value = String(type ?? '').trim().toLowerCase();
  if (!value) return '';
  for (const filter of MAP_TYPE_FILTERS) {
    if (filter.types.includes(value)) return filter.id;
  }
  return '';
}

/**
 * The Internet cloud the off-net peers are drawn against.
 *
 * The legacy console draws ONE cloud node and one "N connected" line per
 * device that has somebody dialled in (diagram-cytoscape.js offnetEdgeData).
 */
export const OFFNET_CLOUD_ID = 'cloud-internet';

/**
 * The off-net line from ONE device to the Internet cloud.
 *
 * The status is always "up": the line exists only while somebody is
 * connected, so it can never be DOWN.
 */
export interface OffnetEdge {
  id: string;
  source: string;
  target: string;
  kind: 'tunnel';
  label: string;
  status: string;
  /** The connection type this edge is filtered by on the map. */
  type: string;
}

/**
 * The off-net edges: ONE "N connected" line per device that has a remote
 * peer actually connected.
 *
 * This is the legacy console's rule (diagram-cytoscape.js:80-105,
 * offnetConnected / offnetEdgeData), and it is the difference between
 * "somebody is dialled in" and "a config row is sitting there":
 *
 *   - the row must NOT be matched to a monitored device (matched_device_id) -
 *     a matched row is a real tunnel between two devices, not an off-net peer;
 *   - the row must be UP - an unmatched row that is not up is an idle
 *     remote-access / dial-up phase 1 (a config row with no SA), or a peer
 *     that hung up. Nobody is connected, so there is nothing to draw;
 *   - the row must NOT be status_inferred - a provisioned dial-up phase 1's
 *     CONFIG row whose "up" was borrowed from its connected instance. It is
 *     not a connected user, and counting it would add a phantom off-net peer
 *     whenever the provisioned peer is retired (and so unmatched).
 *
 * An idle unmatched row is not a FAILURE either: it draws nothing, so it is
 * never painted DOWN and never counted in the Down KPI.
 */
export function buildOffnetEdges(
  vpnMap: VpnMapData,
  deviceById: Map<string, { name: string }>,
): { edges: OffnetEdge[]; cloud: ExternalPeerNode | null } {
  const edges: OffnetEdge[] = [];
  for (const [deviceId, vpn] of Object.entries(vpnMap)) {
    if (!deviceById.has(deviceId)) continue;
    const count = offnetConnectedCount(vpn.tunnels);
    if (count <= 0) continue;
    edges.push({
      id: `offnet-${deviceId}`,
      source: deviceId,
      target: OFFNET_CLOUD_ID,
      kind: 'tunnel',
      label: `${count} connected`,
      status: 'up',
      type: 'offnet',
    });
  }
  return {
    edges,
    cloud: edges.length
      ? { id: OFFNET_CLOUD_ID, label: 'Internet', kind: 'external', status: 'up' }
      : null,
  };
}

/**
 * The status of ONE logical tunnel from the rows that report it.
 *
 *   1. up, if any FRESH member is up;
 *   2. else down, if any member is down;
 *   3. else up, if any member is up (a lone stale up — what its own row said);
 *   4. else the first member's status.
 *
 * Up wins inside one tunnel because its members are mostly its phase2 rows and
 * an idle selector reports "down" every cycle — down-over-up would paint a
 * healthy tunnel red with nothing to expand. But only a FRESH up: a FortiGate
 * dial-up instance is hardcoded "up" and a disconnected peer's last row is
 * served until the grace horizon, so a stale up must never outvote the far
 * end's fresh "down". This is the poller's own reduction for the connection
 * edge drawn beside this one (absorb counts "up" only while fresh).
 *
 * Distinct tunnels bundled between one pair keep down-over-up (bundleEdges).
 */
export function logicalTunnelStatus(members: Array<Pick<VpnMapTunnel, 'status' | 'fresh'>>): string {
  if (members.some((m) => m.fresh !== false && linkState(m.status) === 'up')) return 'up';
  if (members.some((m) => linkState(m.status) === 'down')) return 'down';
  if (members.some((m) => linkState(m.status) === 'up')) return 'up';
  return members[0]?.status ?? '';
}

/**
 * Tunnel edges for the V2 map: ONE line per logical tunnel per endpoint pair.
 *
 * Each end of a tunnel between two monitored devices reports it, and a
 * FortiGate reports one tunnel through several rows (SSH config row, SNMP
 * state row, one dial-up instance per connected peer). Drawing a line per row
 * put the same tunnel on the map two and three times, one of them gray (owner
 * report, 2026-11-30). Rows are united by (sorted endpoint pair, logical key):
 *
 *   - the target is the backend's matched peer, or an external node keyed by
 *     the remote address — so two genuine dial-up users (different addresses)
 *     stay two lines to two external nodes, each still named "dialup-<ip>";
 *   - the key is the logical tunnel (logicalTunnelKey), so different tunnels
 *     between one pair stay separate and bundleEdges collapses them as before.
 *
 * An unprovisioned site-to-site tunnel named differently on each end still
 * draws one line per end: nothing identifies the two names as one tunnel.
 *
 * Ids are built from the key, not the row index, so they are stable across
 * polls (an expanded bundle survives a refetch). The tail is URI-encoded:
 * bundle members are joined and split on "," and tunnel and peer names are
 * free text.
 *
 * A retired or removed peer is dead — the tunnel can never come up — so its
 * rows draw nothing and are listed instead (once per device and tunnel).
 *
 * An UNMATCHED row (a remote user / an unmonitored peer) draws nothing here
 * either: the legacy console draws those as one "N connected" line per device
 * to the Internet cloud, and only while somebody is connected. See
 * buildOffnetEdges.
 */
export function buildTunnelEdges(
  vpnMap: VpnMapData,
  deviceById: Map<string, { name: string }>,
): { edges: TunnelEdge[]; external: ExternalPeerNode[]; deadPeers: DeadPeerTunnel[] } {
  const external = new Map<string, ExternalPeerNode>();
  const deadPeers: DeadPeerTunnel[] = [];
  const deadSeen = new Set<string>();
  const groups = new Map<
    string,
    { source: string; target: string; label: string; members: VpnMapTunnel[] }
  >();

  for (const [deviceId, vpn] of Object.entries(vpnMap)) {
    if (!deviceById.has(deviceId)) continue;
    for (const [idx, tunnel] of (vpn.tunnels ?? []).entries()) {
      const key = logicalTunnelKey(tunnel);
      const peerState = tunnel.peer_state;
      if (peerState === 'retired' || peerState === 'removed') {
        const deadKey = `${deviceId}|${key}`;
        if (!deadSeen.has(deadKey)) {
          deadSeen.add(deadKey);
          deadPeers.push({
            deviceName: deviceById.get(deviceId)?.name ?? deviceId,
            tunnelName: tunnel.tunnel_group?.trim() || tunnel.tunnel_name,
            peerName: tunnel.peer_name || '(device removed)',
            peerState,
          });
        }
        continue;
      }
      // matched_device_id is the backend's authoritative peer resolution
      // (provisioned peer wins; a dialup remote_ip is a NAT gateway, not the
      // peer). Re-deriving it from remote_ip picks the wrong device.
      const remoteDevice = tunnel.matched_device_id
        ? deviceById.has(String(tunnel.matched_device_id))
          ? String(tunnel.matched_device_id)
          : ''
        : '';
      const remote = tunnel.remote_ip ?? '';
      const matched = tunnel.matched_name ?? '';
      let targetId = remoteDevice;
      if (!targetId) {
        // An UNMATCHED row (no matched_device_id) is an OFF-NET peer: a remote
        // user, or a peer this system does not monitor. The legacy console
        // draws those as ONE "N connected" line per device to the Internet
        // cloud - and only while somebody is actually connected. An idle
        // dial-up phase 1 is a config row with no SA, so it must not become a
        // red "remote peer" diamond nor be counted in the Down KPI.
        //
        // So the row is not drawn HERE at all: buildOffnetEdges counts the
        // connected ones per device and draws the cloud line.
        if (!(tunnel.matched_device_id ?? 0)) continue;
        // A row whose matched peer is simply not on this map (a retired
        // device the server has not flagged) keeps its external node: it is a
        // real tunnel with a real remote address, not an idle phase 1.
        targetId = `ext-${remote || matched || `unknown-${deviceId}-${idx}`}`;
        if (!external.has(targetId)) {
          external.set(targetId, {
            id: targetId,
            label: remote || matched || 'remote peer',
            kind: 'external',
            status: tunnel.status,
          });
        }
      }
      const groupKey = `${[deviceId, targetId].sort().join('|')}|${key}`;
      const group = groups.get(groupKey);
      if (group) {
        group.members.push(tunnel);
      } else {
        groups.set(groupKey, {
          source: deviceId,
          target: targetId,
          label: tunnel.tunnel_group?.trim() || tunnel.tunnel_name,
          members: [tunnel],
        });
      }
    }
  }

  const edges: TunnelEdge[] = [];
  for (const [groupKey, g] of groups) {
    edges.push({
      id: `tunnel-${encodeURIComponent(groupKey)}`,
      source: g.source,
      target: g.target,
      kind: 'tunnel',
      label: g.label,
      status: logicalTunnelStatus(g.members),
      type: tunnelEdgeType(g.members[0]?.tunnel_type),
    });
  }
  return { edges, external: [...external.values()], deadPeers };
}

/**
 * Whether a tunnel row's byte counters are an OBSERVATION. Mirrors the legacy
 * console's tunnelCountersObserved: non-zero counters always are; a zero pair
 * is only when the row itself claims a state. A config row counts nothing —
 * and neither does a config row whose "up" was taken from a dial-up instance
 * (status_inferred) — so its 0/0 renders as a dash, never as "0 B" of traffic.
 */
export function tunnelCountersObserved(row: {
  status?: string;
  bytes_in?: number;
  bytes_out?: number;
  status_inferred?: boolean;
}): boolean {
  if ((row.bytes_in ?? 0) !== 0 || (row.bytes_out ?? 0) !== 0) return true;
  if (row.status_inferred) return false;
  const s = String(row.status ?? '').trim().toLowerCase();
  return s === 'up' || s === 'down';
}
