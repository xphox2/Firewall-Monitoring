/**
 * The networks flow direction currently treats as INTERNAL.
 *
 * `GET /admin/api/flows/internal-networks` answers with the manual list PLUS
 * everything derived from the monitored devices (their interface addresses,
 * their subnets and their management address). The operator needs to see WHY
 * an address counts as inside: a provider segment derived from a device's WAN
 * mask silently turns every outbound flow into an internal one, and the only
 * way to catch that is to see the list with its sources.
 *
 * The wire shape is `database.InternalNetwork`:
 *
 *   { "cidr": "192.168.0.0/24", "source": "subnet", "device": "edge-fw" }
 *
 * `source` is one of `manual`, `interface`, `subnet` or `management`; `device`
 * is omitted for a manually listed entry.
 */

/** One entry of the "networks in effect now" list. */
export interface FlowInternalNetwork {
  cidr: string;
  source: string;
  device?: string;
}

/** The wire shape of `GET /admin/api/flows/internal-networks`. */
export interface FlowInternalNetworksPayload {
  networks?: FlowInternalNetwork[] | null;
  auto?: boolean;
}

/**
 * The human label of a source, mirroring the classic console's
 * `FLOW_NET_SOURCES` (cmd/api/static/js/admin-main.js:3852).
 *
 * An unknown source is shown as its raw value rather than hidden: a source the
 * server invents later must still be legible.
 */
export function describeFlowSource(source: string | undefined | null): string {
  switch (source) {
    case 'manual':
      return 'Listed here';
    case 'interface':
      return 'Device address';
    case 'subnet':
      return 'Device subnet';
    case 'management':
      return 'Device management address';
    default:
      return source && source.trim() ? source.trim() : 'Unknown source';
  }
}

/**
 * The networks of a payload, as a list.
 *
 * The server sends `null` for an empty Go slice, so the list is defaulted
 * before it is rendered: `networks.map` on null would throw and take the
 * whole panel down.
 */
export function readFlowInternalNetworks(payload: unknown): FlowInternalNetwork[] {
  if (!payload || typeof payload !== 'object') return [];
  const raw = (payload as { networks?: unknown }).networks;
  if (!Array.isArray(raw)) return [];
  const out: FlowInternalNetwork[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object') continue;
    const net = entry as { cidr?: unknown; source?: unknown; device?: unknown };
    const cidr = typeof net.cidr === 'string' ? net.cidr.trim() : '';
    if (!cidr) continue;
    const device = typeof net.device === 'string' && net.device.trim() ? net.device.trim() : undefined;
    out.push({
      cidr,
      source: typeof net.source === 'string' ? net.source : '',
      ...(device ? { device } : {}),
    });
  }
  return out;
}
