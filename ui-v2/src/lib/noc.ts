/**
 * The NOC wallboard's feed, links and ordering.
 *
 * The feed arrives as three capped lists (alerts, live detections, silenced
 * or dismissed detections). The wallboard merges them, hides the silenced
 * list unless "Show silenced" is ticked, orders them by the event time and
 * makes every row a link. This module holds that logic so it can be
 * tested without the page.
 */

/** 'silenced' is the legacy exclusive kind; it is still accepted. */
export type NocFeedKind = 'all' | 'alerts' | 'detections' | 'silenced';

export const NOC_FEED_KINDS = ['all', 'alerts', 'detections'] as const;
export const NOC_FEED_COUNTS = [10, 20, 50, 100] as const;
const NOC_FEED_DEFAULT_COUNT = 20;

/** How long after its last row a detection still counts as "firing". */
const NOC_FIRING_WINDOW_MS = 20 * 60 * 1000;

/**
 * The localStorage keys of the feed preferences. The names are fixed, so a
 * preference an operator saved earlier is still read.
 */
export const NOC_FEED_PREF_KEYS = {
  count: 'fwmon.noc.feed.count',
  kind: 'fwmon.noc.feed.kind',
  silenced: 'fwmon.noc.feed.silenced',
} as const;

/** One feed item, as `database.NOCFeedItem` serialises it. */
export interface NocFeedEntry {
  kind?: string;
  id: number;
  at?: string;
  /** The episode was already running when the window began. */
  truncated?: boolean;
  last_seen?: string;
  repeat?: number;
  severity?: string;
  type?: string;
  category?: string;
  device_id?: number;
  device_name?: string;
  site_name?: string;
  src?: string;
  dst?: string;
  dst_port?: number;
  message?: string;
  acknowledged?: boolean;
  dedup_key?: string;
}

export interface NocFeedPayload {
  generated_at?: string;
  alerts?: NocFeedEntry[] | null;
  detections?: NocFeedEntry[] | null;
  silenced?: NocFeedEntry[] | null;
  silenced_total?: number;
}

export interface FeedRow {
  item: NocFeedEntry;
  list: 'alerts' | 'detections' | 'silenced';
}

function timeMs(value: string | undefined): number {
  const ms = value ? new Date(value).getTime() : 0;
  return Number.isFinite(ms) ? ms : 0;
}

/**
 * Newest first, by the EVENT time (`at`).
 *
 * Ordering by `last_seen` floats a long-running detection above newer
 * events. `last_seen` is only the fallback for an item with no `at`. Ties
 * (a detector cycle stamps all its findings alike) break the way the server
 * breaks them, so the order never shuffles between frames.
 */
function feedOrder(a: FeedRow, b: FeedRow): number {
  const d = timeMs(b.item.at || b.item.last_seen) - timeMs(a.item.at || a.item.last_seen);
  if (d !== 0) return d;
  if (a.list !== b.list) return a.list < b.list ? -1 : 1;
  if (a.list === 'alerts') return b.item.id - a.item.id;
  const ka = a.item.dedup_key ?? '';
  const kb = b.item.dedup_key ?? '';
  if (ka !== kb) return ka < kb ? -1 : 1;
  return b.item.id - a.item.id;
}

/**
 * Merge the three feed lists, filter by kind, newest first, capped.
 *
 * Silenced and dismissed detections are HIDDEN unless `showSilenced` is set:
 * the default feed must not carry noise the operator already dismissed.
 * "Detections" with `showSilenced` shows both detection lists.
 */
export function mergeFeed(
  feed: NocFeedPayload | null | undefined,
  kind: NocFeedKind,
  count: number,
  showSilenced = false,
): FeedRow[] {
  const rows: FeedRow[] = [
    ...(feed?.alerts ?? []).map((item) => ({ item, list: 'alerts' as const })),
    ...(feed?.detections ?? []).map((item) => ({ item, list: 'detections' as const })),
    ...(feed?.silenced ?? []).map((item) => ({ item, list: 'silenced' as const })),
  ];
  return rows
    .filter((row) => {
      if (kind === 'silenced') return row.list === 'silenced';
      if (row.list === 'silenced' && !showSilenced) return false;
      if (kind === 'alerts') return row.list === 'alerts';
      if (kind === 'detections') return row.list !== 'alerts';
      return true;
    })
    .sort(feedOrder)
    .slice(0, Math.max(0, count));
}

/** A stored feed length, through the whitelist. */
export function sanitizeFeedCount(raw: unknown): number {
  const n = Number.parseInt(String(raw ?? ''), 10);
  return (NOC_FEED_COUNTS as readonly number[]).includes(n) ? n : NOC_FEED_DEFAULT_COUNT;
}

/** A stored feed kind, through the whitelist. */
export function sanitizeFeedKind(raw: unknown): (typeof NOC_FEED_KINDS)[number] {
  return (NOC_FEED_KINDS as readonly string[]).includes(String(raw))
    ? (raw as (typeof NOC_FEED_KINDS)[number])
    : 'all';
}

/** A stable identity for a row across frames. */
export function feedRowKey(row: FeedRow): string {
  if (row.list === 'alerts') return `alert-${row.item.id}-${row.item.at ?? ''}`;
  return `${row.list}-${row.item.dedup_key ?? row.item.id}`;
}

/** The keys of `next` that were not in `previous`: the rows that just arrived. */
export function freshFeedKeys(
  previous: ReadonlySet<string>,
  next: ReadonlySet<string>,
): Set<string> {
  const out = new Set<string>();
  next.forEach((key) => {
    if (!previous.has(key)) out.add(key);
  });
  return out;
}

/** How many of `next` were not in `previousKeys`. */
export function countNewRows(next: FeedRow[], previousKeys: ReadonlySet<string>): number {
  let n = 0;
  for (const row of next) if (!previousKeys.has(feedRowKey(row))) n += 1;
  return n;
}

/**
 * Where a feed row leads (a router path, without the basename).
 *
 * An alert opens that alert; a detection opens the flow samples for its
 * source and destination over the last six hours.
 */
export function feedRowHref(row: FeedRow): string {
  if (row.list === 'alerts') return `/alerts?alert=${encodeURIComponent(String(row.item.id))}`;
  const params = new URLSearchParams({ hours: '6', tab: 'samples' });
  if (row.item.src) params.set('src', row.item.src);
  if (row.item.dst) params.set('dst', row.item.dst);
  return `/flows?${params.toString()}`;
}

/** `src → dst:port`, or '' when the item has no flow route. */
export function feedRoute(item: NocFeedEntry): string {
  if (!item.src && !item.dst) return '';
  const src = item.src || '—';
  if (!item.dst) return src;
  return `${src} → ${item.dst}${item.dst_port ? `:${item.dst_port}` : ''}`;
}

/** The device label, with the `DEV-<id>` fallback for an unresolved name. */
export function feedDeviceLabel(item: NocFeedEntry): string {
  const dev = item.device_name || (item.device_id ? `DEV-${item.device_id}` : '');
  if (dev && item.site_name) return `${dev} · ${item.site_name}`;
  return dev || item.site_name || '';
}

/** True when a detection saw a row recently enough to count as still firing. */
export function isStillFiring(row: FeedRow, generatedAt: string | undefined, nowMs: number): boolean {
  if (row.list === 'alerts') return false;
  const last = timeMs(row.item.last_seen);
  if (!last) return false;
  const reference = timeMs(generatedAt) || nowMs;
  return reference - last <= NOC_FIRING_WINDOW_MS;
}

/** The site key the Alerts page filters on: the id, or `unassigned`. */
function nocSiteKey(siteId: number | null | undefined): string {
  return siteId != null && siteId !== 0 ? String(siteId) : 'unassigned';
}

/** Open alerts of one site (the Unassigned bucket included). */
export function siteAlertsHref(siteId: number | null | undefined): string {
  return `/alerts?site_id=${encodeURIComponent(nocSiteKey(siteId))}&acknowledged=false`;
}

/** Open alerts of one device. */
export function deviceAlertsHref(deviceId: number): string {
  return `/alerts?device_id=${encodeURIComponent(String(deviceId))}&acknowledged=false`;
}

/**
 * One site on the map (the Unassigned bucket included). The map reads exactly
 * `?focus=site:<id>` and `?focus=site:unassigned`.
 */
export function siteMapHref(siteId: number | null | undefined): string {
  return `/topology?focus=site:${nocSiteKey(siteId)}`;
}

/** One device on the map (`?focus=device:<id>`). */
export function deviceMapHref(deviceId: number): string {
  return `/topology?focus=device:${encodeURIComponent(String(deviceId))}`;
}

/** Flow samples for a threat address: destination when outbound, source when inbound. */
export function threatFlowsHref(addr: string, outbound: boolean): string {
  const params = new URLSearchParams({ hours: '1', tab: 'samples' });
  params.set(outbound ? 'dst' : 'src', addr);
  return `/flows?${params.toString()}`;
}

const PROTOCOL_NAMES: Record<number, string> = { 1: 'icmp', 6: 'tcp', 17: 'udp' };

/** `443/tcp`, or an em dash when the entry has no service port. */
export function threatService(service: number | undefined, protocol: number | undefined): string {
  if (!service) return '—';
  const proto = protocol != null ? (PROTOCOL_NAMES[protocol] ?? String(protocol)) : '';
  return proto ? `${service}/${proto}` : String(service);
}

const SEVERITY_RANK: Record<string, number> = { critical: 0, warning: 1, info: 2, ok: 3 };

/** Worst severity first, then the busiest device. */
export function sortNocDevices<
  T extends { worst_severity?: string; bits_per_second?: number },
>(devices: readonly T[]): T[] {
  return [...devices].sort((a, b) => {
    const ra = SEVERITY_RANK[a.worst_severity ?? ''] ?? 9;
    const rb = SEVERITY_RANK[b.worst_severity ?? ''] ?? 9;
    if (ra !== rb) return ra - rb;
    return (b.bits_per_second ?? 0) - (a.bits_per_second ?? 0);
  });
}

/** `online` and `up` both mean the device answers. */
export function nocDeviceOnline(status: string | undefined): boolean {
  return status === 'online' || status === 'up';
}
