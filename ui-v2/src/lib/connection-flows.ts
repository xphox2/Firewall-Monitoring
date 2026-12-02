/**
 * The per-connection sFlow analysis: `GET /admin/api/connections/:id/flows`.
 *
 * The response is `internal/database.ConnectionFlowResult`
 * (internal/database/connection_detail.go:1022-1033):
 *
 *   total_bytes, total_packets, total_flows
 *   by_protocol        [{ key, count }]        count = FLOW RECORDS
 *   top_sources        [{ key, count }]        count = BYTES
 *   top_destinations   [{ key, count }]        count = BYTES
 *   top_conversations  [{ src_addr, dst_addr, src_port, dst_port,
 *                         protocol, bytes, packets }]
 *   bytes_over_time    [{ bucket, count }]      count = BYTES in the bucket
 *   bucket_seconds     number                  the width of one bucket
 *
 * Two of those counts mean DIFFERENT things (records for the protocol split,
 * bytes for the address rankings), so the parsers below keep them apart
 * instead of flattening everything into one "count".
 */

import { bucketToMs } from './time-buckets';

export interface FlowKeyCount {
  key: string;
  count: number;
}

export interface FlowConversationRow {
  src_addr: string;
  dst_addr: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  bytes: number;
  packets: number;
}

export interface FlowBucket {
  bucket: string;
  count: number;
}

export interface ConnectionFlowStats {
  total_bytes: number;
  total_packets: number;
  total_flows: number;
  by_protocol: FlowKeyCount[];
  top_sources: FlowKeyCount[];
  top_destinations: FlowKeyCount[];
  top_conversations: FlowConversationRow[];
  bytes_over_time: FlowBucket[];
  bucket_seconds: number;
}

/**
 * The ranges the flows endpoint honours.
 *
 * `httputil.ParseHours` parses the `hours` parameter with `strconv.Atoi`, so
 * only WHOLE hours are accepted - a fractional value ("0.25") does not parse
 * and the window silently falls back to 24h. The handler also caps the
 * window at 720h (30 days), so a longer range would be answered with a
 * shorter window than the operator asked for.
 *
 * These are therefore the ranges that are actually served: whole hours only,
 * and nothing beyond the cap.
 */
export const CONNECTION_FLOW_RANGES = [
  { hours: 1, label: '1h' },
  { hours: 6, label: '6h' },
  { hours: 12, label: '12h' },
  { hours: 24, label: '24h' },
  { hours: 168, label: '1w' },
  { hours: 720, label: '1m' },
] as const;

export type ConnectionFlowRangeHours = (typeof CONNECTION_FLOW_RANGES)[number]['hours'];

function num(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

function keyCounts(value: unknown): FlowKeyCount[] {
  if (!Array.isArray(value)) return [];
  const out: FlowKeyCount[] = [];
  for (const item of value) {
    if (!item || typeof item !== 'object') continue;
    const row = item as Record<string, unknown>;
    const key = typeof row.key === 'string' ? row.key : '';
    if (!key) continue;
    out.push({ key, count: num(row.count) });
  }
  return out;
}

function conversations(value: unknown): FlowConversationRow[] {
  if (!Array.isArray(value)) return [];
  const out: FlowConversationRow[] = [];
  for (const item of value) {
    if (!item || typeof item !== 'object') continue;
    const row = item as Record<string, unknown>;
    out.push({
      src_addr: typeof row.src_addr === 'string' ? row.src_addr : '',
      dst_addr: typeof row.dst_addr === 'string' ? row.dst_addr : '',
      src_port: num(row.src_port),
      dst_port: num(row.dst_port),
      protocol: typeof row.protocol === 'string' ? row.protocol : '',
      bytes: num(row.bytes),
      packets: num(row.packets),
    });
  }
  return out;
}

function buckets(value: unknown): FlowBucket[] {
  if (!Array.isArray(value)) return [];
  const out: FlowBucket[] = [];
  for (const item of value) {
    if (!item || typeof item !== 'object') continue;
    const row = item as Record<string, unknown>;
    const bucket = typeof row.bucket === 'string' ? row.bucket : '';
    if (!bucket) continue;
    out.push({ bucket, count: num(row.count) });
  }
  return out;
}

/**
 * The response, normalised.
 *
 * Every list is defaulted to `[]`: the server sends a Go nil slice as `null`
 * when there is nothing to report, and a `.length` on that is a crash.
 */
export function parseConnectionFlowStats(raw: unknown): ConnectionFlowStats {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  return {
    total_bytes: num(obj.total_bytes),
    total_packets: num(obj.total_packets),
    total_flows: num(obj.total_flows),
    by_protocol: keyCounts(obj.by_protocol),
    top_sources: keyCounts(obj.top_sources),
    top_destinations: keyCounts(obj.top_destinations),
    top_conversations: conversations(obj.top_conversations),
    bytes_over_time: buckets(obj.bytes_over_time),
    bucket_seconds: num(obj.bucket_seconds) || 3600,
  };
}

/** Whether the window holds any flow at all. */
export function hasFlowSamples(stats: ConnectionFlowStats | undefined): boolean {
  return (stats?.total_flows ?? 0) > 0;
}

/**
 * The addresses the analysis mentions, for the GeoIP lookup.
 *
 * The flows endpoint returns no country/ASN of its own, so the enrichment
 * comes from the shared GeoIP store - the same source the Flows page reads.
 */
export function flowAnalysisAddresses(stats: ConnectionFlowStats | undefined): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (address: string) => {
    const value = address?.trim();
    if (!value || seen.has(value)) return;
    seen.add(value);
    out.push(value);
  };
  for (const row of stats?.top_sources ?? []) add(row.key);
  for (const row of stats?.top_destinations ?? []) add(row.key);
  for (const row of stats?.top_conversations ?? []) {
    add(row.src_addr);
    add(row.dst_addr);
  }
  return out;
}

export interface FlowThroughputPoint {
  /** Epoch milliseconds of the bucket. */
  ts: number;
  /** Bits per second over the bucket. */
  bps: number;
}

/**
 * The throughput series.
 *
 * `bytes_over_time` holds the BYTES of each bucket, so a rate needs the
 * bucket width - which the server states (`bucket_seconds`, 3600 for this
 * endpoint). Without the division the chart would read as an ever-climbing
 * byte total instead of a rate.
 */
export function flowThroughputPoints(
  stats: ConnectionFlowStats | undefined,
): FlowThroughputPoint[] {
  const seconds = stats?.bucket_seconds ?? 3600;
  const points: FlowThroughputPoint[] = [];
  for (const bucket of stats?.bytes_over_time ?? []) {
    const ts = bucketToMs(bucket.bucket);
    if (ts == null) continue;
    points.push({ ts, bps: seconds > 0 ? (bucket.count * 8) / seconds : 0 });
  }
  points.sort((a, b) => a.ts - b.ts);
  return points;
}

/** The protocol split, ranked by flow records. */
export function flowProtocolRows(stats: ConnectionFlowStats | undefined): Array<{ key: string; value: number }> {
  return (stats?.by_protocol ?? []).map((row) => ({ key: row.key, value: row.count }));
}

/** The address rankings, ranked by bytes. */
export function flowAddressRows(
  rows: FlowKeyCount[] | undefined,
): Array<{ key: string; value: number }> {
  return (rows ?? []).map((row) => ({ key: row.key, value: row.count }));
}
