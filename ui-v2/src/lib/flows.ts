import { bucketToMs } from './time-buckets';
import { formatDateTime } from './utils';

export { bucketToMs } from './time-buckets';

export interface FlowFilters {
  deviceId: string;
  probeId: string;
  siteId: string;
  protocol: string;
  src: string;
  dst: string;
  dstPort: string;
  servicePort: string;
  appCategory: string;
  direction: string;
  dstCountry: string;
  dstAsn: string;
  flowSource: string;
  firewallEvent: string;
}

export const EMPTY_FLOW_FILTERS: FlowFilters = {
  deviceId: '',
  probeId: '',
  siteId: '',
  protocol: '',
  src: '',
  dst: '',
  dstPort: '',
  servicePort: '',
  appCategory: '',
  direction: '',
  dstCountry: '',
  dstAsn: '',
  flowSource: '',
  firewallEvent: '',
};

export interface FlowKeyCount {
  key: string;
  count: number;
  records?: number;
}

export interface FlowPortCount {
  key: string;
  port: number;
  count: number;
  records?: number;
}

export interface FlowConversation {
  src_addr: string;
  dst_addr: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  bytes: number;
  packets: number;
}

export interface FlowStats {
  total_flows?: number;
  total_bytes?: number;
  total_packets?: number;
  bits_per_second?: number;
  unique_sources?: number;
  unique_dests?: number;
  protocol_count?: number;
  bucket_seconds?: number;
  avg_sampling_rate?: number;
  by_protocol?: FlowKeyCount[];
  by_category?: FlowKeyCount[];
  by_direction?: FlowKeyCount[];
  top_countries?: FlowKeyCount[];
  top_asns?: FlowKeyCount[];
  top_sources?: FlowKeyCount[];
  top_destinations?: FlowKeyCount[];
  top_services?: FlowPortCount[];
  top_conversations?: FlowConversation[];
  bytes_over_time?: Array<{ bucket: string; count: number }>;
  local_traffic?: { bytes?: number; packets?: number; flows?: number };
  mixed_source_devices?: string[];
  geo_enabled?: boolean;
  geo_source?: string;
  degraded?: boolean;
  degraded_blocks?: string[];
  partial_blocks?: string[];
  partial_reasons?: Record<string, string>;
  unique_approximate?: boolean;
  sampling_rate_min?: number;
  sampling_rate_max?: number;
}

export interface FlowSample {
  id?: number;
  timestamp?: string;
  device_id?: number;
  probe_id?: number;
  sampler_address?: string;
  sequence_number?: number;
  sampling_rate?: number;
  src_addr?: string;
  src_port?: number;
  dst_addr?: string;
  dst_port?: number;
  service_port?: number;
  protocol?: number | string;
  protocol_name?: string;
  bytes?: number;
  packets?: number;
  input_if_index?: number;
  output_if_index?: number;
  tcp_flags?: number;
  drops?: number;
  flow_source?: number | string;
  firewall_event?: number | string;
  app_category?: number | string;
  direction?: number | string;
  src_country?: string;
  dst_country?: string;
  src_asn?: number;
  src_asn_org?: string;
  dst_asn?: number;
  dst_asn_org?: string;
  threat_flag?: number;
  as_path?: string;
  next_hop?: string;
}

export interface FlowDetection {
  id: number;
  detected_at?: string;
  window_start?: string;
  window_end?: string;
  detector?: string;
  category?: string;
  severity?: 'critical' | 'warning' | 'info' | string;
  device_id?: number;
  src_addr?: string;
  dst_addr?: string;
  dst_port?: number;
  protocol?: number;
  score?: number;
  message?: string;
  dedup_key?: string;
  details?: string;
  alert_id?: number | null;
  acknowledged?: boolean;
  resolved_at?: string | null;
  created_at?: string;
}

export interface FlowReclassStatus {
  target?: number;
  done_rev?: number;
  phase?: string;
  percent?: number;
  rows?: number;
  estimate?: number;
  incremental?: boolean;
  started?: string;
  finished?: string;
  paused_reason?: string;
  eta_hours?: number;
  vacuum_hint?: boolean;
  rebuild_tier?: string;
  failing?: number;
}

/**
 * The flow directions, as the server numbers them.
 *
 * `classify.Direction`: 0 unknown, 1 inbound (external → internal),
 * 2 outbound (internal → external), 3 internal (both endpoints internal),
 * 4 external (both endpoints external).
 */
export const FLOW_DIRECTIONS = [
  { value: '1', label: 'Inbound' },
  { value: '2', label: 'Outbound' },
  { value: '3', label: 'Internal' },
  { value: '4', label: 'External' },
  { value: '0', label: 'Unknown' },
];

export const FLOW_DIRECTION_LABELS: Record<string, string> = Object.fromEntries(
  FLOW_DIRECTIONS.map((d) => [d.value, d.label]),
);

/**
 * The application categories, as the server numbers them.
 *
 * The column is `classify.Category` (a uint8) and the server parses the
 * filter with `ParseUint(cat, 10, 8)` — so a category NAME is silently
 * dropped and the filter never applies. Ranking rows arrive keyed by these
 * exact display names, while the filter control offers the numeric ids.
 */
export const APP_CATEGORY_OPTIONS = [
  { value: '0', label: 'Unknown' },
  { value: '1', label: 'Web' },
  { value: '2', label: 'DNS' },
  { value: '3', label: 'Email' },
  { value: '4', label: 'File Share' },
  { value: '5', label: 'VPN' },
  { value: '6', label: 'Database' },
  { value: '7', label: 'Remote Access' },
  { value: '8', label: 'Streaming' },
  { value: '9', label: 'VoIP' },
  { value: '10', label: 'Backup' },
  { value: '11', label: 'Management' },
  { value: '12', label: 'P2P' },
  { value: '13', label: 'ICMP' },
];

export const APP_CATEGORY_LABELS: Record<string, string> = Object.fromEntries(
  APP_CATEGORY_OPTIONS.map((c) => [c.value, c.label]),
);

/**
 * IP protocol number -> name, mirroring `protoNames` in `internal/database/flows.go`
 * and `PROTOCOLS` in `admin-flows.js` so every protocol ranking row can reverse-map
 * back to its numeric filter id without falsely matching the empty filter.
 */
export const FLOW_PROTOCOLS: Record<string, string> = {
  '0': 'HOPOPT',
  '1': 'ICMP',
  '2': 'IGMP',
  '4': 'IPv4',
  '6': 'TCP',
  '8': 'EGP',
  '17': 'UDP',
  '41': 'IPv6',
  '43': 'IPv6-Route',
  '44': 'IPv6-Frag',
  '47': 'GRE',
  '50': 'ESP',
  '51': 'AH',
  '58': 'ICMPv6',
  '59': 'IPv6-NoNxt',
  '60': 'IPv6-Opts',
  '88': 'EIGRP',
  '89': 'OSPF',
  '103': 'PIM',
  '112': 'VRRP',
  '132': 'SCTP',
  '137': 'MPLS-in-IP',
};

/** Filter-row protocol pill presets (matching v1 `#flows-protocol-pills`). */
export const PROTOCOL_PILL_OPTIONS = [
  { value: '', label: 'All' },
  { value: '6', label: 'TCP' },
  { value: '17', label: 'UDP' },
  { value: '1', label: 'ICMP' },
  { value: '47', label: 'GRE' },
  { value: '50', label: 'ESP' },
] as const;

export const PROTOCOL_OPTIONS = Object.entries(FLOW_PROTOCOLS).map(([value, label]) => ({
  value,
  label,
}));

/** The `limit` ceiling of `GET /admin/api/flows` (`flowSamplesLimitMax`). */
export const FLOW_EXPORT_LIMIT = 10000;

export const FLOW_RANGES = [
  { value: '1h', hours: 1 },
  { value: '6h', hours: 6 },
  { value: '12h', hours: 12 },
  { value: '24h', hours: 24 },
  { value: '7d', hours: 168 },
  { value: '30d', hours: 720 },
  { value: '90d', hours: 2160 },
] as const;

export type FlowRange = (typeof FLOW_RANGES)[number]['value'];

export const FLOW_SOURCE_OPTIONS = [
  { value: '0', label: 'sFlow' },
  { value: '1', label: 'NetFlow v5' },
  { value: '2', label: 'NetFlow v9' },
  { value: '3', label: 'IPFIX' },
];

export const FLOW_SOURCE_LABELS: Record<string, string> = Object.fromEntries(
  FLOW_SOURCE_OPTIONS.map((s) => [s.value, s.label]),
);

/**
 * Firewall event options (IE 233 `firewallEvent`, mirroring `models.FirewallEvent*`).
 * Denied (3) leads the select as the primary hunting filter; None (0) matches
 * ordinary forwarded-traffic records.
 */
export const FIREWALL_EVENT_OPTIONS = [
  { value: '3', label: 'Denied' },
  { value: '1', label: 'Created' },
  { value: '2', label: 'Deleted' },
  { value: '4', label: 'Alert' },
  { value: '5', label: 'Update' },
  { value: '0', label: 'None' },
];

export const FIREWALL_EVENT_LABELS: Record<string, string> = Object.fromEntries(
  FIREWALL_EVENT_OPTIONS.map((e) => [e.value, e.label]),
);

/** Human name for an IP protocol number/label, matching v1 `protocolName`. */
export function flowProtocolName(p: number | string | null | undefined): string {
  if (p == null || p === '') return '';
  const s = String(p);
  return Object.hasOwn(FLOW_PROTOCOLS, s) ? FLOW_PROTOCOLS[s]! : s;
}

/** The server parses `dst_port` with `ParseUint(..., 10, 16)`: 0..65535 are honoured. */
export function isValidDstPort(value: string): boolean {
  const text = value.trim();
  if (!text) return true;
  if (!/^\d+$/.test(text)) return false;
  const port = Number(text);
  return port >= 0 && port <= 65535;
}

/**
 * Permissive address/CIDR check. The server's ipFilterClause silently drops a
 * value it cannot parse, so the UI must not claim the filter is applied when
 * the value is obviously malformed (letters, spaces, multiple slashes).
 */
export function isLikelyAddress(value: string): boolean {
  const text = value.trim();
  if (!text) return true;
  if (!/^[0-9a-fA-F:./]+$/.test(text)) return false;
  if ((text.match(/\//g) ?? []).length > 1) return false;

  const [addr, maskText] = text.split('/');
  if (!addr) return false;
  const v4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(addr);
  const v6 = addr.includes(':');
  if (!v4 && !v6) return false;
  if (v4 && !addr.split('.').every((octet) => Number(octet) <= 255)) return false;
  if (maskText !== undefined) {
    if (!/^\d+$/.test(maskText)) return false;
    const mask = Number(maskText);
    // A mask the server cannot parse becomes a literal string comparison and
    // silently matches nothing.
    if (v4 && mask > 32) return false;
    if (v6 && mask > 128) return false;
  }
  return true;
}

/** A uint16 port filter (0..65535, matching server `ParseUint(..., 10, 16)`). */
export function isValidPort(value: string): boolean {
  const trimmed = String(value ?? '').trim();
  if (!/^\d{1,5}$/.test(trimmed)) return false;
  const n = Number(trimmed);
  return n >= 0 && n <= 65535;
}

/** Query string shared by /flows/stats, /flows/stats/stream and /flows (samples). */
export function buildFlowQuery(
  filters: FlowFilters,
  hours: number,
  opts: { limit?: number; offset?: number } = {},
): string {
  const params = new URLSearchParams({ hours: String(hours) });
  if (opts.limit != null) params.set('limit', String(opts.limit));
  if (opts.offset != null) params.set('offset', String(Math.max(0, opts.offset)));
  if (filters.deviceId && /^\d{1,10}$/.test(filters.deviceId.trim())) {
    const id = Number(filters.deviceId.trim());
    if (id >= 1 && id <= 4294967295) params.set('device_id', String(id));
  }
  if (filters.probeId && /^\d{1,10}$/.test(filters.probeId.trim())) {
    const id = Number(filters.probeId.trim());
    if (id >= 1 && id <= 4294967295) params.set('probe_id', String(id));
  }
  if (filters.siteId && /^\d{1,10}$/.test(filters.siteId.trim())) {
    const id = Number(filters.siteId.trim());
    if (id >= 1 && id <= 4294967295) params.set('site_id', String(id));
  }
  if (filters.protocol.trim() !== '' && /^\d{1,3}$/.test(filters.protocol.trim())) {
    const proto = Number(filters.protocol.trim());
    if (proto >= 0 && proto <= 255) params.set('protocol', String(proto));
  }
  // Only send values the server will actually honour; otherwise the filter
  // row would claim a constraint that is not applied.
  if (filters.src.trim() && isLikelyAddress(filters.src)) params.set('src_addr', filters.src.trim());
  if (filters.dst.trim() && isLikelyAddress(filters.dst)) params.set('dst_addr', filters.dst.trim());
  if (filters.dstPort.trim() !== '' && isValidDstPort(filters.dstPort)) {
    params.set('dst_port', String(Number(filters.dstPort.trim())));
  }
  if (filters.flowSource.trim() !== '' && /^\d+$/.test(filters.flowSource.trim())) {
    const id = String(Number(filters.flowSource.trim()));
    if (Object.hasOwn(FLOW_SOURCE_LABELS, id)) params.set('flow_source', id);
  }
  if (filters.firewallEvent.trim() !== '' && /^\d+$/.test(filters.firewallEvent.trim())) {
    const id = String(Number(filters.firewallEvent.trim()));
    if (Object.hasOwn(FIREWALL_EVENT_LABELS, id)) params.set('firewall_event', id);
  }
  // The service port: a uint16 (0..65535); 65536 is out of range.
  if (filters.servicePort.trim() !== '' && isValidPort(filters.servicePort)) {
    params.set('service_port', String(Number(filters.servicePort.trim())));
  }
  // The app category is the server's NUMERIC id, not a name: the handler
  // parses it with ParseUint, so a name is silently dropped and the filter
  // never applies.
  if (filters.appCategory.trim() !== '' && /^\d+$/.test(filters.appCategory.trim())) {
    const id = String(Number(filters.appCategory.trim()));
    if (Object.hasOwn(APP_CATEGORY_LABELS, id)) params.set('app_category', id);
  }
  // The direction is the server's numeric id, not its name. The ids come from
  // classify.Direction, so anything outside FLOW_DIRECTIONS is not sent.
  if (filters.direction.trim() !== '' && /^\d+$/.test(filters.direction.trim())) {
    const id = String(Number(filters.direction.trim()));
    if (Object.hasOwn(FLOW_DIRECTION_LABELS, id)) params.set('direction', id);
  }
  // The country is an ISO alpha-2 code.
  const country = filters.dstCountry.trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(country)) params.set('dst_country', country);
  // The ASN is a uint32, so anything above 4,294,967,295 is out of range
  // and the server would silently ignore it.
  if (filters.dstAsn.trim() && /^\d{1,10}$/.test(filters.dstAsn.trim())) {
    const asn = Number(filters.dstAsn.trim());
    if (asn >= 1 && asn <= 4294967295) params.set('dst_asn', String(asn));
  }
  return params.toString();
}

export interface BytesPoint {
  ts: number;
  bps: number;
}

/** bytes-per-bucket → bits per second using the server's bucket width. */
export function bytesToBpsPoints(
  buckets: Array<{ bucket: string; count: number }> | undefined,
  bucketSeconds: number,
): { timestamps: number[]; values: number[] } {
  const seconds = Number.isFinite(bucketSeconds) && bucketSeconds > 0 ? bucketSeconds : 0;
  const points: BytesPoint[] = [];
  for (const bucket of buckets ?? []) {
    const ts = bucketToMs(bucket.bucket);
    if (ts == null) continue;
    const bytes = Number(bucket.count) || 0;
    points.push({ ts, bps: seconds > 0 ? (bytes * 8) / seconds : 0 });
  }
  points.sort((a, b) => a.ts - b.ts);
  return {
    timestamps: points.map((p) => p.ts),
    values: points.map((p) => p.bps),
  };
}

/**
 * CSV columns: v1's 22 columns in v1's exact order, followed by v2's existing
 * extras (`app_category`, `direction`, `tcp_flags`).
 */
export const FLOW_CSV_HEADERS = [
  'timestamp',
  'src_addr',
  'src_port',
  'dst_addr',
  'dst_port',
  'service_port',
  'protocol',
  'protocol_name',
  'flow_source',
  'firewall_event',
  'bytes',
  'packets',
  'sampling_rate',
  'device_id',
  'probe_id',
  'sampler_address',
  'src_country',
  'dst_country',
  'src_asn',
  'src_asn_org',
  'dst_asn',
  'dst_asn_org',
  'app_category',
  'direction',
  'tcp_flags',
] as const;

export function csvCell(value: unknown): string {
  if (value == null) return '';
  let text = String(value);
  // Spreadsheet formula injection: Excel and Sheets strip leading tabs/newlines
  // before evaluating = + - @, so prefix with an apostrophe to force literal text.
  // Exempt only an exact plain negative number (never `-1+1`, `\t-5`, etc.).
  if (/^[\t\r\n]*[=+\-@]/.test(text) && !/^-\d+(?:\.\d+)?$/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\n\r]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
  return text;
}

export function formatSourceCsvValue(raw: unknown): string {
  if (raw == null || raw === '') return FLOW_SOURCE_LABELS['0']!;
  const s = String(raw);
  return Object.hasOwn(FLOW_SOURCE_LABELS, s) ? FLOW_SOURCE_LABELS[s]! : s;
}

export function formatEventCsvValue(raw: unknown): string {
  if (raw == null || raw === '') return FIREWALL_EVENT_LABELS['0']!;
  const s = String(raw);
  return Object.hasOwn(FIREWALL_EVENT_LABELS, s) ? FIREWALL_EVENT_LABELS[s]! : s;
}

/** RFC-4180 CSV for the current (filtered) sample set, capped by the caller. */
export function exportFlowsCsv(rows: FlowSample[]): string {
  const lines = [FLOW_CSV_HEADERS.join(',')];
  for (const row of rows) {
    const protocolVal = row.protocol;
    const protocolNameVal =
      row.protocol_name != null && row.protocol_name !== ''
        ? row.protocol_name
        : flowProtocolName(protocolVal);
    const servicePortVal = row.service_port ? row.service_port : '';
    const cells: unknown[] = [
      row.timestamp,
      row.src_addr,
      row.src_port,
      row.dst_addr,
      row.dst_port,
      servicePortVal,
      protocolVal,
      protocolNameVal,
      formatSourceCsvValue(row.flow_source),
      formatEventCsvValue(row.firewall_event),
      row.bytes,
      row.packets,
      row.sampling_rate,
      row.device_id,
      row.probe_id,
      row.sampler_address,
      row.src_country,
      row.dst_country,
      row.src_asn,
      row.src_asn_org,
      row.dst_asn,
      row.dst_asn_org,
      row.app_category,
      row.direction,
      row.tcp_flags,
    ];
    lines.push(cells.map(csvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

/** GET /admin/api/flows/summary/status — the poller's last judgement of the flow summary. */
export interface FlowSummaryTierHealth {
  verdict: 'ok' | 'failing' | 'catching_up' | 'stalled' | 'unknown';
  stall_class?: 'failing' | 'no_cycle' | 'no_progress';
  progress_at?: string;
  last_ok_at?: string;
  failing_since?: string;
  caught_up?: boolean;
  filled_to?: string;
  owned_to?: string;
  last_error_class?: string;
}

export interface FlowSummaryHealth {
  evaluated_at?: string;
  stale?: boolean;
  long_windows_live?: boolean;
  tiers?: Record<string, FlowSummaryTierHealth>;
}

/**
 * Response parsers tolerate an unexpected `[]` body so unmocked GET catch-alls
 * in generic smoke/axe/responsive specs never crash object-shaped consumers.
 */
export function parseFlowStats(raw: unknown): FlowStats {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  return raw as FlowStats;
}

export function parseFlowSamples(raw: unknown): FlowSample[] {
  if (Array.isArray(raw)) return raw as FlowSample[];
  if (raw && typeof raw === 'object' && Array.isArray((raw as { data?: unknown }).data)) {
    return (raw as { data: FlowSample[] }).data;
  }
  return [];
}

export function parseFlowDetections(raw: unknown): FlowDetection[] {
  if (Array.isArray(raw)) return raw as FlowDetection[];
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.data)) return obj.data as FlowDetection[];
    if (Array.isArray(obj.detections)) return obj.detections as FlowDetection[];
    if (Array.isArray(obj.items)) return obj.items as FlowDetection[];
  }
  return [];
}

export function parseFlowSummaryHealth(raw: unknown): FlowSummaryHealth | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  return raw as FlowSummaryHealth;
}

export function parseFlowReclassStatus(raw: unknown): FlowReclassStatus | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  return raw as FlowReclassStatus;
}

function summaryWhen(ts?: string): string {
  if (!ts) return '';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime()) || d.getFullYear() <= 2000) return '';
  // The console's display timezone, not the browser's: every other
  // timestamp in the console is shown in it.
  return formatDateTime(ts);
}

/**
 * One line describing the flow summary's health, or '' when there is nothing
 * to say (every tier healthy, or not judged yet). The worst tier speaks:
 * stalled, then failing, then rebuilding. Whether long ranges are read live is
 * a property of the whole summary (long_windows_live), not of the tier that
 * speaks. Mirrors AC.flowSummaryStatusText in the classic console.
 */
export function flowSummaryStatusText(v?: FlowSummaryHealth | null): string {
  if (!v || Array.isArray(v) || !v.tiers) return '';
  if (v.stale) {
    const seen = summaryWhen(v.evaluated_at);
    return `Flow summary status has not been reported${seen ? ` since ${seen}` : ''} — the poller may be stopped. Long ranges may be slow or incomplete.`;
  }
  const names: Record<string, string> = { '1h': 'hourly', '1d': 'daily' };
  const rank: Record<string, number> = { stalled: 3, failing: 2, catching_up: 1 };
  let worst: FlowSummaryTierHealth | null = null;
  let worstName = '';
  for (const key of Object.keys(names)) {
    const t = v.tiers[key];
    if (t && rank[t.verdict] && (!worst || rank[t.verdict] > rank[worst.verdict])) {
      worst = t;
      worstName = names[key];
    }
  }
  if (!worst) return '';
  // long_windows_live is absent when the server could not tell.
  const live =
    v.long_windows_live === true
      ? ' Long ranges are read live meanwhile and may be slow or incomplete.'
      : v.long_windows_live === false && worst.verdict !== 'catching_up'
        ? ' Long ranges may show out-of-date figures.'
        : '';
  const ok = summaryWhen(worst.last_ok_at);
  switch (worst.verdict) {
    case 'stalled': {
      // Why it is stalled changes what is true to say: a rebuild that makes
      // no progress has passes that SUCCEED.
      if (worst.stall_class === 'no_progress') {
        const moved = summaryWhen(worst.progress_at);
        return `The ${worstName} flow summary is rebuilding but has made no progress${moved ? ` since ${moved}` : ''}.${live} See the poller log.`;
      }
      if (worst.stall_class === 'no_cycle') {
        return `The flow summary has shown no sign of life for some time (${worstName} tier): a pass is hung, or it is not being run.${live} See the poller log.`;
      }
      return `The ${worstName} flow summary has not updated${ok ? ` since ${ok}` : ''}.${live} See the poller log.`;
    }
    case 'failing':
      return `The ${worstName} flow summary failed its last update${ok ? ` (last good ${ok})` : ''}; retrying.${live}`;
    default: {
      const through = summaryWhen(worst.filled_to);
      return `The ${worstName} flow summary is rebuilding${through ? ` (built through ${through})` : ''}.${live}`;
    }
  }
}
