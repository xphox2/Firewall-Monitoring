import { bucketToMs } from './time-buckets';

// Mirrors internal/normalize/enums.go (TestEnumsJSMirror keeps the classic
// console's enums.js in lockstep; V2 carries only the labels it displays).
export const CLASS_NAMES: Record<number, string> = {
  4001: 'Network',
  2004: 'Finding',
  3002: 'Auth',
  5019: 'Config change',
  4014: 'VPN session',
  5001: 'Device health',
};

export const ACTIVITY_NAMES: Record<number, string> = {
  // The model's own "unknown" value (enums.go): a row whose activity the
  // parser could not tell reads "Unknown", not a bare "0".
  0: 'Unknown',
  1: 'Open',
  2: 'Close',
  3: 'Traffic',
  4: 'HTTP',
  5: 'DNS',
  6: 'Packet',
  7: 'DHCP',
  10: 'Detect',
  20: 'Logon',
  21: 'Logoff',
  22: 'Connect',
  23: 'Disconnect',
  24: 'Roam',
  30: 'Create',
  31: 'Update',
  32: 'Delete',
  40: 'Tunnel up',
  41: 'Tunnel down',
  42: 'Client connect',
  43: 'Client disconnect',
  44: 'Tunnel stats',
  50: 'WAN down',
  51: 'WAN up',
  52: 'Latency',
  53: 'Packet loss',
  54: 'HA state',
  55: 'Device offline',
  56: 'Device online',
  57: 'Resource',
  58: 'Failover',
  59: 'Software',
};

export const ACTION_NAMES: Record<number, string> = {
  0: 'Unknown',
  1: 'Allow',
  2: 'Deny',
  3: 'Reject',
  4: 'Timeout close',
  99: 'Other',
};

export const DIRECTION_NAMES: Record<number, string> = {
  0: 'Unknown',
  1: 'Inbound',
  2: 'Outbound',
  3: 'Internal',
  4: 'External',
};

// CEF severity, 0-10: the normalized store's scale (info→2, low→3,
// medium/warning→5, high→7, critical→9). Not OCSF — the class ids follow OCSF,
// severity does not.
export const SEVERITY_NAMES: Record<number, string> = {
  0: 'Unknown',
  1: 'Info',
  2: 'Info',
  3: 'Low',
  4: 'Medium',
  5: 'Medium',
  6: 'High',
  7: 'High',
  8: 'Critical',
  9: 'Critical',
  10: 'Critical',
};

function label(map: Record<number, string>, value: number | null | undefined, raw = 'Unknown'): string {
  if (value === null || value === undefined) return raw;
  return map[value] ?? String(value);
}

export function classLabel(value: number | null | undefined): string {
  return label(CLASS_NAMES, value, '—');
}

export function activityLabel(value: number | null | undefined): string {
  return label(ACTIVITY_NAMES, value, '—');
}

export function actionLabel(value: number | null | undefined): string {
  return label(ACTION_NAMES, value, '—');
}

export function directionLabel(value: number | null | undefined): string {
  return label(DIRECTION_NAMES, value, '—');
}

export function severityLabel(value: number | null | undefined): string {
  return label(SEVERITY_NAMES, value, '—');
}

export interface EventBucket {
  hour?: string;
  day?: string;
  hits?: number;
  bytes_in?: number;
  bytes_out?: number;
}

function bucketTime(row: EventBucket): number | null {
  return bucketToMs(row.hour ?? row.day ?? '');
}

/** {hour|day, bytes_in, bytes_out} → bits per second (both directions). */
export function eventBytesSeries(
  rows: EventBucket[] | undefined,
  seconds: number,
): { timestamps: number[]; values: number[] } {
  const width = Number.isFinite(seconds) && seconds > 0 ? seconds : 0;
  const points: Array<{ ts: number; bps: number }> = [];
  for (const row of rows ?? []) {
    const ts = bucketTime(row);
    if (ts == null) continue;
    const bytes = (Number(row.bytes_in) || 0) + (Number(row.bytes_out) || 0);
    points.push({ ts, bps: width > 0 ? (bytes * 8) / width : 0 });
  }
  points.sort((a, b) => a.ts - b.ts);
  return { timestamps: points.map((p) => p.ts), values: points.map((p) => p.bps) };
}

/** Generic stats TimeBucket {bucket,count} → counts (syslog/trap/alerts). */
export function timeBucketSeries(
  buckets: Array<{ bucket: string; count: number }> | undefined,
): { timestamps: number[]; values: number[] } {
  const points: Array<{ ts: number; count: number }> = [];
  for (const bucket of buckets ?? []) {
    const ts = bucketToMs(bucket.bucket);
    if (ts == null) continue;
    points.push({ ts, count: Number(bucket.count) || 0 });
  }
  points.sort((a, b) => a.ts - b.ts);
  return { timestamps: points.map((p) => p.ts), values: points.map((p) => p.count) };
}

/** {hour|day, hits} → event counts. */
export function eventHitsSeries(rows: EventBucket[] | undefined): {
  timestamps: number[];
  values: number[];
} {
  const points: Array<{ ts: number; hits: number }> = [];
  for (const row of rows ?? []) {
    const ts = bucketTime(row);
    if (ts == null) continue;
    points.push({ ts, hits: Number(row.hits) || 0 });
  }
  points.sort((a, b) => a.ts - b.ts);
  return { timestamps: points.map((p) => p.ts), values: points.map((p) => p.hits) };
}


/**
 * One day-bucketed count from the security-event analytics.
 *
 * The server's `SecEventDayCount` is `{ day, count }` — a DATE string and
 * a count, not the `{ hits }` bucket the net-event analytics uses.
 */
export interface SecDayCount {
  day: string;
  count: number;
}

/**
 * A day-bucketed series for the chart.
 *
 * The day is a UTC calendar date, so it is parsed as UTC midnight. The
 * points are sorted oldest-first, because the chart draws them in order.
 */
export function secDayCountSeries(rows: SecDayCount[] | undefined): {
  timestamps: number[];
  values: number[];
} {
  const points: Array<{ ts: number; count: number }> = [];
  for (const row of rows ?? []) {
    const ts = Date.parse(`${row.day}T00:00:00Z`);
    if (!Number.isFinite(ts)) continue;
    // Epoch MILLISECONDS, like every other series the chart is handed: it
    // divides by 1000 itself, so seconds here drew the whole trend in 1970.
    points.push({ ts, count: Number(row.count) || 0 });
  }
  points.sort((a, b) => a.ts - b.ts);
  return { timestamps: points.map((p) => p.ts), values: points.map((p) => p.count) };
}

/**
 * {hour|day, bytes_in, bytes_out} → one series per direction, in BYTES.
 *
 * The figure is bytes counted at session close (a firewall's "accept"
 * records repeat cumulative session counters, so ingest stores bytes only on
 * the record that ends a session). Averaging it into a bit rate misreads it,
 * and summing the two directions hides which way the traffic went.
 */
export function eventBytesInOutSeries(rows: EventBucket[] | undefined): {
  timestamps: number[];
  bytesIn: number[];
  bytesOut: number[];
} {
  const points: Array<{ ts: number; bytesIn: number; bytesOut: number }> = [];
  for (const row of rows ?? []) {
    const ts = bucketTime(row);
    if (ts == null) continue;
    points.push({ ts, bytesIn: Number(row.bytes_in) || 0, bytesOut: Number(row.bytes_out) || 0 });
  }
  points.sort((a, b) => a.ts - b.ts);
  return {
    timestamps: points.map((p) => p.ts),
    bytesIn: points.map((p) => p.bytesIn),
    bytesOut: points.map((p) => p.bytesOut),
  };
}

export type ActionTone = 'allow' | 'deny' | 'reject' | 'timeout' | 'neutral';

/**
 * The tone of a firewall verdict.
 *
 * Only `allow` is green. A timeout, an "other" or an unknown verdict is not
 * an allow, and painting it green would make a non-allow read as one.
 */
export function actionTone(value: number | null | undefined): ActionTone {
  switch (Number(value)) {
    case 1:
      return 'allow';
    case 2:
      return 'deny';
    case 3:
      return 'reject';
    case 4:
      return 'timeout';
    default:
      return 'neutral';
  }
}

/** A column of the security-event table that depends on the event class. */
export type SecColumnKey =
  | 'sig_name'
  | 'threat_cat'
  | 'file_hash'
  | 'admin_user'
  | 'admin_src_ip'
  | 'admin_method'
  | 'config_path'
  | 'config_obj'
  | 'tunnel_name'
  | 'tunnel_peer'
  | 'wan_name'
  | 'metric_name'
  | 'metric_value'
  | 'activity'
  | 'action'
  | 'message';

const SEC_CLASS_COLUMNS: Record<string, Array<[SecColumnKey, string]>> = {
  // finding
  '2004': [
    ['sig_name', 'Signature'],
    ['threat_cat', 'Threat category'],
    ['file_hash', 'File hash'],
  ],
  // authentication
  '3002': [
    ['admin_user', 'Admin user'],
    ['admin_src_ip', 'Admin source IP'],
    ['admin_method', 'Method'],
  ],
  // configuration change
  '5019': [
    ['config_path', 'Config path'],
    ['config_obj', 'Object'],
  ],
  // VPN session
  '4014': [
    ['tunnel_name', 'Tunnel'],
    ['tunnel_peer', 'Peer'],
  ],
  // device health
  '5001': [
    ['wan_name', 'WAN'],
    ['metric_name', 'Metric'],
    ['metric_value', 'Value'],
  ],
};

const SEC_GENERIC_COLUMNS: Array<[SecColumnKey, string]> = [
  ['activity', 'Activity'],
  ['action', 'Action'],
  ['message', 'Message'],
];

/**
 * The class-specific columns of the security-event table.
 *
 * With a class filter set, the table shows the fields that class carries
 * (a finding's signature, a login's admin user, a config change's path …);
 * with none, or an unknown class, the generic activity/action/message set.
 */
export function secColumnsForClass(
  classFilter: string | number | null | undefined,
): Array<[SecColumnKey, string]> {
  return SEC_CLASS_COLUMNS[String(classFilter ?? '').trim()] ?? SEC_GENERIC_COLUMNS;
}
