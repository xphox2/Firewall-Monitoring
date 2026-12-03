/**
 * The device page's history panels: availability, process snapshots,
 * interface error counters, the security counters over time and the raw
 * samples of one interface.
 *
 * Each endpoint is a Go handler whose lists are nil slices when empty, so
 * every list may arrive as JSON null — and the mocked API answers an
 * unknown GET with `[]`, so an object may arrive as an array. Everything
 * here normalises to real arrays and numbers before a panel reads it.
 */
import { counterDeltas } from './device-charts';
import type { ChartSeries } from './chart';
import { formatNumber } from './utils';

type Wire = Record<string, unknown>;

function asObject(value: unknown): Wire {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Wire) : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function num(value: unknown): number {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

function str(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function epoch(value: string): number {
  const t = Date.parse(value);
  return Number.isNaN(t) ? 0 : t;
}

// ---------------------------------------------------------------------------
// Availability — GET /admin/api/uptime?device_id=
// ---------------------------------------------------------------------------

export interface UptimeStats {
  uptimePercent: number;
  downtimeSeconds: number;
  downtimeEvents: number;
  /** The device's own uptime counter, in hundredths of a second. */
  currentUptimeTicks: number;
  /** The oldest retained sample the figures are computed from. */
  observedSince: string | null;
  observedSeconds: number;
  sampleCount: number;
}

export interface UptimeSnapshot {
  id: number;
  timestamp: string;
  uptimePercent: number;
  downtimeSeconds: number;
  downtimeEvents: number;
}

export interface DeviceUptime {
  stats: UptimeStats;
  /** The server's sentence about the 99.999% budget over the observed window. */
  fiveNines: string;
  /**
   * The newest stored snapshots, newest first. The server returns at most 100
   * of them (about 25 hours at one snapshot per 15 minutes); it keeps every
   * snapshot for the status retention window.
   */
  history: UptimeSnapshot[];
  /**
   * Every stored snapshot of the device (`history_total`) — what a reset
   * deletes. Never less than `history.length`.
   */
  historyTotal: number;
  /**
   * Whether the figures describe anything. With no readable sample the
   * server answers a zero state — reading it as "0% available" would be
   * false.
   */
  hasData: boolean;
}

export function normaliseUptime(raw: unknown): DeviceUptime {
  const body = asObject(raw);
  const stats = asObject(body.stats);
  const start = str(stats.start_time);
  const sampleCount = num(stats.sample_count);
  const observedSeconds = num(stats.observed_seconds);
  const history = asArray(body.history)
    .map((row) => {
      const r = asObject(row);
      return {
        id: num(r.id),
        timestamp: str(r.timestamp),
        uptimePercent: num(r.uptime_percent),
        downtimeSeconds: num(r.total_downtime_seconds),
        downtimeEvents: num(r.downtime_events),
      };
    })
    .filter((row) => row.timestamp !== '')
    .sort((a, b) => epoch(b.timestamp) - epoch(a.timestamp));
  return {
    stats: {
      uptimePercent: num(stats.uptime_percent),
      downtimeSeconds: num(stats.total_downtime_seconds),
      downtimeEvents: num(stats.downtime_events),
      currentUptimeTicks: num(stats.current_uptime),
      // Go's zero time is not a start: it means no sample was readable.
      observedSince: start && !start.startsWith('0001-') ? start : null,
      observedSeconds,
      sampleCount,
    },
    fiveNines: str(body.five_nines),
    history,
    // An older server sends no total; the returned page is then the floor.
    historyTotal: Math.max(num(body.history_total), history.length),
    hasData: sampleCount > 0 && observedSeconds > 0,
  };
}

/**
 * What the reset confirmation says it deletes. The reset removes every stored
 * snapshot of the device, not only the charted page, so the sentence states
 * the full count and how much of it the chart shows.
 */
export function uptimeResetScope(total: number, charted: number): string {
  const all =
    total === 1 ? 'the one stored availability snapshot of this device' : `all ${formatNumber(total)} stored availability snapshots of this device`;
  if (total > charted) return `This deletes ${all} (the newest ${formatNumber(charted)} are charted).`;
  return `This deletes ${all}.`;
}

export type AvailabilityTone = 'ok' | 'warn' | 'crit' | 'muted';

/** The colour of an availability figure. */
export function availabilityTone(percent: number, hasData: boolean): AvailabilityTone {
  if (!hasData) return 'muted';
  if (percent >= 99.9) return 'ok';
  if (percent >= 99) return 'warn';
  return 'crit';
}

/** "99.982%" — three decimals, because the interesting range is the last nines. */
export function formatAvailability(percent: number, hasData: boolean): string {
  if (!hasData) return '—';
  return `${percent.toFixed(3)}%`;
}

/** The stored snapshots as a chart, oldest first. */
export function uptimeHistorySeries(history: UptimeSnapshot[]): {
  timestamps: number[];
  series: ChartSeries[];
} {
  const rows = [...history].sort((a, b) => epoch(a.timestamp) - epoch(b.timestamp));
  return {
    timestamps: rows.map((r) => epoch(r.timestamp)),
    series: [
      {
        label: 'Availability',
        color: 'var(--fwmon-series-1)',
        values: rows.map((r) => r.uptimePercent),
      },
    ],
  };
}

// ---------------------------------------------------------------------------
// Process snapshots — GET /admin/api/devices/:id/process-history
// ---------------------------------------------------------------------------

export interface ProcessInfo {
  name: string;
  pid: number;
  cpu: number;
  mem: number;
  command: string;
}

export interface ProcessSnapshot {
  id: number;
  timestamp: string;
  processes: ProcessInfo[];
}

/** The server's default and largest page of snapshots. */
export const PROCESS_PAGE_SIZE = 100;

export function normaliseProcessHistory(raw: unknown): ProcessSnapshot[] {
  return asArray(asObject(raw).process_stats)
    .map((row) => {
      const r = asObject(row);
      return {
        id: num(r.id),
        timestamp: str(r.timestamp),
        processes: asArray(r.processes)
          .map((p) => {
            const proc = asObject(p);
            return {
              name: str(proc.name),
              pid: num(proc.pid),
              cpu: num(proc.cpu),
              mem: num(proc.mem),
              command: str(proc.command),
            };
          })
          // Busiest first: the snapshot exists to answer "what is eating the CPU".
          .sort((a, b) => b.cpu - a.cpu || b.mem - a.mem || a.pid - b.pid),
      };
    })
    .filter((row) => row.timestamp !== '')
    .sort((a, b) => epoch(b.timestamp) - epoch(a.timestamp));
}

/**
 * The query of one page of snapshots. `before` pages back: the server's `to`
 * is inclusive, so the page starts one millisecond before the oldest
 * snapshot already shown.
 */
export function processHistoryQuery(before: string | null): string {
  const params = new URLSearchParams({ limit: String(PROCESS_PAGE_SIZE) });
  if (before) {
    const t = epoch(before);
    if (t > 0) params.set('to', new Date(t - 1).toISOString());
  }
  return params.toString();
}

// ---------------------------------------------------------------------------
// Interface error counters — GET /admin/api/devices/:id/interface-errors
// ---------------------------------------------------------------------------

export interface InterfaceErrorRow {
  id: number;
  timestamp: string;
  interface: string;
  inErrors: number;
  inDiscards: number;
  outErrors: number;
  outDiscards: number;
  /**
   * The rise of each counter since the same interface's previous sample.
   * null for the oldest sample of an interface on the page (no predecessor)
   * or when a counter went backwards (a reboot or a wrap).
   */
  delta: {
    inErrors: number | null;
    inDiscards: number | null;
    outErrors: number | null;
    outDiscards: number | null;
  };
}

/** The server's largest page of rows. */
export const INTERFACE_ERROR_LIMIT = 500;

const COUNTERS = ['inErrors', 'inDiscards', 'outErrors', 'outDiscards'] as const;

export function normaliseInterfaceErrors(raw: unknown): InterfaceErrorRow[] {
  const rows = asArray(asObject(raw).interface_errors)
    .map((row) => {
      const r = asObject(row);
      return {
        id: num(r.id),
        timestamp: str(r.timestamp),
        interface: str(r.interface),
        inErrors: num(r.in_errors),
        inDiscards: num(r.in_discards),
        outErrors: num(r.out_errors),
        outDiscards: num(r.out_discards),
        delta: { inErrors: null, inDiscards: null, outErrors: null, outDiscards: null },
      } as InterfaceErrorRow;
    })
    .filter((row) => row.timestamp !== '');
  // The counters are cumulative, so what changed is the difference to the
  // same interface's previous sample.
  const ascending = [...rows].sort((a, b) => epoch(a.timestamp) - epoch(b.timestamp) || a.id - b.id);
  const previous = new Map<string, InterfaceErrorRow>();
  for (const row of ascending) {
    const prev = previous.get(row.interface);
    if (prev) {
      for (const key of COUNTERS) {
        const rise = row[key] - prev[key];
        row.delta[key] = rise >= 0 ? rise : null;
      }
    }
    previous.set(row.interface, row);
  }
  return ascending.reverse();
}

/** The query of the interface error rows. */
export function interfaceErrorsQuery(iface: string): string {
  const params = new URLSearchParams({ limit: String(INTERFACE_ERROR_LIMIT) });
  if (iface) params.set('interface', iface);
  return params.toString();
}

/**
 * The interfaces the filter offers: the device's own interfaces and every
 * name the error rows carry (the SSH table can name an interface SNMP does
 * not list), sorted, once each.
 */
export function interfaceErrorNames(rows: InterfaceErrorRow[], deviceInterfaces: string[]): string[] {
  const names = new Set<string>();
  for (const name of deviceInterfaces) if (name) names.add(name);
  for (const row of rows) if (row.interface) names.add(row.interface);
  return [...names].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
}

/** Whether any counter rose since the previous sample. */
export function interfaceErrorsRose(row: InterfaceErrorRow): boolean {
  return COUNTERS.some((key) => (row.delta[key] ?? 0) > 0);
}

// ---------------------------------------------------------------------------
// Security counters over time — GET /admin/api/devices/:id/security-stats
// ---------------------------------------------------------------------------

/** The windows the server allows (it caps `hours` at 720). */
export const SECURITY_HISTORY_WINDOWS = [
  { hours: 24, label: '24h' },
  { hours: 168, label: '7d' },
  { hours: 720, label: '30d' },
] as const;

export interface SecuritySample {
  timestamp: string;
  avDetected: number;
  avBlocked: number;
  ipsDetected: number;
  ipsBlocked: number;
  ipsCritical: number;
  ipsHigh: number;
  webBlocked: number;
}

export function normaliseSecurityHistory(raw: unknown): SecuritySample[] {
  return asArray(asObject(raw).history)
    .map((row) => {
      const r = asObject(row);
      return {
        timestamp: str(r.timestamp),
        avDetected: num(r.av_detected),
        avBlocked: num(r.av_blocked),
        ipsDetected: num(r.ips_detected),
        ipsBlocked: num(r.ips_blocked),
        ipsCritical: num(r.ips_critical),
        ipsHigh: num(r.ips_high),
        webBlocked: num(r.wf_http_blocked) + num(r.wf_https_blocked) + num(r.wf_url_blocked),
      };
    })
    .filter((row) => row.timestamp !== '')
    .sort((a, b) => epoch(a.timestamp) - epoch(b.timestamp));
}

/**
 * The security counters as a chart of what happened BETWEEN samples.
 *
 * The FortiGate counters are cumulative since boot, so a line of the raw
 * values only ever climbs; the rise per sample is what shows an attack.
 */
export function securityHistorySeries(samples: SecuritySample[]): {
  timestamps: number[];
  series: ChartSeries[];
} {
  const column = (key: keyof Omit<SecuritySample, 'timestamp'>) => counterDeltas(samples.map((s) => s[key]));
  return {
    timestamps: samples.map((s) => epoch(s.timestamp)),
    series: [
      { label: 'IPS detected', color: 'var(--fwmon-series-1)', values: column('ipsDetected') },
      { label: 'IPS blocked', color: 'var(--fwmon-series-2)', values: column('ipsBlocked') },
      { label: 'IPS critical', color: 'var(--fwmon-series-6)', values: column('ipsCritical') },
      { label: 'Antivirus detected', color: 'var(--fwmon-series-3)', values: column('avDetected') },
      { label: 'Web filter blocked', color: 'var(--fwmon-series-5)', values: column('webBlocked') },
    ],
  };
}

// ---------------------------------------------------------------------------
// Raw interface samples — GET /admin/api/devices/:id/interfaces/:ifIndex/history
// ---------------------------------------------------------------------------

/** The windows the raw table offers; the server returns at most 500 samples. */
export const INTERFACE_HISTORY_WINDOWS = [
  { hours: 1, label: '1h' },
  { hours: 6, label: '6h' },
  { hours: 24, label: '24h' },
] as const;

export const INTERFACE_HISTORY_LIMIT = 500;

export interface InterfaceSample {
  id: number;
  timestamp: string;
  status: string;
  adminStatus: string;
  inErrors: number;
  outErrors: number;
  inDiscards: number;
  outDiscards: number;
  /** Rises since the previous sample; null for the first, or after a counter reset. */
  delta: {
    inErrors: number | null;
    outErrors: number | null;
    inDiscards: number | null;
    outDiscards: number | null;
  };
  /** The operational status differs from the previous sample's. */
  statusChanged: boolean;
}

/** The raw samples, newest first, with what changed since the one before. */
export function normaliseInterfaceHistory(raw: unknown): InterfaceSample[] {
  const ascending = asArray(raw)
    .map((row) => {
      const r = asObject(row);
      return {
        id: num(r.id),
        timestamp: str(r.timestamp),
        status: str(r.status),
        adminStatus: str(r.admin_status),
        inErrors: num(r.in_errors),
        outErrors: num(r.out_errors),
        inDiscards: num(r.in_discards),
        outDiscards: num(r.out_discards),
        delta: { inErrors: null, outErrors: null, inDiscards: null, outDiscards: null },
        statusChanged: false,
      } as InterfaceSample;
    })
    .filter((row) => row.timestamp !== '')
    .sort((a, b) => epoch(a.timestamp) - epoch(b.timestamp) || a.id - b.id);
  for (let i = 1; i < ascending.length; i += 1) {
    const row = ascending[i]!;
    const prev = ascending[i - 1]!;
    for (const key of COUNTERS) {
      const rise = row[key] - prev[key];
      row.delta[key] = rise >= 0 ? rise : null;
    }
    row.statusChanged = row.status !== prev.status;
  }
  return ascending.reverse();
}

/** Totals over the samples shown: the discards and errors the window saw. */
export function interfaceHistoryTotals(samples: InterfaceSample[]): {
  inDiscards: number;
  outDiscards: number;
  inErrors: number;
  outErrors: number;
  statusChanges: number;
} {
  const total = { inDiscards: 0, outDiscards: 0, inErrors: 0, outErrors: 0, statusChanges: 0 };
  for (const s of samples) {
    total.inDiscards += s.delta.inDiscards ?? 0;
    total.outDiscards += s.delta.outDiscards ?? 0;
    total.inErrors += s.delta.inErrors ?? 0;
    total.outErrors += s.delta.outErrors ?? 0;
    if (s.statusChanged) total.statusChanges += 1;
  }
  return total;
}
