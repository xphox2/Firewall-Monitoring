/**
 * The system-health composite (`GET /admin/api/dashboard/health`).
 *
 * Like the summary, it is served from a background snapshot: the endpoint
 * answers `{"status":"computing"}` until the first one is published, and a
 * snapshot can be PARTIAL (a compute block was dropped and reads as zero).
 * Every reader here treats a missing block as "unknown", never as a healthy
 * zero.
 *
 * The module ids are the classic console's, so a layout an operator saved
 * there (`/admin/api/me/dashboard`, stored per user) keeps working.
 */

export type HealthSeverity = 'ok' | 'warn' | 'crit';

export interface HealthProbe {
  name?: string;
  status?: string;
  approval_status?: string;
  last_seen?: string;
  site?: string;
}

export interface HealthDeviceRef {
  id: number;
  name: string;
  status?: string;
  last_polled?: string;
}

export interface HealthNoisyDevice {
  device_id: number;
  name: string;
  alerts?: number;
  syslog?: number;
  total?: number;
}

export interface HealthService {
  name: string;
  status: string;
}

export interface DashboardHealth {
  status?: string;
  generated_at?: string;
  age_seconds?: number;
  partial?: boolean;
  partial_blocks?: string[] | null;
  platform?: {
    version?: string;
    uptime_seconds?: number;
    runtime?: { goroutines?: number; heap_alloc_mb?: number; heap_sys_mb?: number };
    /** Non-admins receive `reachable` only. */
    db?: {
      reachable?: boolean;
      size_bytes?: number;
      pool?: {
        open?: number;
        in_use?: number;
        idle?: number;
        max_open?: number;
        wait_count?: number;
      };
    };
    host?: {
      cpu_percent?: number;
      mem_percent?: number;
      disk_percent?: number;
      /** Admin-only. */
      data_disk_percent?: number;
      load1?: number;
    };
  };
  fleet?: { total?: number; online?: number; offline?: number };
  ingestion?: {
    syslog?: number;
    traps?: number;
    flows?: number;
    pings?: number;
    syslog_last_hour?: number;
    traps_last_hour?: number;
    flows_last_hour?: number;
    pings_last_hour?: number;
    approx?: boolean;
    freshness_seconds?: number;
  };
  collectors?: {
    online?: number;
    offline?: number;
    pending?: number;
    probes?: HealthProbe[] | null;
  };
  alerts?: {
    open_total?: number;
    open_by_severity?: Record<string, number> | null;
    trend?: { alerts_over_time?: Array<{ count?: number } | number> | null } | null;
  };
  data_quality?: {
    stale?: HealthDeviceRef[] | null;
    noisy?: HealthNoisyDevice[] | null;
  };
  services?: HealthService[] | null;
  threat_feeds?: { enabled?: boolean; indicator_count?: number; active_sources?: number };
}

/** True when the payload is a real snapshot (it always carries `fleet`). */
export function hasHealthSnapshot(payload: unknown): payload is DashboardHealth {
  if (!payload || typeof payload !== 'object') return false;
  const p = payload as DashboardHealth;
  if (p.status === 'computing') return false;
  return !!p.fleet && typeof p.fleet === 'object';
}

/** 60 % warns, 80 % is critical - the classic console's thresholds. */
export function percentSeverity(percent: number | null | undefined): HealthSeverity | null {
  if (percent === null || percent === undefined || !Number.isFinite(percent)) return null;
  if (percent >= 80) return 'crit';
  if (percent >= 60) return 'warn';
  return 'ok';
}

function worst(...sevs: Array<HealthSeverity | null>): HealthSeverity {
  if (sevs.includes('crit')) return 'crit';
  if (sevs.includes('warn')) return 'warn';
  return 'ok';
}

/** Last successful poll older than this means polling may have stopped. */
export const POLL_STALE_SECONDS = 1800;
/** A snapshot older than this is labelled, so it is not read as current. */
export const SNAPSHOT_STALE_SECONDS = 120;

/** Pool in-use / max, with the 80 % saturation warning. */
export function poolSaturation(pool: { in_use?: number; max_open?: number; open?: number } | undefined): {
  text: string;
  severity: HealthSeverity | null;
} {
  if (!pool || pool.in_use === undefined || pool.in_use === null) {
    return { text: 'n/a', severity: null };
  }
  const max = pool.max_open || pool.open || 0;
  const saturated = !!pool.max_open && pool.in_use / pool.max_open >= 0.8;
  return { text: `${pool.in_use} / ${max}`, severity: saturated ? 'warn' : null };
}

/** How a service status reads: down is critical, idle and off are warnings. */
export function serviceSeverity(status: string | undefined): HealthSeverity {
  if (status === 'down') return 'crit';
  if (status === 'idle' || status === 'off') return 'warn';
  return 'ok';
}

/** A probe row's dot: online is ok, awaiting approval warns, anything else is down. */
export function probeSeverity(probe: HealthProbe): HealthSeverity {
  if (probe.status === 'online') return 'ok';
  if (probe.approval_status === 'pending') return 'warn';
  return 'crit';
}

export const HEALTH_MODULE_IDS = [
  'platform',
  'resources',
  'database',
  'ingestion',
  'collectors',
  'fleet',
  'alerts',
  'dataquality',
  'services',
] as const;

export type HealthModuleId = (typeof HEALTH_MODULE_IDS)[number];

export const HEALTH_MODULE_TITLES: Record<HealthModuleId, string> = {
  platform: 'Platform',
  resources: 'Resource trend',
  database: 'Database',
  ingestion: 'Ingestion rates',
  collectors: 'Collector health',
  fleet: 'Fleet summary',
  alerts: 'Alerts summary',
  dataquality: 'Data quality',
  services: 'Services & feeds',
};

/** The roll-up dot of one module. */
export function moduleSeverity(id: HealthModuleId, d: DashboardHealth): HealthSeverity {
  switch (id) {
    case 'platform':
    case 'resources': {
      const host = d.platform?.host ?? {};
      return worst(
        percentSeverity(host.cpu_percent),
        percentSeverity(host.mem_percent),
        percentSeverity(host.disk_percent),
        percentSeverity(host.data_disk_percent),
      );
    }
    case 'database': {
      const db = d.platform?.db;
      if (!db?.reachable) return 'crit';
      return poolSaturation(db.pool).severity ?? 'ok';
    }
    case 'ingestion': {
      const f = d.ingestion?.freshness_seconds;
      return f !== undefined && f !== null && f > POLL_STALE_SECONDS ? 'warn' : 'ok';
    }
    case 'collectors': {
      const c = d.collectors ?? {};
      if ((c.offline ?? 0) > 0) return 'crit';
      if ((c.pending ?? 0) > 0) return 'warn';
      return 'ok';
    }
    case 'fleet':
      return (d.fleet?.offline ?? 0) > 0 ? 'crit' : 'ok';
    case 'alerts': {
      const s = d.alerts?.open_by_severity ?? {};
      if ((s.critical ?? 0) > 0 || (s.emergency ?? 0) > 0) return 'crit';
      if ((s.warning ?? 0) > 0 || (s.error ?? 0) > 0) return 'warn';
      return 'ok';
    }
    case 'dataquality':
      return (d.data_quality?.stale ?? []).length > 0 ? 'warn' : 'ok';
    case 'services':
      return (d.services ?? []).some((s) => s.status === 'down') ? 'crit' : 'ok';
  }
}

/** `3d 4h`, `5h 12m`, `7m`. */
export function formatUptime(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return 'n/a';
  let sec = Math.max(0, Math.floor(seconds));
  const d = Math.floor(sec / 86400);
  sec -= d * 86400;
  const h = Math.floor(sec / 3600);
  sec -= h * 3600;
  const m = Math.floor(sec / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

/** `45s ago`, `12m ago`, `3h ago`, `2d ago`; `n/a` when unknown. */
export function formatAgeSeconds(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return 'n/a';
  if (seconds < 90) return `${Math.max(0, Math.round(seconds))}s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

/** The alert trend as plain numbers (the server sends `{count}` buckets). */
export function trendCounts(
  series: Array<{ count?: number } | number> | null | undefined,
): number[] {
  return (series ?? []).map((p) => (typeof p === 'number' ? p : (p?.count ?? 0)));
}

/** SVG polyline points for a sparkline in a `width` x `height` box. */
export function sparklinePoints(values: number[], width = 100, height = 28): string {
  if (values.length < 2) return '';
  const max = Math.max(...values) || 1;
  const step = width / (values.length - 1);
  return values
    .map((v, i) => `${(i * step).toFixed(1)},${(height - (v / max) * (height - 3) - 1).toFixed(1)}`)
    .join(' ');
}

// ---- per-user layout -------------------------------------------------------

export interface HealthLayoutEntry {
  id: HealthModuleId;
  visible: boolean;
}

export const DEFAULT_HEALTH_LAYOUT: HealthLayoutEntry[] = HEALTH_MODULE_IDS.map((id) => ({
  id,
  visible: true,
}));

/**
 * A saved layout made safe: unknown and duplicate ids are dropped, and a
 * module that shipped after the layout was saved is appended, visible.
 */
export function reconcileHealthLayout(saved: unknown): HealthLayoutEntry[] {
  const out: HealthLayoutEntry[] = [];
  const seen = new Set<string>();
  if (Array.isArray(saved)) {
    for (const entry of saved) {
      if (!entry || typeof entry !== 'object') continue;
      const id = (entry as { id?: unknown }).id;
      if (typeof id !== 'string' || seen.has(id)) continue;
      if (!(HEALTH_MODULE_IDS as readonly string[]).includes(id)) continue;
      seen.add(id);
      out.push({
        id: id as HealthModuleId,
        visible: (entry as { visible?: unknown }).visible !== false,
      });
    }
  }
  for (const id of HEALTH_MODULE_IDS) {
    if (!seen.has(id)) out.push({ id, visible: true });
  }
  return out;
}

/**
 * The layout out of `GET /admin/api/me/dashboard`.
 *
 * The payload is `{ prefs: "<json string>" }`; the string holds
 * `{ modules: [{id, visible}] }`. Anything unreadable is the default.
 */
export function parseHealthLayout(payload: unknown): HealthLayoutEntry[] {
  const prefs =
    payload && typeof payload === 'object' ? (payload as { prefs?: unknown }).prefs : undefined;
  if (typeof prefs !== 'string' || prefs.trim() === '') return reconcileHealthLayout(null);
  try {
    const parsed = JSON.parse(prefs) as { modules?: unknown };
    return reconcileHealthLayout(parsed?.modules);
  } catch {
    return reconcileHealthLayout(null);
  }
}

/** The `prefs` string `PUT /admin/api/me/dashboard` stores. */
export function serializeHealthLayout(layout: HealthLayoutEntry[]): string {
  return JSON.stringify({ modules: layout.map((e) => ({ id: e.id, visible: e.visible })) });
}

/** Moves one module up (-1) or down (+1); out-of-range moves are no-ops. */
export function moveHealthModule(
  layout: HealthLayoutEntry[],
  id: HealthModuleId,
  delta: -1 | 1,
): HealthLayoutEntry[] {
  const from = layout.findIndex((e) => e.id === id);
  const to = from + delta;
  if (from < 0 || to < 0 || to >= layout.length) return layout;
  const next = [...layout];
  const [moved] = next.splice(from, 1);
  next.splice(to, 0, moved!);
  return next;
}

/** Moves `id` to where `beforeId` is (drag and drop). */
export function reorderHealthModule(
  layout: HealthLayoutEntry[],
  id: HealthModuleId,
  beforeId: HealthModuleId,
): HealthLayoutEntry[] {
  if (id === beforeId) return layout;
  const from = layout.findIndex((e) => e.id === id);
  const to = layout.findIndex((e) => e.id === beforeId);
  if (from < 0 || to < 0) return layout;
  const next = [...layout];
  const [moved] = next.splice(from, 1);
  next.splice(to, 0, moved!);
  return next;
}

export function sameHealthLayout(a: HealthLayoutEntry[], b: HealthLayoutEntry[]): boolean {
  return (
    a.length === b.length && a.every((e, i) => e.id === b[i]!.id && e.visible === b[i]!.visible)
  );
}

// ---- load state ------------------------------------------------------------

/**
 * - `loading`   nothing has answered yet.
 * - `computing` the server has not published a first snapshot.
 * - `ready`     a snapshot is on screen and the last poll succeeded.
 * - `stale`     a snapshot is on screen but the last poll failed.
 * - `error`     nothing is on screen and the load failed.
 */
export type HealthStatus = 'loading' | 'computing' | 'ready' | 'stale' | 'error';

/**
 * The state of the health panel.
 *
 * `shown` is the last REAL snapshot (kept across a later sentinel or a
 * failed poll, so a hiccup never blanks the page); `latest` is what the
 * most recent request answered.
 */
export function resolveHealthStatus(input: {
  shown: DashboardHealth | null;
  latest: unknown;
  isError: boolean;
}): HealthStatus {
  const { shown, latest, isError } = input;
  if (shown) return isError ? 'stale' : 'ready';
  if (isError) return 'error';
  if (latest === undefined) return 'loading';
  if (latest && typeof latest === 'object' && (latest as { status?: unknown }).status === 'computing') {
    return 'computing';
  }
  // A 200 that is neither a snapshot nor the sentinel (the server answers
  // `null` when it has no snapshot hub) is not a healthy system.
  return 'error';
}

/** Faster while the first snapshot is being computed. */
export function healthRefetchInterval(latest: unknown): number {
  return latest && typeof latest === 'object' && (latest as { status?: unknown }).status === 'computing'
    ? 5_000
    : 30_000;
}
