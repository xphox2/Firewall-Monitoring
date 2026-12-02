/**
 * The dashboard summary snapshot.
 *
 * `GET /admin/api/dashboard/summary` is served from a BACKGROUND hub: the
 * server computes the snapshot off the request path and publishes it. Until
 * the first snapshot exists the endpoint answers `{"status":"computing"}` -
 * a truthy object with none of the fields, which every reader would
 * otherwise default to zero.
 *
 * Feeding that sentinel to a renderer does not merely show zeros: it
 * computes "offline = 0" and reports a HEALTHY fleet on every restart until
 * the first snapshot publishes. So the sentinel is branched on here, once,
 * and both the landing page and the header vitals read the result.
 */

/** The sentinel the server sends before the first snapshot exists. */
export const SUMMARY_COMPUTING = 'computing';

/** The snapshot as the server publishes it. Every field is optional: the
 *  computing sentinel carries none of them. */
export interface DashboardSnapshot {
  /** 'computing' until the first snapshot exists. */
  status?: string;
  generated_at?: string;
  /** How old the published snapshot is. */
  age_seconds?: number;
  /** True when a compute block was dropped and the rest was published. */
  partial?: boolean;
  /** The blocks that were dropped. */
  partial_blocks?: string[];
  device_counts?: { total?: number; online?: number; offline?: number };
  devices?: Array<{ id: number; name: string; status: string; last_polled?: string }>;
  probe_count_active?: number;
  probe_count_pending?: number;
  probe_count_stale?: number;
  syslog_24h?: number;
  trap_24h?: number;
}

/**
 * What the console knows about the summary.
 *
 * - `loading`   the first load is in flight; nothing is known yet.
 * - `computing` the server has no snapshot yet and is building one.
 * - `ready`     a real snapshot is on screen.
 * - `stale`     a real snapshot is on screen, but the latest poll FAILED.
 * - `error`     the first load failed and there is nothing on screen.
 */
export type SummaryStatus = 'loading' | 'computing' | 'ready' | 'stale' | 'error';

/** True when the payload is the computing sentinel rather than a snapshot. */
export function isComputingSnapshot(summary: unknown): boolean {
  if (!summary || typeof summary !== 'object') return false;
  return (summary as { status?: unknown }).status === SUMMARY_COMPUTING;
}

/**
 * True when the payload carries a real snapshot.
 *
 * A snapshot always has `device_counts`; the sentinel does not. This is the
 * test that decides whether a number may be shown at all.
 */
export function hasSnapshot(summary: unknown): boolean {
  if (!summary || typeof summary !== 'object') return false;
  if (isComputingSnapshot(summary)) return false;
  const counts = (summary as { device_counts?: unknown }).device_counts;
  return !!counts && typeof counts === 'object';
}

/**
 * The state of the summary for the UI.
 *
 * `hasData` is whether a previous successful load left something on
 * screen: a later poll that fails keeps that data and marks it stale,
 * while a failed FIRST load is an error.
 */
export function resolveSummaryStatus(input: {
  isLoading: boolean;
  isError: boolean;
  data: unknown;
}): SummaryStatus {
  const { isLoading, isError, data } = input;
  const computing = isComputingSnapshot(data);
  const real = hasSnapshot(data);

  // Nothing at all yet: the first load is in flight.
  if (isLoading && !real) return 'loading';
  // The server answered "computing". That is still the truth even if a
  // LATER poll failed - the snapshot simply has not been published yet.
  if (computing) return 'computing';
  // A failed poll with a real snapshot on screen: keep the data, mark it
  // stale. A failed poll with NO snapshot: there is nothing to show.
  if (isError) return real ? 'stale' : 'error';
  if (real) return 'ready';
  // No error and no snapshot. `undefined` is a query that has not answered
  // yet (a paused first fetch reports isLoading=false). Anything else is a
  // 200 without a snapshot - the server answers `null` when it has no
  // snapshot hub - and that is not a healthy fleet either.
  return data === undefined ? 'loading' : 'error';
}

/**
 * How often to poll the summary.
 *
 * The first snapshot lands seconds after a restart, so the sentinel is
 * re-polled quickly; a real snapshot keeps the normal cadence.
 */
export function summaryRefetchInterval(data: unknown): number {
  return isComputingSnapshot(data) ? 5_000 : 30_000;
}

/** The counts the console shows. Null when there is no snapshot to read. */
export interface SummaryVitals {
  online: number;
  total: number;
  offline: number;
  probesActive: number;
  probesPending: number;
  probesStale: number;
  syslog24h: number;
  traps24h: number;
}

/**
 * The vitals out of the snapshot, or null when there is no snapshot.
 *
 * Null is the honest answer for the computing sentinel: the numbers are not
 * zero, they are unknown.
 */
export function summaryVitals(summary: unknown): SummaryVitals | null {
  if (!hasSnapshot(summary)) return null;
  const s = summary as DashboardSnapshot;
  const counts = s.device_counts ?? {};
  return {
    online: counts.online ?? 0,
    total: counts.total ?? 0,
    offline: counts.offline ?? 0,
    probesActive: s.probe_count_active ?? 0,
    probesPending: s.probe_count_pending ?? 0,
    probesStale: s.probe_count_stale ?? 0,
    syslog24h: s.syslog_24h ?? 0,
    traps24h: s.trap_24h ?? 0,
  };
}

/**
 * The fleet caption under the online count.
 *
 * Only a real snapshot may claim the fleet is healthy: the computing
 * sentinel would otherwise print "All monitored firewalls reachable" on
 * every restart.
 */
export function fleetCaption(vitals: SummaryVitals | null): string | null {
  if (!vitals) return null;
  if (vitals.offline > 0) return `${vitals.offline} offline`;
  if (vitals.total === 0) return 'No firewalls monitored';
  return 'All monitored firewalls reachable';
}
