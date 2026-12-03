import { ApiError } from './api';

/** The fields of a purge job the list and the device page read. */
export interface PurgeJobLike {
  id: number;
  device_id: number;
  device_name?: string;
  status: string;
  rows_deleted?: number;
  tables_done?: number;
  tables_total?: number;
  error?: string;
}

/** A job the worker still owns: queued, running, or told to stop and not stopped yet. */
export function purgeJobActive(status: string | null | undefined): boolean {
  return status === 'pending' || status === 'running' || status === 'cancelling';
}

/**
 * The one job per device the device list shows.
 *
 * `GET /admin/api/purge-jobs` lists every active job plus the most recent
 * finished ones, so a device can appear more than once (a cancelled job and
 * the one that resumed it). The active job wins; otherwise the newest.
 */
export function latestPurgeJobs<J extends PurgeJobLike>(jobs: readonly J[] | null | undefined): Map<number, J> {
  const byDevice = new Map<number, J>();
  // The list may be JSON null (an empty table); anything else that is not a
  // list is not trusted either.
  for (const job of Array.isArray(jobs) ? jobs : []) {
    const current = byDevice.get(job.device_id);
    if (!current) {
      byDevice.set(job.device_id, job);
      continue;
    }
    const jobActive = purgeJobActive(job.status);
    const currentActive = purgeJobActive(current.status);
    if ((jobActive && !currentActive) || (jobActive === currentActive && job.id > current.id)) {
      byDevice.set(job.device_id, job);
    }
  }
  return byDevice;
}

/** "1,234 rows · 3/12 tables" — how far a purge got. */
export function purgeProgressText(job: PurgeJobLike): string {
  const rows = (job.rows_deleted ?? 0).toLocaleString('en-US');
  return `${rows} row${job.rows_deleted === 1 ? '' : 's'} · ${job.tables_done ?? 0}/${job.tables_total ?? 0} tables`;
}

export interface PurgeBadge {
  label: string;
  tone: 'crit' | 'muted';
  title: string;
}

/**
 * The badge a retired device's row carries for its purge job: PURGING with
 * the live row count, PURGE FAILED, PURGE CANCELLED (each with what it did in
 * the tooltip), or none. A finished job has no badge: its device is gone.
 */
export function purgeBadge(job: PurgeJobLike | null | undefined): PurgeBadge | null {
  if (!job) return null;
  const progress = purgeProgressText(job);
  if (purgeJobActive(job.status)) {
    return {
      label: `${job.status === 'cancelling' ? 'Cancelling purge' : 'Purging'} · ${(job.rows_deleted ?? 0).toLocaleString('en-US')} rows`,
      tone: 'crit',
      title: `Purge in progress — ${progress}`,
    };
  }
  const why = job.error ? `: ${job.error}` : '';
  if (job.status === 'failed') {
    return {
      label: 'Purge failed',
      tone: 'crit',
      title: `Purge failed after ${progress}${why}. Delete permanently again to resume.`,
    };
  }
  if (job.status === 'cancelled') {
    return {
      label: 'Purge cancelled',
      tone: 'muted',
      title: `Purge cancelled after ${progress}${why}. Rows already removed are gone; delete permanently again to resume.`,
    };
  }
  return null;
}

/**
 * The jobs that finished since the previous poll: seen active before, done
 * now. Only those are announced, so opening the list does not toast every
 * purge of the last weeks.
 */
export function newlyFinishedPurges<J extends PurgeJobLike>(
  previous: ReadonlyMap<number, PurgeJobLike> | null,
  next: ReadonlyMap<number, J>,
): J[] {
  if (!previous) return [];
  const finished: J[] = [];
  for (const [deviceId, job] of next) {
    const before = previous.get(deviceId);
    if (job.status === 'done' && before && before.id === job.id && before.status !== 'done') {
      finished.push(job);
    }
  }
  return finished;
}

/**
 * The job id a purge request was refused for because the device already has
 * one queued or running (the server's 409 carries `job_id`), or null for any
 * other failure.
 */
export function existingPurgeJobId(err: unknown): number | null {
  if (!(err instanceof ApiError) || err.status !== 409) return null;
  const details = err.details as { job_id?: unknown } | null | undefined;
  const id = Number(details?.job_id);
  return Number.isFinite(id) && id > 0 ? id : null;
}
