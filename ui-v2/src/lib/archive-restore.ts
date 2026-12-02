/**
 * Restores of archived raw logs to staging tables.
 *
 * Wire shapes (internal/api/handlers/handlers_archive_restore.go):
 *
 *   - GET    /admin/api/archive/restores            → the 50 newest jobs
 *     (`models.ArchiveRestoreJob` plus `staging_bytes`, -1 = unknown);
 *   - POST   /admin/api/archive/restores            → queue one. The request
 *     is planned (validated, sized against the free disk) BEFORE the
 *     re-authentication, so a refusal for disk answers 409 with an
 *     `estimate` whatever the password was;
 *   - POST   /admin/api/archive/restores/:id/cancel → no body;
 *   - POST   /admin/api/archive/restores/:id/resume → `{ password, totp_code }`;
 *   - DELETE /admin/api/archive/restores/:id        → `{ password, totp_code }`.
 *
 * The limits mirror internal/database/archive_restore.go.
 */

export interface ArchiveRestoreJob {
  id: number;
  requested_by?: string;
  stream: string;
  source_table?: string;
  /** The message-time UTC days restored, YYYY-MM-DD, inclusive. */
  from_day: string;
  to_day: string;
  device_id?: number | null;
  from_bucket?: boolean;
  renormalize?: boolean;
  replace?: boolean;
  rate_rows_per_sec?: number;
  force?: boolean;
  staging_table?: string;
  /** pending · running · cancelling · loaded · done · failed · cancelled · dropped */
  status: string;
  objects_total: number;
  objects_done: number;
  rows_estimate?: number;
  rows_scanned?: number;
  rows_loaded: number;
  bytes_downloaded?: number;
  backfill_job_id?: number | null;
  expires_at?: string;
  note?: string;
  error?: string;
  started_at?: string | null;
  finished_at?: string | null;
  dropped_at?: string | null;
  created_at: string;
  /** The staging table's size; -1 when it is unknown or dropped. */
  staging_bytes?: number;
}

/** The disk estimate of a restore (database.ArchiveRestoreEstimate). */
export interface ArchiveRestoreEstimate {
  rows: number;
  bytes: number;
  normalized_bytes: number;
  free_bytes: number;
  free_known: boolean;
  enough: boolean;
}

export const RESTORE_STREAMS: Array<{ id: string; label: string }> = [
  { id: 'syslog', label: 'Syslog' },
  { id: 'sflow', label: 'sFlow samples' },
  { id: 'netflow', label: 'NetFlow' },
  { id: 'sflow-counters', label: 'sFlow counters' },
];

export const RESTORE_MAX_DAYS = 31;
export const RESTORE_DEFAULT_RATE = 5000;
export const RESTORE_MIN_RATE = 100;
export const RESTORE_MAX_RATE = 100000;
export const RESTORE_DEFAULT_TTL_DAYS = 7;
export const RESTORE_MAX_TTL_DAYS = 90;

/** The restore form's state. Numbers are kept as typed text. */
export interface RestoreDraft {
  stream: string;
  from: string;
  to: string;
  /** '' = every device. */
  deviceId: string;
  renormalize: boolean;
  replace: boolean;
  fromBucket: boolean;
  force: boolean;
  /** '' = the server default. */
  rate: string;
  /** '' = the server default. */
  ttlDays: string;
}

export function emptyRestoreDraft(): RestoreDraft {
  return {
    stream: 'syslog',
    from: '',
    to: '',
    deviceId: '',
    renormalize: false,
    replace: false,
    fromBucket: false,
    force: false,
    rate: '',
    ttlDays: '',
  };
}

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

function dayMs(day: string): number {
  if (!DAY_RE.test(day)) return NaN;
  const ms = Date.parse(`${day}T00:00:00Z`);
  if (Number.isNaN(ms)) return NaN;
  // Date.parse rolls 2026-02-31 over to March; the server refuses it.
  return new Date(ms).toISOString().slice(0, 10) === day ? ms : NaN;
}

function wholeNumber(text: string): number {
  return /^\d+$/.test(text.trim()) ? Number(text.trim()) : NaN;
}

/**
 * Why the draft cannot be sent, or null.
 *
 * The same rules as the server's `ArchiveRestoreRequest.validate`, so the
 * operator learns of a mistake before typing a password.
 */
export function restoreDraftError(draft: RestoreDraft): string | null {
  if (!RESTORE_STREAMS.some((s) => s.id === draft.stream)) return 'Choose a stream.';
  if (!draft.from || !draft.to) return 'Choose the first and the last day.';
  const from = dayMs(draft.from);
  const to = dayMs(draft.to);
  if (Number.isNaN(from) || Number.isNaN(to)) return 'The days must be real dates (YYYY-MM-DD).';
  if (to < from) return 'The last day is before the first day.';
  if ((to - from) / 86_400_000 >= RESTORE_MAX_DAYS) {
    return `At most ${RESTORE_MAX_DAYS} days per restore.`;
  }
  if (draft.renormalize && draft.stream !== 'syslog') {
    return 'Only syslog can be re-normalized.';
  }
  if (draft.replace && !draft.renormalize) return 'Replace goes with re-normalize.';
  if (draft.deviceId !== '') {
    const id = wholeNumber(draft.deviceId);
    if (!Number.isFinite(id) || id <= 0) return 'Choose a device, or every device.';
  }
  if (draft.rate.trim() !== '') {
    const rate = wholeNumber(draft.rate);
    if (!Number.isFinite(rate) || rate < RESTORE_MIN_RATE || rate > RESTORE_MAX_RATE) {
      return `The rate must be ${RESTORE_MIN_RATE}–${RESTORE_MAX_RATE} rows/s.`;
    }
  }
  if (draft.ttlDays.trim() !== '') {
    const ttl = wholeNumber(draft.ttlDays);
    if (!Number.isFinite(ttl) || ttl < 1 || ttl > RESTORE_MAX_TTL_DAYS) {
      return `Keep the staged rows for 1–${RESTORE_MAX_TTL_DAYS} days.`;
    }
  }
  return null;
}

export interface RestoreRequestBody {
  stream: string;
  from: string;
  to: string;
  device_id?: number;
  renormalize: boolean;
  replace: boolean;
  from_bucket: boolean;
  force: boolean;
  rate_rows_per_sec?: number;
  ttl_days?: number;
  password: string;
  totp_code?: string;
}

/** The POST body, in the handler's field names. */
export function restoreRequestBody(
  draft: RestoreDraft,
  creds: { password: string; totp_code?: string },
): RestoreRequestBody {
  const body: RestoreRequestBody = {
    stream: draft.stream,
    from: draft.from,
    to: draft.to,
    renormalize: draft.renormalize,
    // Replace without re-normalize is refused; a stale tick must not ride along.
    replace: draft.renormalize && draft.replace,
    from_bucket: draft.fromBucket,
    force: draft.force,
    password: creds.password,
  };
  if (draft.deviceId !== '') body.device_id = Number(draft.deviceId);
  if (draft.rate.trim() !== '') body.rate_rows_per_sec = Number(draft.rate.trim());
  if (draft.ttlDays.trim() !== '') body.ttl_days = Number(draft.ttlDays.trim());
  if (creds.totp_code) body.totp_code = creds.totp_code;
  return body;
}

/** The estimate a refused (or accepted) start carries, if any. */
export function estimateFromPayload(payload: unknown): ArchiveRestoreEstimate | null {
  if (typeof payload !== 'object' || payload === null) return null;
  const estimate = (payload as { estimate?: unknown }).estimate;
  if (typeof estimate !== 'object' || estimate === null) return null;
  const e = estimate as Partial<ArchiveRestoreEstimate>;
  if (typeof e.rows !== 'number' || typeof e.bytes !== 'number') return null;
  return {
    rows: e.rows,
    bytes: e.bytes,
    normalized_bytes: typeof e.normalized_bytes === 'number' ? e.normalized_bytes : 0,
    free_bytes: typeof e.free_bytes === 'number' ? e.free_bytes : 0,
    free_known: e.free_known === true,
    enough: e.enough === true,
  };
}

/** What the server would accept for a job in this status. */
export interface RestoreActions {
  /** pending, loaded, running (CancelArchiveRestoreJob refuses the rest). */
  cancel: boolean;
  /** failed, cancelled. */
  resume: boolean;
  /** done, failed, cancelled, loaded. */
  drop: boolean;
}

export function restoreActions(status: string): RestoreActions {
  return {
    cancel: status === 'pending' || status === 'loaded' || status === 'running',
    resume: status === 'failed' || status === 'cancelled',
    drop:
      status === 'done' || status === 'failed' || status === 'cancelled' || status === 'loaded',
  };
}

export type RestoreTone = 'ok' | 'warn' | 'crit' | 'accent' | 'mute';

export function restoreStatusTone(status: string): RestoreTone {
  switch (status) {
    case 'done':
      return 'ok';
    case 'loaded':
    case 'running':
    case 'pending':
      return 'accent';
    case 'cancelling':
    case 'cancelled':
      return 'warn';
    case 'failed':
      return 'crit';
    default:
      return 'mute';
  }
}

/** True while the worker may still change the job: the list keeps polling. */
export function restoreIsActive(status: string): boolean {
  return (
    status === 'pending' || status === 'running' || status === 'cancelling' || status === 'loaded'
  );
}

/** The share of the objects read, 0–100, or null when nothing is selected yet. */
export function restoreProgressPercent(
  job: Pick<ArchiveRestoreJob, 'objects_done' | 'objects_total'>,
): number | null {
  const total = Number(job.objects_total);
  if (!Number.isFinite(total) || total <= 0) return null;
  const done = Math.max(0, Math.min(total, Number(job.objects_done) || 0));
  return Math.round((done / total) * 100);
}

/** The list from either answer shape (an array, or `{ restores }`), null-safe. */
export function restoreJobList(payload: unknown): ArchiveRestoreJob[] {
  if (Array.isArray(payload)) return payload as ArchiveRestoreJob[];
  if (typeof payload === 'object' && payload !== null) {
    const restores = (payload as { restores?: unknown }).restores;
    if (Array.isArray(restores)) return restores as ArchiveRestoreJob[];
  }
  return [];
}
