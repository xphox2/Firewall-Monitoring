/**
 * The raw archive's status, as the server reports it.
 *
 * The wire shapes here come from the Go types, not from the V1 console:
 *
 *   - `internal/archive/status/status.go` — Status, ConfigView, WorkerView,
 *     TableView, StreamView, MonthView, ChunkView, ParkedChunk;
 *   - `internal/archive/status/health.go` — Health, Issue, IssueFix,
 *     StreamHealth.
 *
 * The V2 console read the wrong arrays before (the top-level `streams`, which
 * is `StreamView` and carries no state, and a `findings` key the server never
 * sends), so every helper that turns a server list into a row lives here,
 * where it can be tested against the real shapes.
 *
 * Every list the server may answer with a Go nil slice is defaulted to `[]`
 * at the boundary, so no caller ever calls `.map` on `undefined`.
 */

export type ArchiveVerdict =
  | 'healthy'
  | 'warning'
  | 'error'
  | 'disabled'
  | 'not_configured';

export type ArchiveSeverity = 'error' | 'warning' | 'info';

/** The control the status card offers with an issue. */
export interface ArchiveIssueFix {
  /** test | settings | reengage | needs_attention | retrying | months. */
  kind: string;
  label: string;
  /** The setting key (settings) or the gate stream (reengage). */
  target?: string;
}

export interface ArchiveIssue {
  code: string;
  severity: ArchiveSeverity;
  title: string;
  /** What it is, in plain words. */
  meaning?: string;
  /** What is at stake while it lasts. */
  risk?: string;
  /** What to do about it. */
  action?: string;
  /** When it began. */
  since?: string;
  /** The table it concerns ("" = the whole archive). */
  table?: string;
  /** The stream it concerns ("" = the whole archive). */
  stream?: string;
  /** The underlying error or figures. */
  detail?: string;
  fix?: ArchiveIssueFix;
}

export interface ArchiveStreamHealth {
  stream: string;
  table: string;
  enabled: boolean;
  /** ok | catching_up | warning | error | stalled | idle | pending | off. */
  state: string;
  /** The state's text, from the server. */
  label?: string;
  verified_through?: string;
  lag_seconds?: number;
  last_verified_at?: string;
  backlog_chunks?: number;
  backlog_rows?: number;
  eta_seconds?: number;
  archived_rows?: number;
  archived_bytes?: number;
  compression_ratio?: number;
}

export interface ArchiveBacklog {
  chunks: number;
  verified: number;
  remaining: number;
  oldest_remaining?: string;
  remaining_rows: number;
  rate_rows_per_sec?: number;
  eta_seconds?: number;
  /** caught_up | current | catching_up. */
  state: string;
}

export interface ArchiveUnsettled {
  reason: string;
  since?: string;
  for_seconds?: number;
  detail?: string;
  until?: string;
  left_seconds?: number;
}

export interface ArchiveTableView {
  table: string;
  gate_stream?: string;
  streams?: string[];
  enabled: boolean;
  has_chunks: boolean;
  verified_through_id?: number;
  verified_through_end?: string;
  lag_seconds?: number;
  chunks?: Record<string, number>;
  last_verified_at?: string;
  last_mark_at?: string;
  unsettled?: ArchiveUnsettled;
  backlog?: ArchiveBacklog;
  retention?: { window?: string; cutoff?: string; held_seconds?: number };
  due_at?: string;
  overdue_seconds?: number;
}

export interface ArchiveMonthView {
  month: string;
  /** open | sealing | sealed | seal_failed. */
  status: string;
  due: boolean;
  partial: boolean;
  partial_note?: string;
  degraded?: Array<{ kind: string; from: string; to?: string }>;
  chunk_count?: number;
  row_count?: number;
  object_bytes?: number;
  archived_rows?: number;
  archived_object_bytes?: number;
  sealed_at?: string;
  error?: string;
}

export interface ArchiveStreamView {
  stream: string;
  table: string;
  enabled: boolean;
  lag_seconds?: number;
  oldest_unsealed?: string;
  unsealed_days?: number;
  last_sealed_at?: string;
  months?: ArchiveMonthView[];
  archived_rows?: number;
  archived_object_bytes?: number;
  next_seal?: { month: string; due_at: string; due: boolean };
  recent_chunks?: number;
  recent_rows?: number;
  recent_raw_bytes?: number;
  recent_object_bytes?: number;
}

export interface ArchiveActivity {
  table?: string;
  chunk_id?: number;
  seq?: number;
  period_start?: string;
  period_end?: string;
  /** start | export | upload | verify | count | manifest. */
  stage?: string;
  started_at?: string;
  stage_started_at?: string;
  rows_done?: number;
  id_span?: number;
  bytes_done?: number;
  bytes_total?: number;
  objects_done?: number;
  objects_total?: number;
  fraction?: number;
  elapsed_seconds?: number;
  stage_elapsed_seconds?: number;
}

export interface ArchiveStaging {
  dir?: string;
  free_bytes?: number;
  min_free_bytes?: number;
  error?: string;
}

export interface ArchiveStageFailure {
  stage: string;
  at: string;
  since?: string;
  error?: string;
  count?: number;
}

export interface ArchiveWorkerView {
  seen_at?: string;
  age_seconds?: number;
  stale?: boolean;
  runner?: string;
  preflight_ok?: boolean;
  staging?: ArchiveStaging;
  stages?: ArchiveStageFailure[];
  last_pass_at?: string;
  next_pass_at?: string;
  pass_running?: boolean;
  activity?: ArchiveActivity;
  preflight_issue?: string;
  failing?: Array<{
    stage: string;
    subject?: string;
    since?: string;
    at?: string;
    error?: string;
    count?: number;
  }>;
  no_chunk_since?: Record<string, string>;
}

export interface ArchiveChunkView {
  id: number;
  table: string;
  seq: number;
  period_start: string;
  period_end: string;
  month?: string;
  status: string;
  rows?: number;
  objects?: number;
  object_bytes?: number;
  raw_bytes?: number;
  attempts?: number;
  started_at?: string;
  verified_at?: string;
  duration_seconds?: number;
  error?: string;
  retry_at?: string;
}

export interface ArchiveParkedChunk {
  id: number;
  table: string;
  seq: number;
  id_lo?: number;
  id_hi?: number;
  period_start: string;
  month?: string;
  attempts?: number;
  mismatches?: number;
  error?: string;
  updated_at?: string;
  holds_gate?: boolean;
}

export interface ArchiveHealth {
  verdict: ArchiveVerdict;
  summary?: string;
  last_success_at?: string;
  verified_through?: string;
  behind_seconds?: number;
  backlog_chunks?: number;
  eta_seconds?: number;
  errors?: number;
  warnings?: number;
  /** The server's field is `issues` (health.go:246). */
  issues?: ArchiveIssue[];
  /** The server's field is `streams` (health.go:247) — the per-stream rows. */
  streams?: ArchiveStreamHealth[];
}

export interface ArchiveConfigView {
  syslog_enabled?: boolean;
  flows_enabled?: boolean;
  target?: string;
  local_dir?: string;
  endpoint?: string;
  region?: string;
  bucket?: string;
  prefix?: string;
  access_key_id?: string;
  object_lock_days?: number;
  object_lock_mode?: string;
  min_age_hours?: number;
  seal_grace_hours?: number;
  seal_reverify?: string;
  window?: string;
  staging_dir?: string;
}

export interface ArchiveGateView {
  stream: string;
  enabled: boolean;
  override_active: boolean;
  override_until?: string;
}

export interface ArchiveStatusResponse {
  generated_at?: string;
  enabled?: boolean;
  config?: ArchiveConfigView;
  worker?: ArchiveWorkerView;
  gates?: ArchiveGateView[];
  tables?: ArchiveTableView[];
  streams?: ArchiveStreamView[];
  needs_attention?: ArchiveParkedChunk[];
  recent?: ArchiveChunkView[];
  retrying?: ArchiveChunkView[];
  gate_read?: {
    failing_since?: string;
    for_seconds?: number;
    error?: string;
    holding_all?: boolean;
    seen_at?: string;
  };
  override_max_hours?: number;
  problems?: string[];
  worker_error?: string;
  config_pending?: boolean;
  health?: ArchiveHealth;
}

// --- pure helpers ---------------------------------------------------------

/** The names the console uses for the archived streams. */
const STREAM_NAMES: Record<string, string> = {
  syslog: 'Syslog',
  sflow: 'sFlow',
  netflow: 'NetFlow',
  'sflow-counters': 'sFlow counters',
};

/** The display name of a bucket stream. */
export function streamName(stream: string | undefined | null): string {
  if (!stream) return '';
  return STREAM_NAMES[stream] ?? stream;
}

/**
 * A duration in seconds, coarse — the V1 console's `dur()`.
 *
 * "45 s", "12 min", "3.4 h", "2.1 days"; "—" when the server sent nothing.
 */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !isFinite(seconds)) return '—';
  const sec = Math.max(0, seconds);
  if (sec < 60) return `${Math.round(sec)} s`;
  if (sec < 3600) return `${Math.round(sec / 60)} min`;
  if (sec < 48 * 3600) return `${(sec / 3600).toFixed(1)} h`;
  return `${(sec / 86400).toFixed(1)} days`;
}

/**
 * A countdown as "m:ss" (or "h:mm:ss") — the V1 console's `clock()`.
 */
export function formatCountdown(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !isFinite(seconds)) return '—';
  const total = Math.max(0, Math.round(seconds));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const mm = h ? String(m).padStart(2, '0') : String(m);
  return `${h ? `${h}:` : ''}${mm}:${String(s).padStart(2, '0')}`;
}

/**
 * The time left until an instant: "3:21 left", or "due now".
 *
 * The countdown is computed against `now`, so the caller ticks it (the V1
 * console rewrote these texts every second).
 */
export function countdownText(
  until: string | null | undefined,
  now: number,
): string {
  if (!until) return '—';
  const t = new Date(until).getTime();
  if (isNaN(t)) return '—';
  const left = (t - now) / 1000;
  return left > 0 ? `${formatCountdown(left)} left` : 'due now';
}

/**
 * The age of an instant, as of `now`: "45 s", "12 min", …
 *
 * An age is a duration since an instant, so it is computed against `now` and
 * ticks with it.
 */
export function ageText(
  since: string | null | undefined,
  now: number,
): string {
  if (!since) return '—';
  const t = new Date(since).getTime();
  if (isNaN(t)) return '—';
  return formatDuration((now - t) / 1000);
}

/**
 * An instant as the archive shows it: UTC, minute precision.
 *
 * The archive's periods are UTC, so the console shows them in UTC rather
 * than in the operator's zone — the same choice the V1 console made.
 */
export function formatUtc(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '—';
  // From the parsed instant, not the text: a server whose zone is not UTC
  // sends an offset ("+02:00"), and slicing the text would label local time
  // as UTC.
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

/** A chunk's period: a UTC day, or a UTC hour. */
export function formatPeriod(
  start: string | null | undefined,
  end: string | null | undefined,
): string {
  if (!start) return '—';
  const from = new Date(start);
  if (isNaN(from.getTime())) return '—';
  const daily = end ? new Date(end).getTime() - from.getTime() >= 86400000 : false;
  // The parsed instant in UTC, as formatUtc does.
  const s = from.toISOString();
  return daily ? s.slice(0, 10) : `${s.slice(0, 10)} ${s.slice(11, 16)} UTC`;
}

/** The issues that need action, and the notes (information). */
export function splitArchiveIssues(issues: ArchiveIssue[] | undefined | null): {
  actionable: ArchiveIssue[];
  notes: ArchiveIssue[];
} {
  const list = issues ?? [];
  return {
    actionable: list.filter((i) => i.severity !== 'info'),
    notes: list.filter((i) => i.severity === 'info'),
  };
}

/** The tone of an issue's severity: crit, warn or neutral. */
export function issueTone(severity: ArchiveSeverity | string | undefined): 'crit' | 'warn' | 'neutral' {
  if (severity === 'error') return 'crit';
  if (severity === 'warning') return 'warn';
  return 'neutral';
}

/** The tone of a per-stream state. */
export function streamStateTone(
  state: string | undefined,
): 'ok' | 'info' | 'warn' | 'crit' | 'neutral' {
  switch (state) {
    case 'ok':
      return 'ok';
    case 'catching_up':
    case 'pending':
      return 'info';
    case 'warning':
      return 'warn';
    case 'error':
    case 'stalled':
      return 'crit';
    default:
      return 'neutral';
  }
}

/**
 * One row of the per-stream table.
 *
 * The row's state, verified-through, backlog and stored figures come from
 * `health.streams` (health.go:203) — the array that carries them. The
 * BACKLOG's progress, rate and ETA live on the table's `backlog` view
 * (status.go:207), so the two are joined here.
 */
export interface ArchiveStreamRow {
  stream: string;
  table: string;
  enabled: boolean;
  state: string;
  label: string;
  verified_through?: string;
  last_verified_at?: string;
  lag_seconds?: number;
  /** The chunks not verified yet. */
  backlogChunks: number;
  backlogRows: number;
  /** The backlog's progress, from the table's backlog view. */
  backlogChunksTotal?: number;
  backlogChunksVerified?: number;
  backlogState?: string;
  rateRowsPerSec?: number;
  etaSeconds?: number;
  archivedRows: number;
  archivedBytes: number;
  compressionRatio?: number;
}

/**
 * The per-stream rows, from `health.streams` joined with the tables' backlogs.
 *
 * A stream that is switched off, or that never archived anything, is left
 * out — the V1 console showed the same list.
 */
export function archiveStreamRows(
  health: ArchiveHealth | undefined | null,
  tables: ArchiveTableView[] | undefined | null,
): ArchiveStreamRow[] {
  const streams = health?.streams ?? [];
  const byTable = new Map<string, ArchiveTableView>();
  for (const t of tables ?? []) byTable.set(t.table, t);

  return streams
    .filter((s) => s.enabled || (s.archived_rows ?? 0) > 0)
    .map((s) => {
      const backlog = byTable.get(s.table)?.backlog;
      return {
        stream: s.stream,
        table: s.table,
        enabled: Boolean(s.enabled),
        state: s.state ?? '',
        label: s.label ?? s.state ?? '',
        verified_through: s.verified_through,
        last_verified_at: s.last_verified_at,
        lag_seconds: s.lag_seconds,
        backlogChunks: s.backlog_chunks ?? 0,
        backlogRows: s.backlog_rows ?? 0,
        backlogChunksTotal: backlog?.chunks,
        backlogChunksVerified: backlog?.verified,
        backlogState: backlog?.state,
        rateRowsPerSec: backlog?.rate_rows_per_sec,
        etaSeconds: s.eta_seconds ?? backlog?.eta_seconds,
        archivedRows: s.archived_rows ?? 0,
        archivedBytes: s.archived_bytes ?? 0,
        compressionRatio: s.compression_ratio,
      };
    });
}

/**
 * The backlog cell of the per-stream table.
 *
 * The server says how much is left (`backlog_chunks`); the table's backlog
 * view says how much of the plan is done and how fast it is moving. A row
 * with no backlog at all reads "none", never "0 chunks" — a false figure
 * that reads as a stalled export.
 */
export interface ArchiveBacklogText {
  /** The headline: "12 chunks", "current period only", "none". */
  headline: string;
  /** The progress fraction, 0..1, when there is a progress bar to draw. */
  fraction?: number;
  /** The progress label for the bar's accessible name. */
  progressLabel?: string;
  /** The rate and the ETA, under the bar. */
  detail?: string;
  /** True when there is nothing left to export. */
  empty: boolean;
}

export function archiveBacklogText(row: ArchiveStreamRow): ArchiveBacklogText {
  if (row.state === 'idle' || row.state === 'off') {
    return { headline: '—', empty: true };
  }
  // The server's own count of the chunks not verified yet. A row with no
  // backlog reads "none", never "0 chunks" — a false figure that reads as a
  // stalled export.
  const remaining = row.backlogChunks;
  if (remaining > 1) {
    const total = row.backlogChunksTotal;
    const verified = row.backlogChunksVerified;
    const rate =
      row.rateRowsPerSec !== undefined
        ? `${Math.round(row.rateRowsPerSec).toLocaleString('en-US')} rows/s`
        : 'rate not measured yet';
    const eta = row.etaSeconds !== undefined ? ` · ~${formatDuration(row.etaSeconds)}` : '';
    return {
      headline: `${remaining.toLocaleString('en-US')} chunks`,
      fraction: total && total > 0 ? Math.min(1, Math.max(0, verified! / total)) : undefined,
      progressLabel:
        total && verified !== undefined
          ? `${verified} of ${total} chunks verified`
          : undefined,
      detail: `${rate}${eta}`,
      empty: false,
    };
  }
  if (remaining === 1) {
    return { headline: 'current period only', empty: false };
  }
  // No backlog view at all (the table has no chunk yet, or its plan could
  // not be read): the amount left is unknown, which is not "none".
  if (row.backlogState === undefined) {
    return { headline: '—', empty: true };
  }
  return { headline: 'none', empty: true };
}

/** The label of a month's seal badge. */
export function monthBadgeLabel(month: ArchiveMonthView): string {
  switch (month.status) {
    case 'sealed':
      return 'sealed';
    case 'seal_failed':
      return 'seal failed';
    case 'sealing':
      return 'sealing';
    case 'open':
      return month.due ? 'due, not sealed' : 'open';
    default:
      return month.status || 'open';
  }
}

/** The tone of a month's seal badge. */
export function monthBadgeTone(
  month: ArchiveMonthView,
): 'ok' | 'crit' | 'warn' | 'info' {
  if (month.status === 'sealed') return 'ok';
  if (month.status === 'seal_failed') return 'crit';
  if (month.due) return 'warn';
  return 'info';
}

/** The label of the worker's stage, as the console names it. */
export function workerStageLabel(stage: string | undefined): string {
  switch (stage) {
    case 'start':
      return 'Starting';
    case 'export':
      return 'Exporting';
    case 'upload':
      return 'Uploading';
    case 'verify':
      return 'Reading back';
    case 'count':
      return 'Recounting';
    case 'manifest':
      return 'Writing chunk.json';
    default:
      return stage ? 'Working on' : 'Working on';
  }
}

/** Why a table's next chunk waits, in words ("open writer"). */
export function humanizeReason(reason: string | undefined): string {
  if (!reason) return '';
  return reason.split('_').join(' ');
}

/** One fact of the status banner: the headline and the fainter line under it. */
export interface ArchiveBannerFact {
  text: string;
  detail?: string;
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

/**
 * "Behind": how much the archive still has to catch up.
 *
 * A backlog shows the chunk count and, when the server could estimate it,
 * the work left; otherwise the instant the archive is verified through. A
 * disabled or unconfigured archive is not "behind" anything.
 */
export function archiveBehindFact(health: ArchiveHealth | undefined | null): ArchiveBannerFact {
  if (!health || health.verdict === 'disabled' || health.verdict === 'not_configured') {
    return { text: '—' };
  }
  const backlog = health.backlog_chunks ?? 0;
  if (backlog > 0) {
    return {
      text: `${plural(backlog, 'chunk')} to catch up`,
      detail:
        health.eta_seconds !== null && health.eta_seconds !== undefined
          ? `about ${formatDuration(health.eta_seconds)} of work`
          : undefined,
    };
  }
  if (!health.verified_through) return { text: 'nothing verified yet' };
  return { text: 'Up to date', detail: `through ${formatUtc(health.verified_through)}` };
}

/**
 * "Target": where the archive is written.
 *
 * A directory target has no Object Lock; a bucket says which mode and how
 * many days protect its objects — or that nothing does.
 */
export function archiveTargetFact(config: ArchiveConfigView | undefined | null): ArchiveBannerFact {
  const c = config ?? {};
  const prefix = c.prefix ? ` / ${c.prefix}` : '';
  if (c.target === 'local') return { text: `Directory ${c.local_dir || ''}${prefix}`.trim() };
  if (!c.bucket) return { text: 'none' };
  return {
    text: `Bucket ${c.bucket}${prefix}`,
    detail: c.object_lock_days
      ? `Object Lock ${c.object_lock_mode || ''} ${plural(c.object_lock_days, 'day')}`.replace(
          /\s+/g,
          ' ',
        )
      : 'no Object Lock',
  };
}

/** "2 errors, 1 warning" — the counts next to the verdict; '' when clean. */
export function archiveIssueCounts(health: ArchiveHealth | undefined | null): string {
  const parts: string[] = [];
  if (health?.errors) parts.push(plural(health.errors, 'error'));
  if (health?.warnings) parts.push(plural(health.warnings, 'warning'));
  return parts.join(', ');
}
