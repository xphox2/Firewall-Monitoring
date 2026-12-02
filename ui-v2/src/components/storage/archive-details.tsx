import { type ReactNode, useSyncExternalStore } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { ProgressBar } from '@/components/ui/progress-bar';
import { cn, formatBytes, formatNumber, formatRelativeTime } from '@/lib/utils';
import {
  ageText,
  countdownText,
  formatDuration,
  formatPeriod,
  formatUtc,
  humanizeReason,
  monthBadgeLabel,
  monthBadgeTone,
  streamName,
  workerStageLabel,
  type ArchiveChunkView,
  type ArchiveStatusResponse,
  type ArchiveStreamView,
} from '@/lib/archive-status';

/*
 * The clock the live texts tick against.
 *
 * The V1 console rewrote its ages and countdowns every second
 * (cmd/api/static/js/admin-archive-status.js:420-431); the V2 console only
 * refetched every 15 s, so "reported 3 s ago" froze and a countdown never
 * moved.
 *
 * ONE interval for the whole page, however many texts tick: every subscriber
 * reads the same instant, so two ages on one row cannot disagree by a tick.
 * It runs only while something is subscribed AND the tab is visible — a
 * hidden tab has nobody to read the texts — and it catches up the moment the
 * tab is shown again.
 */
const CLOCK_INTERVAL_MS = 1000;
const clockListeners = new Set<() => void>();
let clockNow = Date.now();
let clockTimer: number | undefined;

function clockTick() {
  clockNow = Date.now();
  for (const listener of clockListeners) listener();
}

function clockSync() {
  const wanted = clockListeners.size > 0 && document.visibilityState !== 'hidden';
  if (wanted && clockTimer === undefined) {
    // The texts are stale after a pause: bring them up to date at once.
    clockTick();
    clockTimer = window.setInterval(clockTick, CLOCK_INTERVAL_MS);
  } else if (!wanted && clockTimer !== undefined) {
    window.clearInterval(clockTimer);
    clockTimer = undefined;
  }
}

function clockSubscribe(listener: () => void): () => void {
  if (clockListeners.size === 0) {
    document.addEventListener('visibilitychange', clockSync);
  }
  clockListeners.add(listener);
  clockSync();
  return () => {
    clockListeners.delete(listener);
    if (clockListeners.size === 0) {
      document.removeEventListener('visibilitychange', clockSync);
    }
    clockSync();
  };
}

const clockSnapshot = () => clockNow;

/**
 * The current instant, re-read every second.
 *
 * Only the component that calls it re-renders, so it belongs in the leaf
 * that shows the text — not in the page.
 */
export function useArchiveNow(): number {
  return useSyncExternalStore(clockSubscribe, clockSnapshot);
}

/**
 * An age that ticks.
 *
 * The age is a duration since an instant, so it is computed against the
 * ticking clock rather than at render time.
 */
export function LiveAge({ since }: { since?: string | null }) {
  const now = useArchiveNow();
  return <>{ageText(since, now)}</>;
}

/**
 * A relative time that ticks.
 *
 * The formatter itself reads the wall clock, so re-rendering it every second
 * is what makes it move.
 */
export function LiveRelativeTime({ iso }: { iso?: string | null }) {
  useArchiveNow();
  return <>{formatRelativeTime(iso)}</>;
}

/**
 * A countdown that ticks.
 *
 * How long is left until an instant, so it shrinks every second.
 */
export function LiveCountdown({ until }: { until?: string | null }) {
  const now = useArchiveNow();
  return <>{countdownText(until, now)}</>;
}


const TONE_CLASSES = {
  ok: 'bg-sig-ok/15 text-sig-ok-text',
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  info: 'bg-accent/15 text-accent-text',
} as const;

function Section({
  id,
  title,
  children,
  count,
}: {
  id?: string;
  title: string;
  count?: number;
  children: ReactNode;
}) {
  return (
    <section id={id} className="scroll-mt-20 rounded-lg border border-border bg-bg-card p-4">
      <h3 className="font-display text-sm font-bold text-text">
        {title}
        {count !== undefined ? ` (${count})` : ''}
      </h3>
      <div className="mt-3">{children}</div>
    </section>
  );
}

/**
 * What the worker is doing right now, and why a chunk waits.
 *
 * The V1 console's "Current activity" panel (admin-archive-status.js:263-314):
 * the chunk being worked with its stage and progress, the tables that wait
 * (a settling cut, an open writer), the worker's passes, its runner and its
 * staging directory.
 */
function CurrentActivity({ status }: { status: ArchiveStatusResponse }) {
  const worker = status.worker;
  const activity = worker?.activity;
  const tables = status.tables ?? [];
  const waits = tables.filter((t) => t.unsettled);
  const settling = waits.filter((t) => t.unsettled?.reason === 'settling' && t.unsettled?.until);
  const otherWaits = waits.filter((t) => t.unsettled?.reason !== 'settling');
  const staging = worker?.staging;
  // The ages and countdowns tick: the V1 console rewrote them every second.
  const now = useArchiveNow();

  return (
    <div className="space-y-2 text-[11px] text-text-dim">
      {activity ? (
        <div>
          <div className="font-semibold text-text">
            {workerStageLabel(activity.stage)} {activity.table} chunk {activity.seq} ·{' '}
            {formatPeriod(activity.period_start, activity.period_end)}
            {activity.fraction !== undefined
              ? ` ${Math.round(activity.fraction * 100)}%`
              : ''}
          </div>
          {activity.fraction !== undefined ? (
            <ProgressBar
              value={activity.fraction * 100}
              label={`${workerStageLabel(activity.stage)} progress`}
            />
          ) : null}
          <div className="mt-0.5 font-mono text-[10px] text-text-faint">
            {activity.stage === 'export'
              ? `${formatNumber(activity.rows_done ?? 0)} rows read${
                  activity.id_span
                    ? ` of up to ${formatNumber(activity.id_span)}`
                    : ''
                }`
              : activity.objects_total
                ? `${activity.objects_done ?? 0} of ${activity.objects_total} objects, ${formatBytes(
                    activity.bytes_done ?? 0,
                  )} of ${formatBytes(activity.bytes_total ?? 0)}`
                : ''}
            {activity.stage_started_at || activity.started_at
              ? ` · this stage ${ageText(
                  activity.stage_started_at ?? activity.started_at,
                  now,
                )}`
              : ''}
            {/*
              The chunk's own age, TICKING too (the V1 console showed it:
              admin-archive-status.js:279). Without it the operator sees the
              stage's age but not how long the chunk has been running.
            */}
            {activity.started_at ? `, chunk started ${ageText(activity.started_at, now)} ago` : ''}
          </div>
        </div>
      ) : settling.length > 0 ? (
        settling.map((t) => (
          <div key={t.table}>
            <strong className="font-semibold text-text">{t.table}</strong>:{' '}
            {t.unsettled?.detail || 'the cut is settling'} — exported once it has,{' '}
            {/* A COUNTDOWN, not a clock time: what the operator waits for is
                how long, and it shrinks every second (the V1 console did the
                same, admin-archive-status.js:286). */}
            {countdownText(t.unsettled?.until, now)}
          </div>
        ))
      ) : worker?.pass_running ? (
        <div className="font-semibold text-text">Planning the next chunk</div>
      ) : worker && !worker.stale && worker.runner !== 'not running' ? (
        <div className="font-semibold text-text">
          Idle — waiting for the next period to close
        </div>
      ) : (
        <div className="text-text-faint">No current activity is known.</div>
      )}

      {otherWaits.map((t) => (
        <div key={t.table} className="text-sig-warn-text" title={t.unsettled?.detail}>
          {t.table} waits: {humanizeReason(t.unsettled?.reason)} for{' '}
          {t.unsettled?.since
            ? ageText(t.unsettled.since, now)
            : formatDuration(t.unsettled?.for_seconds)}
        </div>
      ))}

      {worker && (activity || worker.pass_running) && worker.last_pass_at ? (
        <div className="font-mono text-[10px] text-text-faint">
          Pass running since {formatUtc(worker.last_pass_at)}
        </div>
      ) : worker?.next_pass_at ? (
        <div className="font-mono text-[10px] text-text-faint">
          Last pass {formatUtc(worker.last_pass_at)}; next{' '}
          {countdownText(worker.next_pass_at, now)}
        </div>
      ) : null}

      {worker ? (
        <div className="font-mono text-[10px] text-text-faint">
          Worker <span className="text-text-dim">{worker.runner || 'unknown'}</span>, reported{' '}
          {worker.seen_at
            ? `${ageText(worker.seen_at, now)} ago`
            : `${formatDuration(worker.age_seconds)} ago`}{' '}
          · staging{' '}
          <span className="text-text-dim">{staging?.dir || '—'}</span>{' '}
          {staging?.error
            ? 'free space unknown'
            : staging?.free_bytes !== undefined
              ? `${formatBytes(staging.free_bytes)} free`
              : ''}
        </div>
      ) : status.worker_error ? (
        <div className="text-sig-warn-text">
          The worker&rsquo;s state could not be read: {status.worker_error}
        </div>
      ) : null}
    </div>
  );
}

const recentColumns: ColumnDef<ArchiveChunkView, unknown>[] = [
  {
    accessorKey: 'verified_at',
    header: 'Verified',
    cell: ({ row }) => (
      <span className="font-mono text-[11px] text-text-dim">
        {formatUtc(row.original.verified_at)}
      </span>
    ),
  },
  {
    accessorKey: 'table',
    header: 'Chunk',
    cell: ({ row }) => (
      <div>
        <span className="font-mono text-[11px] text-text">
          {row.original.table} {row.original.seq}
        </span>
        <div className="font-mono text-[10px] text-text-faint">
          {formatPeriod(row.original.period_start, row.original.period_end)}
        </div>
      </div>
    ),
  },
  {
    accessorKey: 'rows',
    header: 'Rows',
    cell: ({ row }) => (
      <span className="font-mono text-[11px] text-text">
        {formatNumber(row.original.rows ?? 0)}
      </span>
    ),
  },
  {
    accessorKey: 'objects',
    header: 'Objects',
    cell: ({ row }) => (
      <div>
        <span className="font-mono text-[11px] text-text">
          {formatNumber(row.original.objects ?? 0)}
        </span>
        <div className="font-mono text-[10px] text-text-faint">
          {formatBytes(row.original.object_bytes ?? 0)}
        </div>
      </div>
    ),
  },
  {
    id: 'took',
    header: 'Took',
    cell: ({ row }) => (
      <div>
        <span className="font-mono text-[11px] text-text">
          {formatDuration(row.original.duration_seconds)}
        </span>
        {row.original.duration_seconds && row.original.rows ? (
          <div className="font-mono text-[10px] text-text-faint">
            {formatNumber(
              Math.round(row.original.rows / Math.max(1, row.original.duration_seconds)),
            )}{' '}
            rows/s
          </div>
        ) : null}
      </div>
    ),
  },
];

const retryingColumns: ColumnDef<ArchiveChunkView, unknown>[] = [
  {
    accessorKey: 'table',
    header: 'Chunk',
    cell: ({ row }) => (
      <div>
        <span className="font-mono text-[11px] text-text">
          {row.original.table} {row.original.seq}
        </span>
        <div className="font-mono text-[10px] text-text-faint">
          {formatPeriod(row.original.period_start, row.original.period_end)}
        </div>
      </div>
    ),
  },
  {
    accessorKey: 'attempts',
    header: 'Attempts',
    cell: ({ row }) => (
      <span className="font-mono text-[11px] text-text">
        {row.original.attempts ?? 0}
      </span>
    ),
  },
  {
    accessorKey: 'retry_at',
    header: 'Retry',
    cell: ({ row }) => (
      <div>
        {/* A COUNTDOWN, so the operator sees how long is left (the V1
            console did the same, admin-archive-status.js:341). */}
        <span className="font-mono text-[11px] text-text-dim">
          <LiveCountdown until={row.original.retry_at} />
        </span>
        <div className="font-mono text-[10px] text-text-faint">then on the next pass</div>
      </div>
    ),
  },
  {
    accessorKey: 'error',
    header: 'Error',
    cell: ({ row }) => (
      /*
       * The error IN FULL.
       *
       * It was truncated with the full text only in a `title` attribute: the
       * reason a chunk failed is the one thing the operator has to read, and
       * a hover-only tooltip hides it from a touch screen and from anyone
       * reading the row on a phone. The V1 console wrapped it
       * (admin-archive-status.js:346, `arch-break`).
       */
      <span className="block max-w-[24rem] whitespace-pre-wrap break-words font-mono text-[10px] text-sig-warn-text">
        {row.original.error || '—'}
      </span>
    ),
  },
];

/**
 * The months of each stream: their seal state, their size and the next seal.
 *
 * A month that failed to seal, or one that is due and not sealed, is
 * invisible without this: the archive looks healthy while a month is open.
 */
function Months({ streams }: { streams: ArchiveStreamView[] }) {
  const withMonths = streams.filter(
    (s) => s.enabled || (s.months ?? []).length > 0,
  );
  if (withMonths.length === 0) {
    return <p className="text-[11px] text-text-faint">Nothing archived yet.</p>;
  }
  return (
    <div className="space-y-4">
      {withMonths.map((s) => {
        const months = s.months ?? [];
        return (
          <div key={s.stream}>
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="font-semibold text-text">{streamName(s.stream)}</span>
              <span className="font-mono text-text-faint">
                {formatNumber(s.archived_rows ?? 0)} rows,{' '}
                {formatBytes(s.archived_object_bytes ?? 0)} stored
              </span>
              {s.oldest_unsealed ? (
                <span className="text-sig-warn-text">
                  {s.oldest_unsealed} is {(s.unsealed_days ?? 0).toFixed(1)} days past its seal
                  time
                </span>
              ) : null}
            </div>
            {s.next_seal ? (
              <div className="mt-0.5 font-mono text-[10px] text-text-faint">
                Next seal {s.next_seal.month}
                {s.next_seal.due
                  ? ` — due since ${formatUtc(s.next_seal.due_at)}, sealed once its chunks are verified`
                  : ` at ${formatUtc(s.next_seal.due_at)}`}
              </div>
            ) : null}
            {months.length === 0 ? (
              <p className="mt-1 text-[11px] text-text-faint">No month yet.</p>
            ) : (
              <ul className="mt-1.5 space-y-1">
                {months.map((m) => {
                  const tone = monthBadgeTone(m);
                  const tip = [m.partial_note, m.error].filter(Boolean).join(' — ');
                  return (
                    <li
                      key={m.month}
                      className="rounded-md border border-border bg-bg-panel px-2.5 py-1.5"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[11px] font-semibold text-text">
                          {m.month}
                        </span>
                        <span
                          className={cn(
                            'rounded px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase',
                            TONE_CLASSES[tone],
                          )}
                        >
                          {monthBadgeLabel(m)}
                        </span>
                        {m.partial ? (
                          <span className="rounded bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-sig-warn-text">
                            partial
                          </span>
                        ) : null}
                        {m.degraded && m.degraded.length > 0 ? (
                          <span className="rounded bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-sig-warn-text">
                            {m.degraded.length} gate event
                            {m.degraded.length === 1 ? '' : 's'}
                          </span>
                        ) : null}
                      </div>
                      <div className="font-mono text-[10px] text-text-faint">
                        {formatNumber(m.archived_rows ?? 0)} rows ·{' '}
                        {formatBytes(m.archived_object_bytes ?? 0)}
                      </div>
                      {tip ? (
                        <div className="font-mono text-[10px] text-sig-warn-text">{tip}</div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        );
      })}
    </div>
  );
}

/**
 * The archive's details: what the worker is doing, what was verified, what
 * waits for a retry, the months and the last failure of each stage.
 *
 * The PARKED chunks are NOT here: the gate panel lists them once, with the
 * mismatch count, the "holds deletes" badge and the Reset button. They were
 * listed twice — here and there — so a parked chunk appeared in two places
 * and the operator could not tell which list was the real one.
 */
export function ArchiveDetails({ status }: { status: ArchiveStatusResponse }) {
  const recent = status.recent ?? [];
  const retrying = status.retrying ?? [];
  const stages = status.worker?.stages ?? [];

  return (
    <div className="space-y-4">
      <Section title="Current activity">
        <CurrentActivity status={status} />
      </Section>

      <Section title="Recent activity" count={recent.length}>
        {recent.length === 0 ? (
          <p className="text-[11px] text-text-faint">No chunk verified yet.</p>
        ) : (
          <ResponsiveDataView
            data={recent}
            columns={recentColumns}
            getRowId={(row) => String(row.id)}
            renderMobileCard={(r) => (
              <div className="space-y-1">
                <div className="font-mono text-[11px] text-text">
                  {r.table} {r.seq}
                </div>
                <div className="font-mono text-[10px] text-text-faint">
                  {formatUtc(r.verified_at)}
                </div>
                <div className="font-mono text-[10px] text-text-dim">
                  {formatNumber(r.rows ?? 0)} rows · {formatBytes(r.object_bytes ?? 0)}
                </div>
              </div>
            )}
          />
        )}
      </Section>

      <Section id="arch-sec-problems" title="Waiting for a retry" count={retrying.length}>
        {retrying.length === 0 ? (
          <p className="text-[11px] text-text-faint">No chunk is waiting for a retry.</p>
        ) : (
          <ResponsiveDataView
            data={retrying}
            columns={retryingColumns}
            getRowId={(row) => String(row.id)}
            renderMobileCard={(r) => (
              <div className="space-y-1">
                <div className="font-mono text-[11px] text-text">
                  {r.table} {r.seq}
                </div>
                <div className="font-mono text-[10px] text-text-faint">
                  {r.attempts ?? 0} attempts · retry{' '}
                  <LiveCountdown until={r.retry_at} />
                </div>
                <div className="whitespace-pre-wrap break-words font-mono text-[10px] text-sig-warn-text">
                  {r.error || '—'}
                </div>
              </div>
            )}
          />
        )}
      </Section>

      <Section id="arch-sec-months" title="Months">
        <Months streams={status.streams ?? []} />
      </Section>

      {stages.length > 0 ? (
        <details className="rounded-lg border border-border bg-bg-card p-4">
          <summary className="cursor-pointer font-display text-sm font-bold text-text">
            Last failure of each stage ({stages.length})
          </summary>
          <ul className="mt-3 space-y-2">
            {stages.map((s) => (
              <li key={s.stage} className="text-[11px]">
                <span className="font-semibold text-text">{s.stage}</span>{' '}
                <span className="font-mono text-text-dim">{formatUtc(s.at)}</span>{' '}
                <span className="font-mono text-text-faint">
                  ({s.count ?? 0}×{s.since ? `, first ${formatUtc(s.since)}` : ''})
                </span>
                {s.error ? (
                  <div className="whitespace-pre-wrap break-words font-mono text-[10px] text-sig-warn-text">
                    {s.error}
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}
