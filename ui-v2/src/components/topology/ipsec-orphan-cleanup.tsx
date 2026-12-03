import { Activity, RotateCcw, X } from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  deadEndText,
  orphanAction,
  orphanNeedsRerun,
  type OrphanReport,
  type OrphanTunnel,
} from '@/lib/ipsec-orphans';

/** The tunnels the bulk clean-up will act on, for its confirmation. */
export function OrphanList({ orphans }: { orphans: OrphanTunnel[] }) {
  const pending = orphans.filter((o) => !o.alreadyClean);
  const clean = orphans.length - pending.length;
  return (
    <div className="space-y-2 text-[11px]" data-testid="orphan-confirm-list">
      <ul className="max-h-56 space-y-1.5 overflow-auto rounded-lg border border-border bg-bg-panel p-2">
        {pending.map((o) => (
          <li key={o.id}>
            <span className="font-semibold text-text">{o.name}</span>{' '}
            <span className="rounded bg-bg-card px-1 font-mono text-[10px] uppercase text-text-dim">{o.status || 'draft'}</span>
            <div className="text-text-dim">Dead {o.deadEnds.map(deadEndText).join(' and ')}</div>
          </li>
        ))}
      </ul>
      {clean > 0 ? (
        <p className="text-text-faint">
          {clean} more orphaned tunnel{clean === 1 ? ' is' : 's are'} already rolled back and will be reported as clean.
        </p>
      ) : null}
    </div>
  );
}

/**
 * What the bulk clean-up did, per tunnel. A tunnel rolling back is followed
 * in the usual progress panel; one waiting on the device needs the clean-up
 * run again once the device has answered. `onRunAgain` must open the
 * confirmation, never post directly: a re-run is the same bulk rollback.
 */
export function OrphanReportPanel({
  report,
  onViewProgress,
  onRunAgain,
  runAgainDisabled,
  onDismiss,
}: {
  report: OrphanReport;
  onViewProgress: (tunnel: { id: number; name: string }) => void;
  onRunAgain: () => void;
  runAgainDisabled: boolean;
  onDismiss: () => void;
}) {
  const rerun = report.rows.some((r) => orphanNeedsRerun(r.action));
  return (
    <section
      className="rounded-xl border border-border bg-bg-card p-3.5"
      data-testid="orphan-report"
      aria-label="Orphaned tunnel clean-up"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold text-text">Orphaned tunnel clean-up</h3>
          <p className="text-[11px] text-text-dim" role="status">
            {report.rows.length === 0
              ? 'No tunnel has a retired or deleted end — nothing to clean.'
              : `${report.summary.orphans} orphaned · ${report.summary.rollingBack} rolling back · ${report.summary.discovering} asking the device · ${report.summary.manual} to clean by hand`}
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          {rerun ? (
            <button
              type="button"
              onClick={onRunAgain}
              disabled={runAgainDisabled}
              className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] font-semibold text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-50"
              title="Some tunnels wait on the device: run the clean-up again once it has answered"
            >
              <RotateCcw className="h-3 w-3" /> Run again
            </button>
          ) : null}
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss the clean-up report"
            className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text"
          >
            <X className="h-3 w-3" />
          </button>
        </div>
      </div>
      {report.rows.length > 0 ? (
        <ul className="mt-2 space-y-2">
          {report.rows.map((row) => {
            const action = orphanAction(row.action);
            return (
              <li key={row.tunnelId} className="rounded-lg border border-border bg-bg-panel p-2 text-[11px]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-text">{row.name || `Tunnel #${row.tunnelId}`}</span>
                  <span className="flex items-center gap-1.5">
                    <span
                      className={cn(
                        'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                        action.tone === 'ok' && 'bg-sig-ok/15 text-sig-ok-text',
                        action.tone === 'progress' && 'bg-accent/15 text-accent-text',
                        action.tone === 'warn' && 'bg-sig-warn/15 text-sig-warn-text',
                        action.tone === 'crit' && 'bg-sig-crit/15 text-sig-crit-text',
                      )}
                    >
                      {action.label}
                    </span>
                    {row.action === 'rolling_back' ? (
                      <button
                        type="button"
                        onClick={() => onViewProgress({ id: row.tunnelId, name: row.name })}
                        className="flex items-center gap-1 rounded border border-accent/40 bg-accent/10 px-1.5 py-0.5 text-[10px] font-semibold text-accent-text"
                      >
                        <Activity className="h-3 w-3" /> View progress
                      </button>
                    ) : null}
                  </span>
                </div>
                {row.error ? <p className="mt-1 text-text-dim">{row.error}</p> : null}
                {row.skippedEnds.length > 0 ? (
                  <p className="mt-1 text-sig-warn-text">
                    Skipped:{' '}
                    {row.skippedEnds
                      .map((e) => `end ${e.end === 0 ? 'A' : 'B'} (device #${e.deviceId}${e.reason ? `, ${e.reason}` : ''})`)
                      .join('; ')}{' '}
                    — its objects, if any, were not removed.
                  </p>
                ) : null}
                {row.discovered > 0 ? (
                  <p className="mt-1 text-text-faint">
                    {row.discovered} object{row.discovered === 1 ? '' : 's'} located on the device.
                  </p>
                ) : null}
              </li>
            );
          })}
        </ul>
      ) : null}
    </section>
  );
}
