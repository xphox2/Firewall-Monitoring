import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import {
  flowSummaryStatusText,
  parseFlowReclassStatus,
  parseFlowSummaryHealth,
  type FlowFilters,
  type FlowStats,
} from '@/lib/flows';
import type { FlowStatsProgress } from '@/lib/flow-stats-stream';
import { flowReclassText, loadingTitle, panelPartials } from '@/lib/flow-view';
import { LongOpStatus } from '@/components/ui/progress-bar';

export interface FlowStatusProps {
  hours: number;
  filters: FlowFilters;
  statsQuery: string;
  statsAttempt: number;
  stats: FlowStats | undefined;
  statsFetching: boolean;
  statsCancelled: boolean;
  statsShowError: boolean;
  statsErrorMessage: string;
  statsProgress: FlowStatsProgress | null;
  onCancelStats: () => void;
  onRetryStats: () => void;
}

export function FlowStatus({
  hours,
  filters,
  statsQuery,
  statsAttempt,
  stats,
  statsFetching,
  statsCancelled,
  statsShowError,
  statsErrorMessage,
  statsProgress,
  onCancelStats,
  onRetryStats,
}: FlowStatusProps) {
  // Loaded once on every entry to the Flows page (`staleTime: Infinity`, `gcTime: 0`).
  const { data: reclassRaw } = useQuery({
    queryKey: ['flow-reclass-status'],
    queryFn: () => apiFetch<unknown>('/admin/api/flows/reclassify/status'),
    staleTime: Infinity,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  // Summary health is polled every 5 minutes in the background so an open tab learns of a stall.
  const { data: summaryRaw } = useQuery({
    queryKey: ['flow-summary-status'],
    queryFn: () => apiFetch<unknown>('/admin/api/flows/summary/status'),
    refetchInterval: 300_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  const reclassLine = flowReclassText(parseFlowReclassStatus(reclassRaw));
  const summaryLine = flowSummaryStatusText(parseFlowSummaryHealth(summaryRaw));
  const { degradedNames } = panelPartials(stats);
  const hasPreviousFigures = Boolean(stats);

  return (
    <div className="space-y-2">
      <LongOpStatus
        key={`${statsQuery}:${statsAttempt}`}
        active={statsFetching}
        delayMs={250}
        title={loadingTitle(hours, filters)}
        step={statsProgress?.label || 'Starting…'}
        progress={statsProgress?.percent ?? 0}
        onCancel={onCancelStats}
      />

      {statsCancelled ? (
        <div
          role="status"
          data-testid="flows-stats-cancelled"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-bg-card px-3 py-2 text-xs text-text-dim"
        >
          <span>
            {hasPreviousFigures
              ? 'Cancelled — showing the previous figures'
              : 'Cancelled'}
          </span>
          <button
            type="button"
            onClick={onRetryStats}
            className="min-h-6 rounded-md border border-border bg-bg-panel px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Retry
          </button>
        </div>
      ) : null}

      {statsShowError ? (
        <div
          role="alert"
          data-testid="flows-stats-error"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>Could not load flow statistics: {statsErrorMessage}</span>
          <button
            type="button"
            onClick={onRetryStats}
            className="min-h-6 rounded-md border border-border bg-bg-panel px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Retry
          </button>
        </div>
      ) : null}

      {reclassLine ? (
        <div
          role="status"
          className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text"
        >
          {reclassLine}
        </div>
      ) : null}

      {summaryLine ? (
        <div
          role="status"
          className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text"
        >
          {summaryLine}
        </div>
      ) : null}

      {stats?.degraded ? (
        <div
          role="status"
          className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text"
        >
          <strong>Partial result.</strong> These panels cover only about the last hour, not the
          selected range
          {degradedNames.length > 0 ? `: ${degradedNames.join(', ')}` : ''}. Reload to try the full
          range again.
        </div>
      ) : null}
    </div>
  );
}
