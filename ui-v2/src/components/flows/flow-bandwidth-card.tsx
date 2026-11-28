import { useMemo, useState } from 'react';
import type { FlowStats } from '@/lib/flows';
import {
  BANDWIDTH_MODES,
  bandwidthSeries,
  type BandwidthMode,
} from '@/lib/flow-view';
import { cn } from '@/lib/utils';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';

export interface FlowBandwidthCardProps {
  stats: FlowStats | undefined;
  hours: number;
  isFetching: boolean;
  partialBadge?: string;
}

export function FlowBandwidthCard({
  stats,
  hours,
  isFetching,
  partialBadge,
}: FlowBandwidthCardProps) {
  const [mode, setMode] = useState<BandwidthMode>('rate');

  // Memoised on (stats, mode, hours) so SSE progress ticks never rebuild uPlot.
  const chart = useMemo(() => bandwidthSeries(stats, mode, hours), [stats, mode, hours]);

  const dimmed = isFetching && Boolean(stats);

  return (
    <div
      aria-busy={dimmed || undefined}
      className={cn(
        'relative rounded-xl border border-border bg-bg-card p-4',
        partialBadge && 'border-dashed border-sig-warn',
      )}
    >
      {dimmed ? (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 z-10 rounded-xl bg-bg/50 transition-opacity"
        />
      ) : null}
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-xs font-semibold text-text">Bandwidth Over Time</h2>
            {partialBadge ? (
              <span
                title={partialBadge}
                className="rounded border border-sig-warn/40 bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sig-warn-text"
              >
                {partialBadge}
              </span>
            ) : null}
          </div>
          <div className="text-[11px] text-text-faint">effective rate after sampling adjustment</div>
        </div>

        <div
          role="group"
          aria-label="Display mode"
          className="inline-flex items-center gap-0.5 rounded-md border border-border bg-bg-panel p-0.5"
        >
          {BANDWIDTH_MODES.map((m) => {
            const active = mode === m.value;
            return (
              <button
                key={m.value}
                type="button"
                aria-pressed={active}
                onClick={() => setMode(m.value)}
                className={cn(
                  'min-h-6 rounded px-2 py-0.5 text-[11px] font-medium transition-colors',
                  active ? 'bg-accent text-on-accent font-semibold' : 'text-text-dim hover:text-text',
                )}
              >
                {m.label}
              </button>
            );
          })}
        </div>
      </div>

      <TimeSeriesChart
        timestamps={chart.timestamps}
        series={chart.series}
        kind={chart.kind}
        isLoading={false}
        emptyMessage={chart.emptyMessage}
        showHoverReadout
      />
    </div>
  );
}
