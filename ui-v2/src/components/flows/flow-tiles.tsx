import { formatBitsPerSecond } from '@/lib/chart';
import type { FlowStats } from '@/lib/flows';
import type { FlowTileId } from '@/lib/flow-view';
import { cn, formatBytes, formatNumber } from '@/lib/utils';

export interface FlowTilesProps {
  stats: FlowStats | undefined;
  isError: boolean;
  isFetching: boolean;
  tilePartials: Partial<Record<FlowTileId, string>>;
}

interface StatTileProps {
  label: string;
  value: string;
  partialTitle?: string;
}

function StatTile({ label, value, partialTitle }: StatTileProps) {
  return (
    <div
      title={partialTitle}
      className={cn(
        'rounded-lg border border-border bg-bg-card p-3',
        partialTitle && 'border-dashed border-sig-warn',
      )}
    >
      <div className="text-[10px] font-semibold uppercase tracking-wider text-text-faint">
        {label}
      </div>
      <div className="mt-0.5 font-mono text-lg font-bold tabular-nums text-text">{value}</div>
    </div>
  );
}

export function FlowTiles({ stats, isError, isFetching, tilePartials }: FlowTilesProps) {
  const hasFigures = Boolean(stats) && !isError;
  const local = hasFigures ? stats?.local_traffic : undefined;
  const showLocal = Boolean(local && (local.bytes ?? 0) > 0);

  const fanoutValue = hasFigures
    ? `${stats?.unique_approximate ? '≤ ' : ''}${formatNumber(
        stats?.unique_sources ?? 0,
      )} / ${formatNumber(stats?.unique_dests ?? 0)}`
    : '--';

  const dimmed = isFetching && hasFigures;

  return (
    <div className="relative space-y-3" aria-busy={dimmed || undefined}>
      {dimmed ? (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 z-10 rounded-lg bg-bg/50 transition-opacity"
        />
      ) : null}
      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-3 xl:grid-cols-6">
        <StatTile
          label="Total Flows"
          value={hasFigures ? formatNumber(stats?.total_flows ?? 0) : '--'}
          partialTitle={tilePartials.flows}
        />
        <StatTile
          label="Total Bytes"
          value={hasFigures ? formatBytes(stats?.total_bytes ?? 0) : '--'}
          partialTitle={tilePartials.bytes}
        />
        <StatTile
          label="Avg Throughput"
          value={hasFigures ? formatBitsPerSecond(stats?.bits_per_second ?? 0) : '--'}
          partialTitle={tilePartials.throughput}
        />
        <StatTile
          label="Packets"
          value={hasFigures ? formatNumber(stats?.total_packets ?? 0) : '--'}
          partialTitle={tilePartials.packets}
        />
        <StatTile
          label="Unique Src / Dst"
          value={fanoutValue}
          partialTitle={tilePartials.fanout}
        />
        <StatTile
          label="Protocols"
          value={hasFigures ? formatNumber(stats?.protocol_count ?? 0) : '--'}
          partialTitle={tilePartials.protocols}
        />
      </div>

      {showLocal && local ? (
        <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim">
          <strong className="font-semibold text-text">Link-local &amp; multicast traffic:</strong>{' '}
          <span className="font-mono text-text tabular-nums">{formatBytes(local.bytes ?? 0)}</span>{' '}
          ·{' '}
          <span className="font-mono text-text tabular-nums">
            {formatNumber(local.flows ?? 0)}
          </span>{' '}
          flows ·{' '}
          <span className="font-mono text-text tabular-nums">
            {formatNumber(local.packets ?? 0)}
          </span>{' '}
          packets{' '}
          <span className="text-text-faint">
            (excluded from the top-talker cards; totals and the bandwidth chart include it)
          </span>
        </div>
      ) : null}
    </div>
  );
}
