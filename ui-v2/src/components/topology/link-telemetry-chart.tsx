import { useMemo, useState } from 'react';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { cn } from '@/lib/utils';
import {
  bucketSeconds,
  counterDeltasToBps,
  numOrNull,
  toBitsPerSecond,
  type ChartSeries,
} from '@/lib/chart';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';

/** The windows both chart endpoints accept as `range`. */
const RANGES = ['1h', '24h', '7d', '30d'] as const;
type Range = (typeof RANGES)[number];

/** How often an open chart is re-read, like the rest of the open detail. */
const REFRESH_MS = 30_000;

interface ChartBucket {
  bucket_ms?: number;
  in_bytes?: number;
  out_bytes?: number;
}

export type LinkTelemetrySource =
  /**
   * One LOGICAL tunnel on one device:
   * `GET /admin/api/devices/:id/vpn-group-chart?group=` sums the rows the
   * server grouped under that name, so the client never has to know them.
   * The buckets are per-bucket byte deltas.
   */
  | { kind: 'tunnel'; deviceId: number; group: string }
  /**
   * One interface: `GET /admin/api/devices/:id/interfaces/:ifIndex/chart`.
   * The buckets are cumulative counters, so the rate is the delta between
   * neighbours.
   */
  | { kind: 'interface'; deviceId: number; ifIndex: number };

function chartUrl(source: LinkTelemetrySource, range: Range): string {
  if (source.kind === 'tunnel') {
    return `/admin/api/devices/${source.deviceId}/vpn-group-chart?group=${encodeURIComponent(source.group)}&range=${range}`;
  }
  return `/admin/api/devices/${source.deviceId}/interfaces/${source.ifIndex}/chart?range=${range}`;
}

/**
 * The traffic of one tunnel or one interface, in the context of a connection
 * or of the map: range pills, a Cancel for a slow load, Retry on failure, and
 * the previous chart kept on screen while the next one loads.
 */
export function LinkTelemetryChart({
  source,
  title,
  height = 150,
}: {
  source: LinkTelemetrySource;
  title: string;
  height?: number;
}) {
  const queryClient = useQueryClient();
  const [range, setRange] = useState<Range>('24h');

  const queryKey = [
    'link-telemetry',
    source.kind,
    source.deviceId,
    source.kind === 'tunnel' ? source.group : source.ifIndex,
    range,
  ];
  const { data, isFetching, isLoading, isError, isPlaceholderData, refetch } = useQuery({
    queryKey,
    queryFn: ({ signal }) => apiFetch<ChartBucket[] | null>(chartUrl(source, range), { signal }),
    placeholderData: keepPreviousData,
    refetchInterval: REFRESH_MS,
  });

  const chart = useMemo(() => {
    const rows = Array.isArray(data) ? data : [];
    const timestamps = rows.map((row) => Number(row.bucket_ms) || 0);
    const inbound = rows.map((row) => numOrNull(row.in_bytes));
    const outbound = rows.map((row) => numOrNull(row.out_bytes));
    const toRate = (values: Array<number | null>) =>
      source.kind === 'tunnel'
        ? toBitsPerSecond(values, bucketSeconds(timestamps))
        : counterDeltasToBps(values, timestamps);
    const series: ChartSeries[] = [
      { label: 'In', color: 'var(--fwmon-series-1)', values: toRate(inbound) },
      { label: 'Out', color: 'var(--fwmon-series-3)', values: toRate(outbound) },
    ];
    return { timestamps, series };
  }, [data, source.kind]);

  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-text-dim">{title}</span>
        <div
          className="flex items-center gap-0.5 rounded border border-border bg-bg-panel p-0.5"
          role="group"
          aria-label={`${title} range`}
        >
          {RANGES.map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={range === option}
              onClick={() => setRange(option)}
              className={cn(
                'rounded px-1.5 py-0.5 font-mono text-[10px] font-medium',
                range === option ? 'bg-accent text-on-accent' : 'text-text-dim hover:text-text',
              )}
            >
              {option}
            </button>
          ))}
        </div>
      </div>
      <TimeSeriesChart
        timestamps={chart.timestamps}
        series={chart.series}
        kind="bps"
        height={height}
        isLoading={isLoading || (isFetching && (isPlaceholderData || chart.timestamps.length === 0))}
        // A failed first load must not read as "this link carried nothing".
        emptyMessage={isError ? 'The chart could not be loaded.' : 'No traffic recorded in this window.'}
        onCancelLoad={() => void queryClient.cancelQueries({ queryKey })}
        notice={
          isError
            ? { message: 'This chart failed to load.', onRetry: () => void refetch() }
            : isPlaceholderData && !isFetching
              ? {
                  message: 'Cancelled — showing the previous range.',
                  onRetry: () => void refetch(),
                }
              : null
        }
      />
    </div>
  );
}
