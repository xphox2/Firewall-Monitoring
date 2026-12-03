import { useMemo, useState } from 'react';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { cn } from '@/lib/utils';
import {
  bandwidthSeries,
  interfaceBandwidth,
  tunnelBandwidth,
  type BandwidthView,
} from '@/lib/device-charts';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { BandwidthViewToggle } from '@/components/devices/bandwidth-chart';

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
 * or of the map: range pills, the Throughput / Transfer / Combined views of
 * the device page's bandwidth chart, a Cancel for a slow load, Retry on
 * failure, and the previous chart kept on screen while the next one loads.
 * The range and the view are this chart's own state, so the 30 s refresh
 * keeps both (V1's per-tunnel chart remembered its mode the same way).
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
  const [view, setView] = useState<BandwidthView>('rate');

  const queryKey = [
    'link-telemetry',
    source.kind,
    source.deviceId,
    source.kind === 'tunnel' ? source.group : source.ifIndex,
    range,
  ];
  const { data: raw, isFetching, isLoading, isError, isPlaceholderData, refetch } = useQuery({
    queryKey,
    queryFn: ({ signal }) => apiFetch<ChartBucket[] | null>(chartUrl(source, range), { signal }),
    placeholderData: keepPreviousData,
    refetchInterval: REFRESH_MS,
  });

  // The tunnel endpoint serves the bytes moved IN each bucket; the interface
  // endpoint serves cumulative counters. The shared helpers know which is which.
  const data = useMemo(() => {
    const rows = Array.isArray(raw) ? raw : [];
    return source.kind === 'tunnel' ? tunnelBandwidth(rows) : interfaceBandwidth(rows);
  }, [raw, source.kind]);
  const chart = useMemo(() => bandwidthSeries(data, view), [data, view]);

  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-text-dim">{title}</span>
        <div className="flex flex-wrap items-center gap-1.5">
          <BandwidthViewToggle
            view={view}
            onViewChange={setView}
            label={`${title} view`}
            compact
          />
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
      </div>
      <TimeSeriesChart
        timestamps={data.timestamps}
        series={chart.series}
        kind={chart.kind}
        height={height}
        isLoading={isLoading || (isFetching && (isPlaceholderData || data.timestamps.length === 0))}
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
