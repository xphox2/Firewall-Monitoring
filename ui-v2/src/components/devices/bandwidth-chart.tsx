import { useMemo } from 'react';
import type { ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import type { FilterLoadNotice } from '@/lib/filter-load';
import { ZoomableChart } from '@/components/devices/zoomable-chart';
import {
  BANDWIDTH_VIEWS,
  bandwidthSeries,
  type BandwidthData,
  type BandwidthView,
  type ChartZoom,
} from '@/lib/device-charts';

/**
 * The Throughput / Transfer / Combined switch of a bandwidth chart.
 *
 * Shared by every chart that draws a link's traffic - the device page, the
 * connection detail, the per-tunnel and per-interface charts of a connection
 * and of the map - so the three views read the same everywhere, as V1's one
 * `FwmonBwChart` did.
 */
export function BandwidthViewToggle({
  view,
  onViewChange,
  label = 'Chart view',
  compact = false,
}: {
  view: BandwidthView;
  onViewChange: (view: BandwidthView) => void;
  /** The group's accessible name, when a page has several charts. */
  label?: string;
  /** The small variant, for a chart nested in a table row. */
  compact?: boolean;
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className={cn(
        'flex items-center gap-0.5 border border-border bg-bg-panel',
        compact ? 'rounded p-0.5' : 'rounded-lg p-1',
      )}
    >
      {BANDWIDTH_VIEWS.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={view === option.value}
          title={option.hint}
          onClick={() => onViewChange(option.value)}
          className={cn(
            'rounded font-medium transition-colors',
            compact ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-1 text-xs',
            view === option.value ? 'bg-accent text-on-accent' : 'text-text-dim hover:text-text',
          )}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

/**
 * The bandwidth chart of one interface or one tunnel.
 *
 * V1's chart had three views — Throughput, Transfer and Combined — a
 * drag-to-zoom that re-queried the server, and a notice with Retry when the
 * request failed (cmd/api/static/js/admin-bw-chart.js and
 * admin-device-detail.js, `bwControlsHtml`). V2 drew the rate only.
 *
 * The chart owns no state: the view, the zoom and the query belong to the
 * page, so an expanded row keeps its view while the data refreshes.
 */
export function BandwidthChart({
  title,
  badge,
  controls,
  data,
  view,
  onViewChange,
  zoom,
  onZoom,
  onResetZoom,
  isLoading,
  error,
  onRetry,
  onCancelLoad,
  notice,
  emptyMessage,
}: {
  title: string;
  /** A small label next to the title (the data source). */
  badge?: string;
  /** The range pills, rendered on the right of the header. */
  controls?: ReactNode;
  data: BandwidthData;
  view: BandwidthView;
  onViewChange: (view: BandwidthView) => void;
  zoom: ChartZoom | null;
  onZoom: (zoom: ChartZoom) => void;
  onResetZoom: () => void;
  /** A request is in flight (the first load or a re-query). */
  isLoading: boolean;
  /** The failure of the request, when it failed. */
  error?: string | null;
  onRetry?: () => void;
  /** Stops the request in flight (the overlay's Cancel, and Escape). */
  onCancelLoad?: () => void;
  /**
   * The notice of a load that did not land (cancelled, or failed with the
   * previous chart kept). Without it, a failure gets the plain notice below.
   */
  notice?: FilterLoadNotice | null;
  emptyMessage: string;
}) {
  const { kind, series } = useMemo(() => bandwidthSeries(data, view), [data, view]);

  return (
    <div className="rounded-lg border border-border bg-bg-card p-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h3 className="text-xs font-semibold text-text">{title}</h3>
          {badge ? (
            <span className="rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-accent-text">
              {badge}
            </span>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <BandwidthViewToggle view={view} onViewChange={onViewChange} />
          {controls}
        </div>
      </div>
      <ZoomableChart
        timestamps={data.timestamps}
        zoom={zoom}
        onZoom={onZoom}
        onReset={onResetZoom}
      >
        <TimeSeriesChart
          timestamps={data.timestamps}
          series={series}
          kind={kind}
          isLoading={isLoading}
          showHoverReadout
          // A failed request is said to have failed. Without the notice the
          // chart fell back to its empty message, which reads as "this
          // interface carried no traffic".
          emptyMessage={
            error
              ? 'The chart could not be loaded.'
              : notice && !isLoading && data.timestamps.length === 0
                ? 'Load cancelled.'
                : emptyMessage
          }
          onCancelLoad={onCancelLoad}
          notice={
            notice !== undefined
              ? notice
              : error
                ? { message: `This range failed to load: ${error}`, onRetry }
                : null
          }
        />
      </ZoomableChart>
    </div>
  );
}
