import type React from 'react';
import { Gauge } from '@/components/ui/gauge';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { SensorPanel } from '@/components/devices/sensor-panel';
import { ZoomableChart, ZoomChip } from '@/components/devices/zoomable-chart';
import type { ChartSeries } from '@/lib/chart';
import type { ChartZoom } from '@/lib/device-charts';
import type { DeviceSensor, DeviceSystemStatus } from '@/lib/device-detail';
import type { FilterLoadNotice } from '@/lib/filter-load';

/**
 * The three telemetry charts share one hover cursor, as they did in the
 * classic console: pointing at a CPU spike shows the traffic and the CPU
 * breakdown at the same moment.
 */
const TELEMETRY_SYNC_KEY = 'device-telemetry';

export interface DeviceOverviewCharts {
  timestamps: number[];
  overview: ChartSeries[];
  network: ChartSeries[];
  cpu: ChartSeries[];
}

/**
 * The tier above the device page's tabs.
 *
 * V1 drew the gauges and the three telemetry charts ABOVE the tabs, on the
 * device page itself (web/admin/device-detail.html:111-184). V2 put them in
 * the Resources tab and only fetched them when that tab opened, so the
 * numbers a device page is opened for were one click away and the first
 * paint of the page was empty.
 *
 * The charts are therefore fetched as soon as the page loads and rendered
 * here, above the tab bar.
 */
export function DeviceOverviewPanels({
  status,
  sensors,
  charts,
  isLoading,
  error,
  onRetry,
  onCancelLoad,
  notice = null,
  failedEmptyMessage,
  zoom = null,
  onZoom,
  onResetZoom,
}: {
  status: DeviceSystemStatus | null | undefined;
  sensors: DeviceSensor[];
  charts: DeviceOverviewCharts;
  isLoading: boolean;
  /** The failure of the history query, when it failed. */
  error?: string | null;
  /** Re-run the failed history query. */
  onRetry?: () => void;
  /** Stops the history request (the overlay's Cancel, and Escape). */
  onCancelLoad?: () => void;
  /** A load that did not land, shown once over the first chart. */
  notice?: FilterLoadNotice | null;
  /** Replaces the charts' "no history" text when the load was cancelled. */
  failedEmptyMessage?: string;
  /**
   * The zoom window the three charts share, or null for the range preset.
   * A drag on ANY of the three re-queries the history for that window.
   */
  zoom?: ChartZoom | null;
  onZoom?: (zoom: ChartZoom) => void;
  onResetZoom?: () => void;
}) {
  const cpuUsage = Number(status?.cpu_usage ?? 0);
  const memoryUsage = Number(status?.memory_usage ?? 0);
  // A device that reports no filesystem has no disk gauge: 0% would claim an
  // empty disk nobody measured.
  const hasDisk = Number(status?.disk_total ?? 0) > 0 || Number(status?.disk_usage ?? 0) > 0;
  const diskUsage = Number(status?.disk_usage ?? 0);

  /** One chart, zoomable when the page handles the zoom. */
  const zoomable = (chart: React.ReactNode) =>
    onZoom && onResetZoom ? (
      <ZoomableChart
        timestamps={charts.timestamps}
        zoom={zoom}
        onZoom={onZoom}
        onReset={onResetZoom}
        hideChip
      >
        {chart}
      </ZoomableChart>
    ) : (
      chart
    );

  return (
    <div className="space-y-4">
      {status ? (
        <div className={`grid grid-cols-1 gap-4 ${hasDisk ? 'md:grid-cols-4' : 'md:grid-cols-3'}`}>
          <div className="rounded-xl border border-border bg-bg-card p-4">
            <div className="text-xs text-text-dim">CPU Utilization</div>
            <div className="mt-1">
              <Gauge value={cpuUsage} max={100} size={72} />
            </div>
          </div>
          <div className="rounded-xl border border-border bg-bg-card p-4">
            <div className="text-xs text-text-dim">Memory Utilization</div>
            <div className="mt-1">
              <Gauge value={memoryUsage} max={100} size={72} />
            </div>
          </div>
          {hasDisk ? (
            <div className="rounded-xl border border-border bg-bg-card p-4">
              <div className="text-xs text-text-dim">Disk Utilization</div>
              <div className="mt-1">
                <Gauge value={diskUsage} max={100} size={72} />
              </div>
            </div>
          ) : null}
          <div className="rounded-xl border border-border bg-bg-card p-4">
            <div className="text-xs text-text-dim">Hardware Sensors</div>
            <div className="text-2xl font-mono font-bold text-text mt-1">{sensors.length}</div>
          </div>
        </div>
      ) : (
        // No system_status row yet. A gauge reading 0% would say "idle",
        // which is a different claim from "the collector has not reported".
        <div className="rounded-xl border border-border bg-bg-card p-4 text-xs text-text-dim">
          Awaiting data from the collector — the gauges and the charts appear as soon as a
          collector reports a system status for this device.
        </div>
      )}

      {/*
        Above the error too: a zoom window whose request failed must still
        offer the way back to the range preset.
      */}
      {zoom && onResetZoom ? <ZoomChip zoom={zoom} onReset={onResetZoom} /> : null}

      {error ? (
        // A failed history query is an ERROR, not an empty chart: the
        // operator must be able to tell "no telemetry" from "the request
        // failed".
        <div
          role="alert"
          className="flex flex-wrap items-center gap-3 rounded-xl border border-sig-crit/40 bg-sig-crit/10 p-4 text-xs text-sig-crit-text"
        >
          <span className="min-w-0 flex-1">The telemetry history could not be loaded: {error}</span>
          {onRetry ? (
            <button
              type="button"
              onClick={onRetry}
              className="rounded border border-sig-crit/40 bg-bg-panel px-2.5 py-1 font-semibold text-text"
            >
              Retry
            </button>
          ) : null}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <div className="rounded-xl border border-border bg-bg-card p-4">
              {zoomable(
                <TimeSeriesChart
                  title="System Overview"
                  timestamps={charts.timestamps}
                  series={charts.overview}
                  kind="percent"
                  isLoading={isLoading}
                  onCancelLoad={onCancelLoad}
                  notice={notice}
                  showHoverReadout
                  syncKey={TELEMETRY_SYNC_KEY}
                  seriesToggle
                  emptyMessage={failedEmptyMessage ?? 'No status history in this range.'}
                />,
              )}
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-4">
              {zoomable(
                <TimeSeriesChart
                  title="Network Throughput"
                  timestamps={charts.timestamps}
                  series={charts.network}
                  kind="bps"
                  isLoading={isLoading}
                  onCancelLoad={onCancelLoad}
                  showHoverReadout
                  syncKey={TELEMETRY_SYNC_KEY}
                  seriesToggle
                  emptyMessage={failedEmptyMessage ?? 'No network history in this range.'}
                />,
              )}
            </div>
          </div>

          <div>
            <div className="rounded-xl border border-border bg-bg-card p-4">
              {zoomable(
                <TimeSeriesChart
                  title="CPU Breakdown"
                  timestamps={charts.timestamps}
                  series={charts.cpu}
                  kind="percent"
                  isLoading={isLoading}
                  onCancelLoad={onCancelLoad}
                  showHoverReadout
                  syncKey={TELEMETRY_SYNC_KEY}
                  seriesToggle
                  emptyMessage={failedEmptyMessage ?? 'This device does not report a CPU breakdown.'}
                />,
              )}
            </div>
          </div>
        </>
      )}

      {/* Not inside the history branch: the sensors come with the device
          detail, so a failed history request must not hide them. */}
      <SensorPanel sensors={sensors} />
    </div>
  );
}
