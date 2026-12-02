import { Gauge } from '@/components/ui/gauge';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { SensorPanel } from '@/components/devices/sensor-panel';
import type { ChartSeries } from '@/lib/chart';
import type { DeviceSensor, DeviceSystemStatus } from '@/lib/device-detail';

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
}: {
  status: DeviceSystemStatus | null | undefined;
  sensors: DeviceSensor[];
  charts: DeviceOverviewCharts;
  isLoading: boolean;
  /** The failure of the history query, when it failed. */
  error?: string | null;
}) {
  const cpuUsage = Number(status?.cpu_usage ?? 0);
  const memoryUsage = Number(status?.memory_usage ?? 0);

  return (
    <div className="space-y-4">
      {status ? (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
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

      {error ? (
        // A failed history query is an ERROR, not an empty chart: the
        // operator must be able to tell "no telemetry" from "the request
        // failed".
        <div
          role="alert"
          className="rounded-xl border border-sig-crit/40 bg-sig-crit/10 p-4 text-xs text-sig-crit-text"
        >
          The telemetry history could not be loaded: {error}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <div className="rounded-xl border border-border bg-bg-card p-4">
              <TimeSeriesChart
                title="System Overview"
                timestamps={charts.timestamps}
                series={charts.overview}
                kind="percent"
                isLoading={isLoading}
                emptyMessage="No status history in this range."
              />
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-4">
              <TimeSeriesChart
                title="Network Throughput"
                timestamps={charts.timestamps}
                series={charts.network}
                kind="bps"
                isLoading={isLoading}
                emptyMessage="No network history in this range."
              />
            </div>
          </div>

          <div>
            <div className="rounded-xl border border-border bg-bg-card p-4">
              <TimeSeriesChart
                title="CPU Breakdown"
                timestamps={charts.timestamps}
                series={charts.cpu}
                kind="percent"
                isLoading={isLoading}
                emptyMessage="This device does not report a CPU breakdown."
              />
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
