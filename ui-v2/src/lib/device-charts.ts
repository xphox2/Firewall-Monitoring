/**
 * Pure helpers for the device page's charts.
 *
 * Two things V1 had on every device chart and V2 did not:
 *
 *   - the drag-to-zoom RE-QUERY: a range dragged on the chart is sent back to
 *     the server as `?from=&to=` (epoch milliseconds), so the sub-window is
 *     served at a finer bucket size instead of being stretched from the
 *     buckets already on screen (cmd/api/static/js/admin-device-detail-charts.js
 *     and admin-bw-chart.js). Every chart endpoint of the device page accepts
 *     the pair: status-history (internal/api/handlers/handlers_devices.go —
 *     GetDeviceStatusHistory), the interface chart and its sFlow sibling
 *     (GetInterfaceChart / GetInterfaceSFlowChart, through
 *     httputil.ParseChartWindow) and the tunnel group chart
 *     (handlers_connections.go — GetVPNGroupChart);
 *   - the three bandwidth views of the interface and tunnel charts:
 *     Throughput (a rate), Transfer (the bytes moved in each bucket) and
 *     Combined (both, the bytes on a second axis).
 */

import { counterDeltasToBps, toBitsPerSecond, bucketSeconds, type ChartKind, type ChartSeries } from './chart';

/** A zoom window, in epoch milliseconds. */
export interface ChartZoom {
  from: number;
  to: number;
}

/** The shortest window a drag may select. Anything shorter is a click. */
export const MIN_ZOOM_SPAN_MS = 60_000;

/**
 * The query string of a chart request: the zoom window when there is one,
 * the range preset otherwise.
 */
export function chartWindowQuery(range: string, zoom: ChartZoom | null | undefined): string {
  if (zoom && zoom.from > 0 && zoom.to > zoom.from) {
    return `from=${Math.floor(zoom.from)}&to=${Math.floor(zoom.to)}`;
  }
  return `range=${encodeURIComponent(range)}`;
}

/**
 * The window a drag selected.
 *
 * `fracLo` / `fracHi` are the two ends of the drag as a fraction of the plot
 * width (0 = the first bucket, 1 = the last one). The window is null when
 * the selection is too short to mean anything, so a click is never a zoom.
 * The upper bound is clamped to `now`: the server refuses a window that ends
 * in the future.
 */
export function zoomFromSelection(
  timestamps: number[],
  fracLo: number,
  fracHi: number,
  now: number = Date.now(),
): ChartZoom | null {
  if (!timestamps || timestamps.length < 2) return null;
  const first = timestamps[0]!;
  const last = timestamps[timestamps.length - 1]!;
  const span = last - first;
  if (!(span > 0)) return null;
  const clamp = (f: number) => Math.max(0, Math.min(1, f));
  const lo = clamp(Math.min(fracLo, fracHi));
  const hi = clamp(Math.max(fracLo, fracHi));
  const from = Math.floor(first + lo * span);
  const to = Math.min(Math.ceil(first + hi * span), now);
  if (to - from < MIN_ZOOM_SPAN_MS) return null;
  return { from, to };
}

/** The three views of a bandwidth chart (V1: admin-bw-chart.js — MODES). */
export type BandwidthView = 'rate' | 'total' | 'mix';

export const BANDWIDTH_VIEWS: ReadonlyArray<{ value: BandwidthView; label: string; hint: string }> = [
  { value: 'rate', label: 'Throughput', hint: 'The average rate in each bucket' },
  { value: 'total', label: 'Transfer', hint: 'The bytes moved in each bucket' },
  { value: 'mix', label: 'Combined', hint: 'The rate, with the bytes per bucket on a second axis' },
];

/**
 * The bytes moved in each bucket, from CUMULATIVE counters.
 *
 * interface_stats rows are cumulative octet counters, so the bytes of a
 * bucket are the difference to the bucket before it. A counter that went
 * backwards (a reboot or a wrap) is clamped to 0, as the rate helper does,
 * and the first bucket has no predecessor so it has no value.
 */
export function counterDeltas(values: Array<number | null>): Array<number | null> {
  const out: Array<number | null> = [];
  for (let i = 0; i < values.length; i += 1) {
    const current = values[i];
    const previous = i > 0 ? values[i - 1] : null;
    if (i === 0 || current == null || previous == null) {
      out.push(null);
      continue;
    }
    out.push(Math.max(0, current - previous));
  }
  return out;
}

/** The per-bucket numbers a bandwidth chart is drawn from. */
export interface BandwidthData {
  /** Epoch milliseconds, one per bucket. */
  timestamps: number[];
  /** Bits per second. */
  inRate: Array<number | null>;
  outRate: Array<number | null>;
  /** Bytes moved in the bucket. */
  inBytes: Array<number | null>;
  outBytes: Array<number | null>;
}

/**
 * The bandwidth numbers of an INTERFACE chart.
 *
 * The rows carry cumulative counters (see counterDeltas), so both the rate
 * and the per-bucket bytes are derived from consecutive rows.
 */
export function interfaceBandwidth(
  rows: Array<{ bucket_ms?: unknown; in_bytes?: unknown; out_bytes?: unknown }>,
): BandwidthData {
  const list = rows ?? [];
  const timestamps = list.map((r) => Number(r.bucket_ms) || 0);
  const inCounter = list.map((r) => num(r.in_bytes));
  const outCounter = list.map((r) => num(r.out_bytes));
  return {
    timestamps,
    inRate: counterDeltasToBps(inCounter, timestamps),
    outRate: counterDeltasToBps(outCounter, timestamps),
    inBytes: counterDeltas(inCounter),
    outBytes: counterDeltas(outCounter),
  };
}

/**
 * The bandwidth numbers of a TUNNEL chart.
 *
 * The tunnel endpoints already return the bytes moved IN each bucket (the
 * server computes the deltas), so the bytes are the rows' own values and the
 * rate is those bytes over the bucket span.
 */
export function tunnelBandwidth(
  rows: Array<{ bucket_ms?: unknown; in_bytes?: unknown; out_bytes?: unknown }>,
): BandwidthData {
  const list = rows ?? [];
  const timestamps = list.map((r) => Number(r.bucket_ms) || 0);
  const seconds = bucketSeconds(timestamps);
  const inBytes = list.map((r) => num(r.in_bytes));
  const outBytes = list.map((r) => num(r.out_bytes));
  return {
    timestamps,
    inRate: toBitsPerSecond(inBytes, seconds),
    outRate: toBitsPerSecond(outBytes, seconds),
    inBytes,
    outBytes,
  };
}

const IN_COLOUR = 'var(--fwmon-series-1)';
const OUT_COLOUR = 'var(--fwmon-series-3)';

/**
 * The series of a bandwidth chart in one of its three views.
 *
 * `kind` is the unit of the chart's LEFT axis. In the Combined view the
 * bytes ride on their own right-hand scale, so a bar of a few megabytes is
 * not flattened by a rate in the hundreds of megabits.
 */
export function bandwidthSeries(
  data: BandwidthData,
  view: BandwidthView,
): { kind: ChartKind; series: ChartSeries[] } {
  const rate: ChartSeries[] = [
    { label: 'In', color: IN_COLOUR, values: data.inRate },
    { label: 'Out', color: OUT_COLOUR, values: data.outRate },
  ];
  if (view === 'rate') return { kind: 'bps', series: rate };
  if (view === 'total') {
    return {
      kind: 'bytes',
      series: [
        { label: 'In', color: IN_COLOUR, values: data.inBytes, draw: 'bars' },
        { label: 'Out', color: OUT_COLOUR, values: data.outBytes, draw: 'bars' },
      ],
    };
  }
  return {
    kind: 'bps',
    series: [
      { label: 'In rate', color: IN_COLOUR, values: data.inRate },
      { label: 'Out rate', color: OUT_COLOUR, values: data.outRate },
      {
        label: 'In bytes',
        color: IN_COLOUR,
        values: data.inBytes,
        draw: 'bars',
        kind: 'bytes',
        scale: 'bytes',
      },
      {
        label: 'Out bytes',
        color: OUT_COLOUR,
        values: data.outBytes,
        draw: 'bars',
        kind: 'bytes',
        scale: 'bytes',
      },
    ],
  };
}

function num(value: unknown): number | null {
  if (value == null || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}
