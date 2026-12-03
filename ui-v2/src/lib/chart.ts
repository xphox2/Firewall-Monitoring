export interface ChartSeries {
  label: string;
  color: string;
  values: Array<number | null>;
  draw?: 'line' | 'bars';
  kind?: ChartKind;
  scale?: string;
}

export type ChartKind = 'percent' | 'bps' | 'bytes' | 'count';

/** Median gap between buckets, in seconds. 0 when the series is too short. */
export function bucketSeconds(timestamps: number[]): number {
  if (timestamps.length < 2) return 0;
  const diffs: number[] = [];
  for (let i = 1; i < timestamps.length; i += 1) diffs.push(timestamps[i]! - timestamps[i - 1]!);
  diffs.sort((a, b) => a - b);
  const median = diffs[Math.floor(diffs.length / 2)] ?? 0;
  return median > 0 ? median / 1000 : 0;
}

/**
 * Interface/VPN buckets carry the bytes moved IN each bucket, not a rate.
 * Divide by the bucket span so the chart shows throughput at every range
 * (a 5-minute bucket and a 1-day bucket then share the same y unit).
 */
export function toBitsPerSecond(
  values: Array<number | null>,
  seconds: number,
): Array<number | null> {
  if (!seconds) return values.map(() => null);
  return values.map((v) => (v == null ? null : (v * 8) / seconds));
}

/**
 * Interface charts carry CUMULATIVE octet counters averaged per bucket, not
 * per-bucket deltas. Throughput is the consecutive-bucket delta (clamped at 0
 * across counter resets/wraps) over the actual interval — the same rule the
 * classic console uses. Using the raw value plots a rising staircase.
 */
export function counterDeltasToBps(
  values: Array<number | null>,
  timestampsMs: number[],
): Array<number | null> {
  const out: Array<number | null> = [];
  for (let i = 0; i < values.length; i += 1) {
    const current = values[i];
    const previous = i > 0 ? values[i - 1] : null;
    if (i === 0 || current == null || previous == null) {
      out.push(null);
      continue;
    }
    const seconds = (timestampsMs[i]! - timestampsMs[i - 1]!) / 1000;
    if (!(seconds > 0)) {
      out.push(null);
      continue;
    }
    const delta = Math.max(0, current - previous);
    out.push((delta * 8) / seconds);
  }
  return out;
}

export function formatBitsPerSecond(value: number): string {
  if (!Number.isFinite(value)) return '—';
  if (value >= 1e12) return `${(value / 1e12).toFixed(2)} Tbps`;
  if (value >= 1e9) return `${(value / 1e9).toFixed(1)} Gbps`;
  if (value >= 1e6) return `${(value / 1e6).toFixed(1)} Mbps`;
  if (value >= 1e3) return `${(value / 1e3).toFixed(1)} Kbps`;
  return `${Math.round(value)} bps`;
}

export function formatAxisValue(value: number, kind: ChartKind): string {
  if (!Number.isFinite(value)) return '';
  if (kind === 'percent') return `${Math.round(value)}%`;
  if (kind === 'count') {
    if (Math.abs(value) >= 1e6) return `${(value / 1e6).toFixed(1)}M`;
    if (Math.abs(value) >= 1e3) return `${(value / 1e3).toFixed(0)}K`;
    return String(Math.round(value));
  }
  if (kind === 'bps') {
    if (Math.abs(value) >= 1e12) return `${(value / 1e12).toFixed(2)}T`;
    if (Math.abs(value) >= 1e9) return `${(value / 1e9).toFixed(1)}G`;
    if (Math.abs(value) >= 1e6) return `${(value / 1e6).toFixed(0)}M`;
    if (Math.abs(value) >= 1e3) return `${(value / 1e3).toFixed(0)}K`;
    return `${Math.round(value)}`;
  }
  if (Math.abs(value) >= 1e12) return `${(value / 1e12).toFixed(2)}TB`;
  if (Math.abs(value) >= 1e9) return `${(value / 1e9).toFixed(1)}GB`;
  if (Math.abs(value) >= 1e6) return `${(value / 1e6).toFixed(0)}MB`;
  if (Math.abs(value) >= 1e3) return `${(value / 1e3).toFixed(0)}KB`;
  return `${Math.round(value)}B`;
}

export function formatValue(value: number | null, kind: ChartKind): string {
  if (value == null || !Number.isFinite(value)) return '—';
  if (kind === 'percent') return `${value.toFixed(1)}%`;
  if (kind === 'count') return `${Math.round(value)}`;
  if (kind === 'bps') return formatBitsPerSecond(value);
  return formatAxisValue(value, 'bytes');
}

/** Resolves a series' effective unit kind, defaulting to the chart's kind. */
export function seriesKind(series: Pick<ChartSeries, 'kind'>, chartKind: ChartKind): ChartKind {
  return series.kind ?? chartKind;
}

/** Zero-anchored y-scale bounds (`beginAtZero`) for bar series. */
export function zeroAnchoredRange(dataMax: number | null | undefined): [number, number] {
  const hi =
    typeof dataMax === 'number' && Number.isFinite(dataMax) && dataMax > 0
      ? dataMax + dataMax / 10
      : 1;
  return [0, hi];
}

/** The tops a percent axis snaps up to, so ticks land on whole numbers. */
const PERCENT_TOPS = [5, 10, 15, 20, 25, 30, 40, 50, 60, 70, 80, 90, 100];

/**
 * The y range of a percent chart, as the classic console drew it.
 *
 * The floor is always 0: a percentage floating on a non-zero baseline reads
 * as "0% here" where the value is 85%. The top fits the visible data with 15%
 * headroom, snapped up to a round number (at least 5, so a flat-zero chart
 * still has an axis), and snaps to 100 near saturation, where an operator
 * expects a full axis. uPlot hands over the max of the SHOWN series only, so
 * hiding a high series from the legend lets the low ones fill the chart.
 * A value above 100 (several cores summed) is not clipped.
 */
export function percentRange(dataMax: number | null | undefined): [number, number] {
  if (typeof dataMax !== 'number' || !Number.isFinite(dataMax)) return [0, 100];
  if (dataMax > 100) return [0, Math.ceil(dataMax / 10) * 10];
  if (dataMax > 85) return [0, 100];
  const raw = Math.max(5, dataMax * 1.15);
  return [0, PERCENT_TOPS.find((top) => raw <= top) ?? 100];
}

/**
 * Which series are shown after a click on one of them in the legend.
 *
 * The classic console's legend isolated: a click shows only that series, and
 * a click while it is already the only one shown brings every series back.
 * Ctrl/Cmd-click toggles just that one. At least one series always stays
 * shown, so the chart can never go blank from the legend.
 */
export function legendClick(shown: boolean[], index: number, toggleOnly: boolean): boolean[] {
  if (index < 0 || index >= shown.length) return shown;
  if (toggleOnly) {
    const next = shown.map((on, i) => (i === index ? !on : on));
    return next.some(Boolean) ? next : shown;
  }
  const othersShown = shown.some((on, i) => i !== index && on);
  return shown.map((_, i) => (othersShown ? i === index : true));
}

/** Converts a `#rrggbb` or `rgb(r, g, b)` colour to `rgba(r, g, b, alpha)` for bar fills. */
export function colorWithAlpha(color: string, alpha: number): string {
  const trimmed = color.trim();
  const hex6 = /^#([0-9a-fA-F]{6})$/.exec(trimmed);
  if (hex6) {
    const raw = hex6[1]!;
    const r = parseInt(raw.slice(0, 2), 16);
    const g = parseInt(raw.slice(2, 4), 16);
    const b = parseInt(raw.slice(4, 6), 16);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }
  const rgb = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/.exec(trimmed);
  if (rgb) {
    return `rgba(${rgb[1]}, ${rgb[2]}, ${rgb[3]}, ${alpha})`;
  }
  return trimmed;
}

/** Numeric coercion for JSON values that may be null/strings. */
export function numOrNull(value: unknown): number | null {
  if (value == null || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}
