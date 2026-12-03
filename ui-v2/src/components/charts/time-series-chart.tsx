import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import type React from 'react';
import uPlot from 'uplot';
import 'uplot/dist/uPlot.min.css';
import { useTheme } from '@/lib/theme';
import {
  colorWithAlpha,
  formatAxisValue,
  formatValue,
  legendClick,
  percentRange,
  seriesKind,
  zeroAnchoredRange,
  type ChartKind,
  type ChartSeries,
} from '@/lib/chart';
import {
  formatShortDateTime,
  getDisplayTimezone,
  getDisplayTimezoneVersion,
  subscribeDisplayTimezone,
} from '@/lib/utils';
import { isSupportedTimezone } from '@/lib/display-timezone';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';

export interface TimeSeriesChartProps {
  /** Epoch milliseconds, one per point. */
  timestamps: number[];
  series: ChartSeries[];
  kind: ChartKind;
  title?: string;
  height?: number;
  isLoading?: boolean;
  emptyMessage?: string;
  /**
   * Connect null values across a gap. Default true; pass false when a null
   * means "the probe failed" and drawing through it would hide an outage.
   */
  spanGaps?: boolean;
  /** Opt-in cursor readout showing the hovered bucket time and per-series values. */
  showHoverReadout?: boolean;
  /**
   * Cancels the load in flight. With it, the loading overlay (and the first
   * "Loading chart…" placeholder) offers Cancel, and Escape cancels too.
   */
  onCancelLoad?: () => void;
  /**
   * A notice shown OVER the chart that is kept on screen: the reload failed,
   * or the new range has no data. The previous chart stays so the operator
   * does not lose their place.
   */
  notice?: { message: string; onRetry?: () => void; onDismiss?: () => void } | null;
  /**
   * Charts given the same key share one hover cursor: pointing at a time on
   * one shows the same moment (and its readout) on the others. Charts with
   * no key are independent, as before.
   */
  syncKey?: string;
  /**
   * The legend entries become buttons: a click shows only that series (a
   * second click brings every series back), Ctrl/Cmd-click toggles one.
   */
  seriesToggle?: boolean;
}

/**
 * The zone the x axis is drawn in, or undefined for the browser's own.
 *
 * uPlot draws its time axis in the BROWSER's zone unless it is handed a
 * `tzDate`. The hover readout already used the console's display timezone,
 * so the ticks and the readout disagreed by the operator's UTC offset.
 */
export function chartAxisTimezone(tz: string | null | undefined): string | undefined {
  if (!tz || tz === 'local') return undefined;
  return isSupportedTimezone(tz) ? tz : undefined;
}

function cssVar(name: string, fallback: string): string {
  try {
    const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return value || fallback;
  } catch {
    return fallback;
  }
}

/**
 * Resolve a colour that may be a CSS-variable reference.
 *
 * A series colour can be written as `var(--fwmon-series-1)` instead of a
 * hardcoded hex. The canvas cannot resolve a `var()`, so it is resolved
 * here — and this component already re-reads the variables when the theme
 * changes, so the canvas follows the theme too.
 *
 * The theme defines eight series colours for exactly this purpose
 * (`--fwmon-series-1..8`), and the charts were ignoring them in favour of
 * hardcoded hex values, so a chart looked the same in both themes.
 */
function resolveColour(value: string, fallback: string): string {
  const match = /^var\(\s*(--[\w-]+)\s*\)$/.exec(String(value ?? '').trim());
  if (!match) return value;
  return cssVar(match[1]!, fallback);
}

/**
 * uPlot wrapper used by every V2 time-series chart. The classic console uses
 * uPlot too, so the axis/grid palette and interaction model stay identical
 * without adding a second charting engine to the bundle. Supports line and bar
 * series, secondary right-hand scales, per-series units, zero-anchored bar
 * scales, and an opt-in cursor hover readout.
 */
export function TimeSeriesChart({
  timestamps,
  series,
  kind,
  title,
  height = 220,
  isLoading = false,
  emptyMessage = 'No data in this range.',
  spanGaps = true,
  showHoverReadout = false,
  onCancelLoad,
  notice = null,
  syncKey,
  seriesToggle = false,
}: TimeSeriesChartProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const loadHostRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<uPlot | null>(null);
  const { theme } = useTheme();
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  // Series hidden from the legend, by label: kept across a reload of the
  // data (a poll, a new range), as the classic console's legend did.
  const [hidden, setHidden] = useState<ReadonlySet<string>>(() => new Set());
  const hiddenRef = useRef(hidden);
  hiddenRef.current = hidden;
  // Redraw when the display timezone changes, so the ticks follow the
  // setting without a reload.
  useSyncExternalStore(subscribeDisplayTimezone, getDisplayTimezoneVersion);
  const axisTimezone = chartAxisTimezone(getDisplayTimezone());

  const hasData = timestamps.length > 0 && series.some((s) => s.values.some((v) => v != null));

  useEffect(() => {
    setHoverIdx(null);
    const host = hostRef.current;
    if (!host || !hasData) {
      chartRef.current?.destroy();
      chartRef.current = null;
      return;
    }

    const draw = () => {
      const width = host.clientWidth;
      if (width < 40) return; // hidden tab: wait for a resize
      chartRef.current?.destroy();
      const axis = cssVar('--fwmon-axis-stroke', '#828d99');
      const grid = cssVar('--fwmon-grid-stroke', '#1c222b');
      const tick = cssVar('--fwmon-tick-stroke', '#2a313b');
      const font = '11px "JetBrains Mono", ui-monospace, monospace';

      const data: uPlot.AlignedData = [
        timestamps.map((t) => Math.floor(t / 1000)),
        ...series.map((s) => s.values),
      ];

      const scales: uPlot.Scales = { x: { time: true } };
      const scaleKinds = new Map<string, ChartKind>();
      const barScales = new Set<string>();
      for (const s of series) {
        const sc = s.scale || 'y';
        if (!scaleKinds.has(sc)) {
          scaleKinds.set(sc, seriesKind(s, kind));
        }
        if (s.draw === 'bars') {
          barScales.add(sc);
        }
      }
      if (!scaleKinds.has('y')) {
        scaleKinds.set('y', kind);
      }

      for (const sc of scaleKinds.keys()) {
        scales[sc] = barScales.has(sc)
          ? { auto: true, range: (_u, _min, max) => zeroAnchoredRange(max) }
          : scaleKinds.get(sc) === 'percent'
            ? { auto: true, range: (_u, _min, max) => percentRange(max) }
            : { auto: true };
      }

      const leftKind = scaleKinds.get('y') ?? kind;
      const axes: uPlot.Axis[] = [
        {
          stroke: axis,
          font,
          size: 28,
          grid: { stroke: grid, width: 1 },
          ticks: { stroke: tick, width: 1, size: 4 },
          space: 60,
        },
        {
          scale: 'y',
          stroke: axis,
          font,
          size: 56,
          grid: { stroke: grid, width: 1 },
          ticks: { stroke: tick, width: 1, size: 4 },
          values: (_u, values) => values.map((v) => formatAxisValue(v, leftKind)),
        },
      ];

      for (const [sc, scKind] of scaleKinds.entries()) {
        if (sc === 'y') continue;
        axes.push({
          scale: sc,
          side: 1,
          stroke: axis,
          font,
          size: 60,
          grid: { show: false },
          ticks: { stroke: tick, width: 1, size: 4 },
          values: (_u, values) => values.map((v) => formatAxisValue(v, scKind)),
        });
      }

      const barsBuilder = uPlot.paths?.bars ? uPlot.paths.bars({ size: [0.6, 48] }) : undefined;
      const multiSeries = series.length > 1;

      chartRef.current = new uPlot(
        {
          width,
          height,
          padding: [8, 8, 0, 0],
          legend: { show: false },
          // The x axis in the console's display timezone (ticks AND the day
          // boundaries uPlot picks), not the browser's.
          ...(axisTimezone
            ? { tzDate: (ts: number) => uPlot.tzDate(new Date(ts * 1e3), axisTimezone) }
            : {}),
          cursor: {
            ...(syncKey ? { sync: { key: syncKey } } : {}),
            // No drag-zoom yet: a local zoom with no refetch would look like a
            // date-range change and silently stop following the pills.
            drag: { x: false, y: false },
            // In uPlot's runtime (`initCursorPt`), `cursor.points.show` must return
            // an `HTMLElement` to mount `.u-cursor-pt`; passing boolean `true`
            // replaces uPlot's default `cursorPointShow` with `() => true` and
            // creates no marker. Returning a `div` only for line series mounts a
            // hover-only marker on lines while `series[i].points.show: false`
            // suppresses static markers on every bucket.
            points: showHoverReadout
              ? {
                  show: (_u, seriesIdx) => {
                    const cfg = series[seriesIdx - 1];
                    if (!cfg || cfg.draw === 'bars') {
                      return false as unknown as HTMLElement;
                    }
                    return document.createElement('div');
                  },
                  size: 7,
                }
              : { show: false },
          },
          hooks: showHoverReadout
            ? {
                setCursor: [
                  (u) => {
                    const idx = u.cursor.idx;
                    setHoverIdx(idx != null && idx >= 0 && idx < timestamps.length ? idx : null);
                  },
                ],
              }
            : undefined,
          scales,
          axes,
          series: [
            {},
            ...series.map((s) => {
              const resolved = resolveColour(s.color, '#4c8dff');
              const sc = s.scale || 'y';
              const show = !(seriesToggle && hiddenRef.current.has(s.label));
              if (s.draw === 'bars' && barsBuilder) {
                return {
                  show,
                  label: s.label,
                  scale: sc,
                  stroke: resolved,
                  fill: colorWithAlpha(resolved, multiSeries ? 0.28 : 0.55),
                  width: multiSeries ? 0 : 1,
                  paths: barsBuilder,
                  points: { show: false },
                };
              }
              return {
                show,
                label: s.label,
                scale: sc,
                stroke: resolved,
                width: 1.5,
                points: { show: false },
                spanGaps,
              };
            }),
          ],
        },
        data,
        host,
      );
    };

    // Defer the first paint by a frame: ThemeProvider applies data-theme in its
    // own effect (parent effects run after child effects), so reading the CSS
    // variables synchronously here would pick up the previous theme's colors.
    let frame = requestAnimationFrame(() => draw());
    const observer = new ResizeObserver(() => {
      const width = host.clientWidth;
      if (width < 40) return; // hidden tab
      if (chartRef.current) {
        chartRef.current.setSize({ width, height });
        return;
      }
      // First visible layout: schedule (never draw inline) so the parent
      // ThemeProvider effect has applied data-theme before colors are read.
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => draw());
    });
    observer.observe(host);

    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
      chartRef.current?.destroy();
      chartRef.current = null;
    };
  }, [
    timestamps,
    series,
    kind,
    height,
    hasData,
    theme,
    spanGaps,
    showHoverReadout,
    axisTimezone,
    syncKey,
    seriesToggle,
  ]);

  // A legend click shows or hides series on the chart that is drawn, without
  // a redraw: uPlot rescales to the shown series (so hiding a high series
  // lets the low ones fill a percent chart).
  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || !seriesToggle) return;
    series.forEach((s, i) => {
      const show = !hidden.has(s.label);
      if (chart.series[i + 1]?.show !== show) chart.setSeries(i + 1, { show });
    });
  }, [hidden, series, seriesToggle]);

  const onLegendClick = (index: number, event: React.MouseEvent) => {
    const shown = series.map((s) => !hidden.has(s.label));
    const next = legendClick(shown, index, event.ctrlKey || event.metaKey);
    setHidden(new Set(series.filter((_, i) => !next[i]).map((s) => s.label)));
  };
  const toggleable = seriesToggle && series.length > 1;

  const activeIdx =
    showHoverReadout && hoverIdx != null && hoverIdx >= 0 && hoverIdx < timestamps.length
      ? hoverIdx
      : null;

  return (
    <div className="space-y-2">
      {(title || series.length > 0) && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          {title && <div className="text-xs font-semibold text-text">{title}</div>}
          <div className="flex flex-wrap items-center gap-3">
            {activeIdx !== null ? (
              <span
                data-testid="chart-hover-readout"
                className="font-mono text-[11px] text-text-dim tabular-nums"
              >
                {formatShortDateTime(new Date(timestamps[activeIdx]!).toISOString())}
              </span>
            ) : null}
            {series.map((s, i) => {
              const sKind = seriesKind(s, kind);
              const val =
                activeIdx !== null
                  ? (s.values[activeIdx] ?? null)
                  : s.values.length
                    ? (s.values[s.values.length - 1] ?? null)
                    : null;
              const off = toggleable && hidden.has(s.label);
              const body = (
                <>
                  <span
                    className={off ? 'h-2 w-2 rounded-full opacity-30' : 'h-2 w-2 rounded-full'}
                    style={{ backgroundColor: resolveColour(s.color, '#4c8dff') }}
                    aria-hidden="true"
                  />
                  <span className={off ? 'line-through' : undefined}>{s.label}</span>
                  <span className="font-mono text-text-faint tabular-nums">
                    {formatValue(val, sKind)}
                  </span>
                </>
              );
              return toggleable ? (
                <button
                  key={s.label}
                  type="button"
                  aria-pressed={!off}
                  title="Click to show only this series (click again for all); Ctrl/Cmd-click to hide or show it"
                  onClick={(event) => onLegendClick(i, event)}
                  className={
                    off
                      ? 'inline-flex items-center gap-1.5 rounded px-1 text-[11px] text-text-faint hover:text-text-dim'
                      : 'inline-flex items-center gap-1.5 rounded px-1 text-[11px] text-text-dim hover:text-text'
                  }
                >
                  {body}
                </button>
              ) : (
                <span key={s.label} className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
                  {body}
                </span>
              );
            })}
          </div>
        </div>
      )}

      {/*
        * The host is the overlay's mount point: `fwmon-load-host` makes it
        * position-relative and gives it a min-height only while the overlay
        * is actually shown, so a fast load never jumps the layout.
        *
        * A REFETCH (data already on screen, new range loading) keeps the old
        * chart and dims it under the overlay, which is what V1 did: swapping
        * it for a spinner would lose the operator's place.
        */}
      <div className="fwmon-load-host" ref={loadHostRef}>
        {isLoading && !hasData ? (
          // The first load: the overlay below carries Cancel (and Escape)
          // once it shows, exactly as it does for a refresh.
          <div className="chart-loading" style={{ height }}>
            <span>Loading chart…</span>
          </div>
        ) : !hasData ? (
          <div className="chart-loading" style={{ height }}>
            {emptyMessage}
          </div>
        ) : (
          <div
            ref={hostRef}
            onMouseLeave={showHoverReadout ? () => setHoverIdx(null) : undefined}
            className="w-full overflow-hidden rounded-lg border border-border bg-bg-panel"
            style={{ height }}
          />
        )}
        <LoadingOverlay
          active={isLoading}
          label={hasData ? 'Refreshing chart…' : 'Loading chart…'}
          dim={hasData}
          hostRef={loadHostRef}
          onCancel={onCancelLoad}
        />
      </div>
      <LoadNotice notice={notice} />
    </div>
  );
}
