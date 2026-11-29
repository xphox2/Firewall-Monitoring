import { useEffect, useRef, useState } from 'react';
import uPlot from 'uplot';
import 'uplot/dist/uPlot.min.css';
import { useTheme } from '@/lib/theme';
import {
  colorWithAlpha,
  formatAxisValue,
  formatValue,
  seriesKind,
  zeroAnchoredRange,
  type ChartKind,
  type ChartSeries,
} from '@/lib/chart';
import { formatShortDateTime } from '@/lib/utils';
import { LoadingOverlay } from '@/components/ui/loading-overlay';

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
}: TimeSeriesChartProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const loadHostRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<uPlot | null>(null);
  const { theme } = useTheme();
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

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
          cursor: {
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
              if (s.draw === 'bars' && barsBuilder) {
                return {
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
  }, [timestamps, series, kind, height, hasData, theme, spanGaps, showHoverReadout]);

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
            {series.map((s) => {
              const sKind = seriesKind(s, kind);
              const val =
                activeIdx !== null
                  ? (s.values[activeIdx] ?? null)
                  : s.values.length
                    ? (s.values[s.values.length - 1] ?? null)
                    : null;
              return (
                <span key={s.label} className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: resolveColour(s.color, '#4c8dff') }}
                    aria-hidden="true"
                  />
                  {s.label}
                  <span className="font-mono text-text-faint tabular-nums">
                    {formatValue(val, sKind)}
                  </span>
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
          <div className="chart-loading" style={{ height }}>
            Loading chart…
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
          active={isLoading && hasData}
          label="Refreshing chart…"
          hostRef={loadHostRef}
        />
      </div>
    </div>
  );
}
