import { useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent, ReactNode } from 'react';
import { ZoomOut } from 'lucide-react';
import { formatShortDateTime } from '@/lib/utils';
import { zoomFromSelection, type ChartZoom } from '@/lib/device-charts';

/** A drag shorter than this many pixels is a click, not a selection. */
const MIN_DRAG_PX = 8;

/**
 * Drag-to-zoom around a time-series chart.
 *
 * V1 let the operator drag a range on any device chart and RE-QUERIED the
 * server for exactly that window, so a spike in a 30-day chart could be
 * opened at five-minute resolution; a chip named the window and a Reset (or
 * a double click) went back to the range preset
 * (cmd/api/static/js/admin-device-detail-charts.js, admin-bw-chart.js).
 *
 * The chart component draws no selection of its own, so the band is drawn
 * here, over the plot area the chart exposes (uPlot's `.u-over` element is
 * exactly the plot rectangle, without the axes). The two ends of the drag
 * are turned into a time window from the chart's own first and last bucket,
 * and the owner of the query re-fetches with it.
 *
 * The zoom is a pointer gesture, as it was in V1; the Reset is a button, so
 * leaving a zoom never needs a pointer.
 */
export function ZoomableChart({
  timestamps,
  zoom,
  onZoom,
  onReset,
  hideChip = false,
  children,
}: {
  /** The chart's buckets (epoch milliseconds): the drag is mapped onto them. */
  timestamps: number[];
  /** The active zoom window, or null when the range preset is shown. */
  zoom: ChartZoom | null;
  /** Called with the window a drag selected. */
  onZoom: (zoom: ChartZoom) => void;
  /** Called to go back to the range preset. */
  onReset: () => void;
  /**
   * Leave the chip out. Several charts that share ONE window (the three
   * telemetry charts) show a single chip above them instead of one each.
   */
  hideChip?: boolean;
  children: ReactNode;
}) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef<{ startX: number; left: number; width: number; top: number; height: number } | null>(
    null,
  );
  const [band, setBand] = useState<{ left: number; width: number; top: number; height: number } | null>(
    null,
  );

  /** The plot rectangle (without the axes), in viewport coordinates. */
  const plotRect = (): DOMRect | null => {
    const over = hostRef.current?.querySelector('.u-over');
    return over ? over.getBoundingClientRect() : null;
  };

  const onPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 || event.pointerType === 'touch') return;
    // A press on a control inside the chart (Cancel, Retry) is not a drag.
    if ((event.target as HTMLElement).closest('button, a, input, select')) return;
    const plot = plotRect();
    const host = hostRef.current;
    if (!plot || !host || plot.width <= 0) return;
    if (
      event.clientX < plot.left ||
      event.clientX > plot.right ||
      event.clientY < plot.top ||
      event.clientY > plot.bottom
    ) {
      return;
    }
    const hostBox = host.getBoundingClientRect();
    dragRef.current = {
      startX: event.clientX,
      left: plot.left,
      width: plot.width,
      top: plot.top - hostBox.top,
      height: plot.height,
    };
    host.setPointerCapture?.(event.pointerId);
  };

  const onPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    const host = hostRef.current;
    if (!drag || !host) return;
    // The button was released where no pointerup reached this element (the
    // window lost focus mid-drag): the drag is over, and a plain hover must
    // not keep painting the band.
    if (event.buttons === 0) {
      dragRef.current = null;
      setBand(null);
      return;
    }
    const x = Math.max(drag.left, Math.min(drag.left + drag.width, event.clientX));
    const lo = Math.min(drag.startX, x);
    const hi = Math.max(drag.startX, x);
    if (hi - lo < MIN_DRAG_PX) {
      setBand(null);
      return;
    }
    const hostBox = host.getBoundingClientRect();
    setBand({ left: lo - hostBox.left, width: hi - lo, top: drag.top, height: drag.height });
  };

  const endDrag = (event: ReactPointerEvent<HTMLDivElement>, commit: boolean) => {
    const drag = dragRef.current;
    dragRef.current = null;
    setBand(null);
    hostRef.current?.releasePointerCapture?.(event.pointerId);
    if (!drag || !commit) return;
    const x = Math.max(drag.left, Math.min(drag.left + drag.width, event.clientX));
    if (Math.abs(x - drag.startX) < MIN_DRAG_PX) return;
    const next = zoomFromSelection(
      timestamps,
      (drag.startX - drag.left) / drag.width,
      (x - drag.left) / drag.width,
    );
    if (next) onZoom(next);
  };

  return (
    <div className="space-y-1.5">
      {zoom && !hideChip ? <ZoomChip zoom={zoom} onReset={onReset} /> : null}
      {!zoom && !hideChip && timestamps.length >= 2 ? (
        <p className="text-[10px] text-text-faint">Drag across the chart to zoom in.</p>
      ) : null}
      <div
        ref={hostRef}
        className="relative select-none"
        data-testid="zoomable-chart"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={(event) => endDrag(event, true)}
        onPointerCancel={(event) => endDrag(event, false)}
        onLostPointerCapture={() => {
          // Capture taken away without a pointerup: nothing was selected.
          dragRef.current = null;
          setBand(null);
        }}
        onDoubleClick={() => {
          if (zoom) onReset();
        }}
      >
        {children}
        {band ? (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute border-x border-accent bg-accent/20"
            style={{ left: band.left, width: band.width, top: band.top, height: band.height }}
          />
        ) : null}
      </div>
    </div>
  );
}

/** The chip that names the zoom window and offers the way back. */
export function ZoomChip({ zoom, onReset }: { zoom: ChartZoom; onReset: () => void }) {
  return (
    <div
      role="status"
      className="flex flex-wrap items-center gap-2 rounded-lg border border-accent/40 bg-accent/10 px-2.5 py-1 text-[11px] text-accent-text"
    >
      <span className="min-w-0 flex-1 font-mono">
        Zoomed: {formatShortDateTime(new Date(zoom.from).toISOString())} –{' '}
        {formatShortDateTime(new Date(zoom.to).toISOString())}
      </span>
      <button
        type="button"
        onClick={onReset}
        className="inline-flex items-center gap-1 rounded border border-accent/40 bg-bg-panel px-2 py-0.5 font-semibold text-text hover:bg-bg-hover"
      >
        <ZoomOut className="h-3 w-3" aria-hidden="true" />
        Reset zoom
      </button>
    </div>
  );
}
