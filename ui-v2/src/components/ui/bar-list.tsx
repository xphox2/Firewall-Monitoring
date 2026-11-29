import type React from 'react';
import { cn, formatBytes, formatCompactNumber } from '@/lib/utils';
import { Flag } from './flag';

export interface BarRow {
  key: string;
  value: number;
}

export interface BarListProps<T extends BarRow = BarRow> {
  title: string;
  subtitle?: string;
  badge?: string;
  rows: T[] | undefined;
  bytes?: boolean;
  flag?: boolean;
  limit?: number;
  empty: string;
  footer?: string;
  renderLabel?: (row: T) => React.ReactNode;
  onSelect?: (row: T) => void;
  isClickable?: (row: T) => boolean;
  isActive?: (row: T) => boolean;
  rowTitle?: (row: T) => string | undefined;
  /** Extra screen-reader text appended inside clickable row buttons (e.g. flow record counts). */
  rowSrNote?: (row: T) => string | undefined;
}

/**
 * Ranked distribution list with an in-row bar. `count` values are formatted as
 * compact numbers; pass `bytes` when the value is a byte count.
 *
 * When `onSelect` is provided, clickable rows render as a single `<button aria-pressed>`
 * with `<span>` children only and a minimum height of 24px (`min-h-6`) for WCAG 2.2
 * target size compliance.
 */
export function BarList<T extends BarRow = BarRow>({
  title,
  subtitle,
  badge,
  rows,
  bytes = false,
  flag = false,
  limit = 8,
  empty,
  footer,
  renderLabel,
  onSelect,
  isClickable,
  isActive,
  rowTitle,
  rowSrNote,
}: BarListProps<T>) {
  const allRows = rows ?? [];
  const items = Number.isFinite(limit) ? allRows.slice(0, limit) : allRows;
  const max = Math.max(1, ...items.map((r) => r.value));

  return (
    <div
      className={cn(
        'rounded-xl border border-border bg-bg-card p-3.5',
        badge && 'border-dashed border-sig-warn',
      )}
    >
      <div className="mb-2 flex flex-wrap items-baseline justify-between gap-1.5">
        <div className="flex flex-wrap items-baseline gap-1.5 min-w-0">
          <h3 className="text-xs font-semibold text-text">{title}</h3>
          {subtitle ? <span className="text-[10px] text-text-faint">{subtitle}</span> : null}
        </div>
        {badge ? (
          <span
            title={badge}
            className="max-w-full truncate rounded border border-sig-warn/40 bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sig-warn-text"
          >
            {badge}
          </span>
        ) : null}
      </div>

      {items.length === 0 ? (
        <p className="py-1 text-[11px] text-text-faint">{empty}</p>
      ) : (
        <div className={onSelect ? 'space-y-1' : 'space-y-1.5'}>
          {items.map((row, idx) => {
            const clickable = Boolean(onSelect && (isClickable ? isClickable(row) : true));
            const active = clickable && Boolean(isActive?.(row));
            const formattedValue = bytes ? formatBytes(row.value) : formatCompactNumber(row.value);
            const titleText = rowTitle ? rowTitle(row) : undefined;
            const srNote = rowSrNote ? rowSrNote(row) : undefined;
            const pct = Math.max(2, (Math.max(0, row.value) / max) * 100);

            const labelContent = renderLabel ? (
              renderLabel(row)
            ) : (
              <>
                {flag && row.key.length === 2 ? (
                  <Flag code={row.key} className="mr-1.5" />
                ) : null}
                {row.key || 'Unknown'}
              </>
            );

            const inner = (
              <>
                <span className="flex w-full items-center justify-between gap-2 font-mono text-[11px]">
                  <span
                    title={titleText}
                    className={cn(
                      'min-w-0 flex-1 truncate text-left',
                      active ? 'font-semibold text-accent-text' : 'text-text',
                    )}
                  >
                    {labelContent}
                  </span>
                  <span
                    className={cn(
                      'shrink-0 tabular-nums',
                      active ? 'font-semibold text-accent-text' : 'text-text-dim',
                    )}
                  >
                    {formattedValue}
                    {srNote ? <span className="sr-only">, {srNote}</span> : null}
                  </span>
                </span>
                <span className="mt-0.5 block h-1 w-full overflow-hidden rounded-full bg-bg-panel" aria-hidden="true">
                  <span
                    className={cn(
                      'block h-full rounded-full',
                      active ? 'bg-accent' : 'bg-accent/70',
                    )}
                    style={{ width: `${pct}%` }}
                  />
                </span>
              </>
            );

            if (clickable && onSelect) {
              return (
                <button
                  key={`${row.key}-${idx}`}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onSelect(row)}
                  className={cn(
                    'flex min-h-6 w-full flex-col justify-center rounded-md px-1.5 py-1 text-left transition-colors',
                    'focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid focus-visible:-outline-offset-2 focus-visible:outline-accent',
                    active
                      ? 'border border-accent/40 bg-accent-soft text-accent-text'
                      : 'hover:bg-bg-hover',
                  )}
                >
                  {inner}
                </button>
              );
            }

            return (
              <div
                key={`${row.key}-${idx}`}
                className={cn('space-y-0.5', onSelect && 'px-1.5 py-0.5 opacity-75')}
              >
                {inner}
              </div>
            );
          })}
        </div>
      )}
      {footer && <p className="mt-1.5 text-[10px] text-text-faint">{footer}</p>}
    </div>
  );
}
