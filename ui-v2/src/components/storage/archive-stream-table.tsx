import { useMemo } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { ProgressBar } from '@/components/ui/progress-bar';
import { cn, formatBytes, formatNumber } from '@/lib/utils';
import {
  archiveBacklogText,
  formatUtc,
  streamName,
  streamStateTone,
  type ArchiveStreamRow,
} from '@/lib/archive-status';
import { LiveAge } from './archive-details';

const TONE_CLASSES = {
  ok: 'bg-sig-ok/15 text-sig-ok-text',
  info: 'bg-accent/15 text-accent-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  neutral: 'bg-bg-panel text-text-dim',
} as const;

function StateBadge({ row }: { row: ArchiveStreamRow }) {
  const tone = streamStateTone(row.state);
  return (
    <span
      className={cn(
        'inline-flex rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase whitespace-nowrap',
        TONE_CLASSES[tone],
      )}
    >
      {row.label || row.state || '—'}
    </span>
  );
}

/** The backlog cell: how much is left, how far along it is and the ETA. */
function BacklogCell({ row }: { row: ArchiveStreamRow }) {
  const text = archiveBacklogText(row);
  return (
    <div className="min-w-0">
      <span
        className={cn(
          'font-mono text-[11px]',
          text.empty ? 'text-text-faint' : 'font-semibold text-text',
        )}
      >
        {text.headline}
      </span>
      {text.fraction !== undefined ? (
        <>
          <ProgressBar
            value={text.fraction * 100}
            label={text.progressLabel ?? 'Backlog progress'}
          />
          {text.detail ? (
            <div className="mt-0.5 font-mono text-[10px] text-text-faint">{text.detail}</div>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

function VerifiedCell({ row }: { row: ArchiveStreamRow }) {
  if (!row.verified_through) {
    return <span className="font-mono text-[11px] text-text-faint">not yet</span>;
  }
  return (
    <div className="min-w-0">
      <span className="font-mono text-[11px] text-text">
        {formatUtc(row.verified_through)}
      </span>
      {/*
        The age of the last check, TICKING.
        It was the absolute instant, which never changed: the operator read
        "checked 07:00 UTC" and could not tell whether that was a second ago
        or an hour ago. The V1 console rewrote it every second
        (admin-archive-status.js:246), so it says how long ago the check
        was and moves with the clock.
      */}
      {row.last_verified_at ? (
        <div className="font-mono text-[10px] text-text-faint">
          checked <LiveAge since={row.last_verified_at} /> ago
        </div>
      ) : null}
    </div>
  );
}

function StoredCell({ row }: { row: ArchiveStreamRow }) {
  return (
    <div className="min-w-0">
      <span className="font-mono text-[11px] text-text">
        {formatNumber(row.archivedRows)} rows
      </span>
      <div className="font-mono text-[10px] text-text-faint">
        {formatBytes(row.archivedBytes)}
      </div>
    </div>
  );
}

function CompressionCell({ row }: { row: ArchiveStreamRow }) {
  if (row.compressionRatio === undefined || row.compressionRatio === null) {
    return <span className="font-mono text-[11px] text-text-faint">—</span>;
  }
  return (
    <span className="font-mono text-[11px] text-text">
      {row.compressionRatio.toFixed(1)}×
    </span>
  );
}

/**
 * The per-stream table.
 *
 * The rows come from `health.streams` (internal/archive/status/health.go:
 * 247) — the array that carries the state, the verified-through, the backlog
 * and the stored figures. The V2 console read the top-level `streams`, which
 * is `StreamView` and carries none of them, so every row showed a blank
 * state, an empty verified-through and a false "0 chunks" backlog.
 */
export function ArchiveStreamTable({ rows }: { rows: ArchiveStreamRow[] }) {
  const columns = useMemo<ColumnDef<ArchiveStreamRow, unknown>[]>(
    () => [
      {
        accessorKey: 'stream',
        header: 'Stream',
        cell: ({ row }) => (
          <div className="min-w-0">
            <div className="font-semibold text-text">{streamName(row.original.stream)}</div>
            <div className="font-mono text-[10px] text-text-faint">{row.original.table}</div>
          </div>
        ),
      },
      {
        accessorKey: 'state',
        header: 'State',
        cell: ({ row }) => <StateBadge row={row.original} />,
      },
      {
        accessorKey: 'verified_through',
        header: 'Verified Through',
        cell: ({ row }) => <VerifiedCell row={row.original} />,
      },
      {
        id: 'backlog',
        header: 'Backlog',
        cell: ({ row }) => <BacklogCell row={row.original} />,
      },
      {
        id: 'stored',
        header: 'Stored',
        cell: ({ row }) => <StoredCell row={row.original} />,
      },
      {
        id: 'compression',
        header: 'Compression',
        meta: { hideUntil: 'md' },
        cell: ({ row }) => <CompressionCell row={row.original} />,
      },
    ],
    [],
  );

  return (
    <ResponsiveDataView
      data={rows}
      columns={columns}
      getRowId={(row) => row.stream}
      emptyTitle="No archived streams."
      emptyDescription="Enable a stream in the archive settings to start backing up raw rows."
      renderMobileCard={(row) => (
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-text">{streamName(row.stream)}</span>
            <StateBadge row={row} />
          </div>
          <div className="font-mono text-[11px] text-text-dim">
            {row.verified_through ? formatUtc(row.verified_through) : 'not yet verified'}
          </div>
          <BacklogCell row={row} />
          <div className="font-mono text-[11px] text-text">
            {formatNumber(row.archivedRows)} rows · {formatBytes(row.archivedBytes)}
          </div>
        </div>
      )}
    />
  );
}
