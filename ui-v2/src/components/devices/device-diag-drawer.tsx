import { useMemo } from 'react';
import { Link } from 'react-router';
import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { cn, formatDateTime, formatNumber, formatRelativeTime } from '@/lib/utils';
import { diagForDevice, diagVerdict, diagVerdictText, normaliseDeviceDiag } from '@/lib/device-diag';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { Button } from '@/components/ui/button';

export interface DeviceDiagDrawerProps {
  device: { id: number; name: string } | null;
  onClose: () => void;
}

/**
 * The record counts behind a "No data" cell of the inventory: how many
 * status rows the device has, the latest one's values and time, and whether
 * a collector is assigned — so "never reported" is told from "stopped
 * reporting".
 */
export function DeviceDiagDrawer({ device, onClose }: DeviceDiagDrawerProps) {
  const open = device != null;
  const query = useQuery({
    queryKey: ['dashboard-diag'],
    // The server answers every active device at once; one read serves any
    // cell opened within the minute.
    queryFn: ({ signal }) => apiFetch<unknown>('/admin/api/dashboard/diag', { signal }),
    enabled: open,
    staleTime: 60_000,
  });
  const rows = useMemo(() => normaliseDeviceDiag(query.data), [query.data]);
  const diag = device ? diagForDevice(rows, device.id) : null;
  const verdict = diag ? diagVerdict(diag) : null;

  return (
    <SlideOverDrawer
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
      title={`Data diagnostics: ${device?.name ?? ''}`}
      subtitle="The status records behind the live columns of the device list."
      size="md"
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          {device ? (
            <Link
              to={`/devices/${device.id}`}
              className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text-dim hover:text-text"
            >
              Open the device
            </Link>
          ) : (
            <span />
          )}
          <Button variant="secondary" onClick={onClose}>
            Close
          </Button>
        </div>
      }
    >
      {query.isLoading ? (
        <p className="py-6 text-center text-xs text-text-dim">Counting the status records…</p>
      ) : query.isError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>
            Could not load the diagnostics
            {query.error instanceof Error ? `: ${query.error.message}` : '.'}
          </span>
          <button
            type="button"
            onClick={() => void query.refetch()}
            className="rounded border border-sig-crit/40 px-2 py-1 text-[11px] font-semibold hover:bg-sig-crit/10"
          >
            Retry
          </button>
        </div>
      ) : !diag ? (
        <p className="py-6 text-center text-xs text-text-dim">
          The diagnostics list active devices only, and this device is not among them.
        </p>
      ) : (
        <div className="space-y-4" data-testid="device-diag">
          <p
            className={cn(
              'rounded-lg border px-3 py-2 text-xs',
              verdict === 'reporting'
                ? 'border-sig-ok/40 bg-sig-ok/10 text-sig-ok-text'
                : 'border-sig-warn/40 bg-sig-warn/10 text-sig-warn-text',
            )}
          >
            {verdict ? diagVerdictText(verdict) : null}
          </p>
          <dl className="grid grid-cols-2 gap-2 text-xs">
            {(
              [
                ['Status records', formatNumber(diag.statusRows)],
                ['Latest record', diag.latestTime ? formatDateTime(diag.latestTime) : 'never'],
                ['Latest CPU', diag.latestTime ? `${diag.latestCpu.toFixed(1)}%` : '—'],
                ['Latest memory', diag.latestTime ? `${diag.latestMem.toFixed(1)}%` : '—'],
                ['Device status', diag.status || 'unknown'],
                ['Last polled', diag.lastPolled ? formatRelativeTime(diag.lastPolled) : 'never'],
                ['Address', diag.ipAddress || '—'],
                ['Collector', diag.probeId != null ? `#${diag.probeId}` : 'none assigned'],
              ] as const
            ).map(([label, value]) => (
              <div key={label} className="rounded-lg border border-border bg-bg-panel p-2">
                <dt className="text-[10px] uppercase text-text-faint">{label}</dt>
                <dd className="font-mono text-text">{value}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}
    </SlideOverDrawer>
  );
}
