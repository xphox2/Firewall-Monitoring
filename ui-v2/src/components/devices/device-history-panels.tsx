import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { ColumnDef } from '@tanstack/react-table';
import { RotateCcw } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { useRouteGate } from '@/lib/role-gate';
import { cn, formatDateTime, formatNumber, formatRelativeTime, formatShortDateTime } from '@/lib/utils';
import { formatDuration } from '@/lib/archive-status';
import { formatDeviceUptime } from '@/lib/device-detail';
import { useFilterLoad } from '@/lib/use-filter-load';
import { useChartLoad } from '@/lib/use-chart-load';
import {
  INTERFACE_HISTORY_LIMIT,
  INTERFACE_HISTORY_WINDOWS,
  PROCESS_PAGE_SIZE,
  SECURITY_HISTORY_WINDOWS,
  availabilityTone,
  formatAvailability,
  interfaceErrorNames,
  interfaceErrorsQuery,
  interfaceErrorsRose,
  interfaceHistoryTotals,
  normaliseInterfaceErrors,
  normaliseInterfaceHistory,
  normaliseProcessHistory,
  normaliseSecurityHistory,
  normaliseUptime,
  processHistoryQuery,
  securityHistorySeries,
  uptimeHistorySeries,
  uptimeResetScope,
  type InterfaceErrorRow,
  type InterfaceSample,
  type ProcessInfo,
} from '@/lib/device-history';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';
import { FilterButton, FilterSelect } from '@/components/ui/filter-bar';
import { useToast } from '@/components/ui/toast';

function Panel({
  title,
  subtitle,
  controls,
  children,
  testId,
}: {
  title: string;
  subtitle?: ReactNode;
  controls?: ReactNode;
  children: ReactNode;
  testId?: string;
}) {
  return (
    <section className="rounded-xl border border-border bg-bg-card p-4" data-testid={testId}>
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-text">{title}</h2>
          {subtitle ? <p className="text-[11px] text-text-faint">{subtitle}</p> : null}
        </div>
        {controls ? <div className="flex flex-wrap items-center gap-1.5">{controls}</div> : null}
      </div>
      {children}
    </section>
  );
}

/** A row of window presets; the pressed one is the window on screen. */
function WindowPills<T extends number>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: ReadonlyArray<{ hours: T; label: string }>;
  value: number;
  onChange: (hours: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1">
      {options.map((option) => (
        <button
          key={option.hours}
          type="button"
          aria-pressed={value === option.hours}
          onClick={() => onChange(option.hours)}
          className={cn(
            'rounded px-2 py-0.5 font-mono text-[11px] font-medium transition-colors',
            value === option.hours ? 'bg-accent text-on-accent' : 'text-text-dim hover:text-text',
          )}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

/** The rise of a cumulative counter since the previous sample. */
function Rise({ value }: { value: number | null }) {
  if (value == null) return <span className="text-text-faint">—</span>;
  return (
    <span className={cn('font-mono', value > 0 ? 'font-semibold text-sig-warn-text' : 'text-text-faint')}>
      {value > 0 ? `+${formatNumber(value)}` : '0'}
    </span>
  );
}

function PanelError({ what, error, onRetry }: { what: string; error: unknown; onRetry: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
    >
      <span>
        Could not load the {what}
        {error instanceof Error ? `: ${error.message}` : '.'}
      </span>
      <button
        type="button"
        onClick={onRetry}
        className="rounded border border-sig-crit/40 px-2 py-1 text-[11px] font-semibold hover:bg-sig-crit/10"
      >
        Retry
      </button>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Availability
// ---------------------------------------------------------------------------

/**
 * The device's availability over its retained status samples, and the newest
 * stored availability snapshots. Reset deletes every stored snapshot of the
 * device (not the status samples the figures are computed from), so it is
 * admin-only and confirmed with the full count.
 */
export function AvailabilityPanel({ deviceId, deviceName }: { deviceId: number; deviceName: string }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const resetGate = useRouteGate('POST', '/admin/api/uptime/reset');
  const [confirmOpen, setConfirmOpen] = useState(false);
  const key = ['device-uptime', deviceId] as const;
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => apiFetch<unknown>(`/admin/api/uptime?device_id=${deviceId}`, { signal }),
    refetchInterval: 60_000,
  });
  const uptime = useMemo(() => normaliseUptime(query.data), [query.data]);
  const chart = useMemo(() => uptimeHistorySeries(uptime.history), [uptime.history]);
  const chartLoad = useChartLoad({ query, queryKey: key, what: 'availability history' });

  const resetMutation = useMutation({
    mutationFn: async () =>
      apiFetch(`/admin/api/uptime/reset?device_id=${deviceId}`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Availability history reset', variant: 'success' });
      setConfirmOpen(false);
      void queryClient.invalidateQueries({ queryKey: key });
    },
    onError: (err: Error) => {
      toast({ title: 'Could not reset the availability history', description: err.message, variant: 'error' });
    },
  });

  const tone = availabilityTone(uptime.stats.uptimePercent, uptime.hasData);
  const facts: Array<[string, string]> = [
    ['Downtime', uptime.hasData ? formatDuration(uptime.stats.downtimeSeconds) : '—'],
    ['Reboots seen', uptime.hasData ? String(uptime.stats.downtimeEvents) : '—'],
    ['Device uptime', formatDeviceUptime(uptime.stats.currentUptimeTicks)],
    ['Window', uptime.hasData ? formatDuration(uptime.stats.observedSeconds) : '—'],
  ];

  return (
    <Panel
      title="Availability"
      testId="availability-panel"
      subtitle={
        uptime.stats.observedSince
          ? `Computed from ${formatNumber(uptime.stats.sampleCount)} status samples since ${formatDateTime(uptime.stats.observedSince)}`
          : 'Computed from the retained status samples'
      }
      controls={
        <button
          type="button"
          onClick={() => setConfirmOpen(true)}
          disabled={!resetGate.allowed || uptime.historyTotal === 0}
          title={resetGate.reason ?? (uptime.historyTotal === 0 ? 'There is no stored history to reset' : 'Delete the stored availability snapshots')}
          className="flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RotateCcw className="h-3 w-3" /> Reset history
        </button>
      }
    >
      {query.isError && query.data === undefined ? (
        <PanelError what="availability" error={query.error} onRetry={() => void query.refetch()} />
      ) : query.isLoading ? (
        <p className="py-4 text-center text-xs text-text-dim">Loading availability…</p>
      ) : (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            <div className="col-span-2 rounded-lg border border-border bg-bg-panel p-2 sm:col-span-1">
              <div className="text-[10px] uppercase text-text-faint">Availability</div>
              <div
                data-testid="availability-percent"
                className={cn(
                  'font-mono text-lg font-semibold',
                  tone === 'ok' && 'text-sig-ok-text',
                  tone === 'warn' && 'text-sig-warn-text',
                  tone === 'crit' && 'text-sig-crit-text',
                  tone === 'muted' && 'text-text-dim',
                )}
              >
                {formatAvailability(uptime.stats.uptimePercent, uptime.hasData)}
              </div>
            </div>
            {facts.map(([label, value]) => (
              <div key={label} className="rounded-lg border border-border bg-bg-panel p-2">
                <div className="text-[10px] uppercase text-text-faint">{label}</div>
                <div className="font-mono text-sm text-text">{value}</div>
              </div>
            ))}
          </div>
          <p className="text-[11px] text-text-dim">
            {uptime.hasData
              ? uptime.fiveNines
              : 'No readable status sample yet, so there is nothing to compute availability from.'}
          </p>
          <TimeSeriesChart
            title={
              uptime.historyTotal > uptime.history.length
                ? `Newest ${formatNumber(uptime.history.length)} of ${formatNumber(uptime.historyTotal)} stored availability snapshots`
                : 'Stored availability snapshots'
            }
            timestamps={chart.timestamps}
            series={chart.series}
            kind="percent"
            height={160}
            spanGaps={false}
            {...chartLoad.chartProps}
            emptyMessage={
              chartLoad.chartProps.emptyMessage ?? 'No availability snapshots are stored for this device yet.'
            }
          />
        </div>
      )}
      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title={`Reset the availability history of ${deviceName}?`}
        description={`${uptimeResetScope(uptime.historyTotal, uptime.history.length)} The availability figure itself is recomputed from the status samples and is not affected. This cannot be undone.`}
        confirmLabel="Reset history"
        destructive
        pending={resetMutation.isPending}
        onConfirm={() => resetMutation.mutate()}
      />
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Process snapshots
// ---------------------------------------------------------------------------

const processColumns: ColumnDef<ProcessInfo, unknown>[] = [
  { accessorKey: 'name', header: 'Process', cell: ({ row }) => <span className="font-medium text-text">{row.original.name || '—'}</span> },
  { accessorKey: 'pid', header: 'PID', cell: ({ row }) => <span className="font-mono">{row.original.pid}</span> },
  { accessorKey: 'cpu', header: 'CPU %', cell: ({ row }) => <span className="font-mono">{row.original.cpu.toFixed(1)}</span> },
  { accessorKey: 'mem', header: 'Memory %', cell: ({ row }) => <span className="font-mono">{row.original.mem.toFixed(1)}</span> },
  {
    accessorKey: 'command',
    header: 'Command',
    cell: ({ row }) => <span className="break-all font-mono text-[11px] text-text-dim">{row.original.command || '—'}</span>,
  },
];

/**
 * The FortiGate process table (`diagnose sys top`) the collector snapshots
 * over SSH. The latest snapshot is shown; the picker selects an older one,
 * and "Older snapshots" pages further back.
 */
export function ProcessSnapshotsPanel({ deviceId }: { deviceId: number }) {
  // The page of snapshots: null is the newest page; otherwise the page ends
  // before this snapshot's timestamp.
  const [before, setBefore] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const hostRef = useRef<HTMLDivElement>(null);
  const key = ['device-process-history', deviceId, before] as const;
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) =>
      apiFetch<unknown>(`/admin/api/devices/${deviceId}/process-history?${processHistoryQuery(before)}`, { signal }),
    placeholderData: keepPreviousData,
    // Only the newest page moves; an older one is history.
    refetchInterval: before ? false : 60_000,
  });
  const load = useFilterLoad({
    query,
    queryKey: key,
    filters: before,
    restore: (b) => {
      setBefore(b);
      setSelected(null);
    },
    what: 'process snapshots',
  });
  const snapshots = useMemo(() => normaliseProcessHistory(load.data), [load.data]);
  const snapshot = snapshots.find((s) => s.timestamp === selected) ?? snapshots[0] ?? null;
  const oldest = snapshots[snapshots.length - 1];

  return (
    <Panel
      title="Processes"
      testId="process-panel"
      subtitle={
        snapshot
          ? `Snapshot of ${formatDateTime(snapshot.timestamp)} · ${snapshot.processes.length} processes, busiest first`
          : 'The process table the collector reads over SSH'
      }
      controls={
        <>
          <FilterSelect
            aria-label="Process snapshot"
            value={snapshot?.timestamp ?? ''}
            disabled={snapshots.length === 0}
            onChange={(e) => setSelected(e.target.value)}
          >
            {snapshots.length === 0 ? <option value="">No snapshots</option> : null}
            {snapshots.map((s, index) => (
              <option key={`${s.id}-${s.timestamp}`} value={s.timestamp}>
                {formatShortDateTime(s.timestamp)}
                {index === 0 && !before ? ' (latest)' : ''}
              </option>
            ))}
          </FilterSelect>
          <FilterButton
            disabled={!oldest || snapshots.length < PROCESS_PAGE_SIZE}
            title={
              snapshots.length < PROCESS_PAGE_SIZE
                ? 'There are no older snapshots'
                : `Load the ${PROCESS_PAGE_SIZE} snapshots before ${oldest ? formatShortDateTime(oldest.timestamp) : ''}`
            }
            onClick={() => {
              if (!oldest) return;
              setBefore(oldest.timestamp);
              setSelected(null);
            }}
          >
            Older snapshots
          </FilterButton>
          {before ? (
            <FilterButton
              onClick={() => {
                setBefore(null);
                setSelected(null);
              }}
            >
              Back to latest
            </FilterButton>
          ) : null}
        </>
      }
    >
      <LoadNotice notice={load.notice} className="mb-2" />
      {load.showError ? (
        <PanelError what="process snapshots" error={query.error} onRetry={() => void query.refetch()} />
      ) : (
        <div className="fwmon-load-host" ref={hostRef}>
          <ResponsiveDataView
            data={snapshot?.processes ?? []}
            columns={processColumns}
            isLoading={query.isLoading}
            getRowId={(p, i) => `${p.pid}-${i}`}
            // An empty OLDER page means the history ran out, not that the
            // device has none — the SSH hint would send the operator after a
            // problem that does not exist.
            emptyTitle={
              snapshots.length > 0
                ? 'This snapshot lists no processes.'
                : before
                  ? 'No older snapshots.'
                  : 'No process snapshots for this device.'
            }
            emptyDescription={
              snapshots.length > 0
                ? undefined
                : before
                  ? 'Every stored snapshot is on a newer page. Back to latest returns to the newest one.'
                  : 'The collector reads the process table over SSH on FortiGates with SSH polling enabled.'
            }
            renderMobileCard={(p) => (
              <div className="space-y-0.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-xs font-semibold text-text">{p.name || '—'}</span>
                  <span className="font-mono text-[11px] text-text-dim">PID {p.pid}</span>
                </div>
                <div className="font-mono text-[11px] text-text-dim">
                  CPU {p.cpu.toFixed(1)}% · Mem {p.mem.toFixed(1)}%
                </div>
                {p.command ? <div className="break-all font-mono text-[10px] text-text-faint">{p.command}</div> : null}
              </div>
            )}
          />
          <LoadingOverlay {...load.overlay} hostRef={hostRef} />
        </div>
      )}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Interface error counters
// ---------------------------------------------------------------------------

const interfaceErrorColumns: ColumnDef<InterfaceErrorRow, unknown>[] = [
  {
    accessorKey: 'timestamp',
    header: 'Sampled',
    cell: ({ row }) => <span className="font-mono text-[11px]">{formatShortDateTime(row.original.timestamp)}</span>,
  },
  { accessorKey: 'interface', header: 'Interface', cell: ({ row }) => <span className="font-medium text-text">{row.original.interface}</span> },
  {
    id: 'in',
    header: 'In errors / discards',
    cell: ({ row }) => (
      <span className="font-mono text-[11px]">
        {formatNumber(row.original.inErrors)} / {formatNumber(row.original.inDiscards)}
      </span>
    ),
  },
  {
    id: 'out',
    header: 'Out errors / discards',
    cell: ({ row }) => (
      <span className="font-mono text-[11px]">
        {formatNumber(row.original.outErrors)} / {formatNumber(row.original.outDiscards)}
      </span>
    ),
  },
  {
    id: 'rise',
    header: 'Since previous',
    cell: ({ row }) => (
      <span className="inline-flex flex-wrap gap-x-2 text-[11px]">
        <span>in <Rise value={row.original.delta.inErrors} />/<Rise value={row.original.delta.inDiscards} /></span>
        <span>out <Rise value={row.original.delta.outErrors} />/<Rise value={row.original.delta.outDiscards} /></span>
      </span>
    ),
  },
];

/**
 * The per-interface error and discard counters from the FortiGate interface
 * table, newest first, with what rose since the previous sample.
 */
export function InterfaceErrorsPanel({ deviceId, interfaceNames }: { deviceId: number; interfaceNames: string[] }) {
  const [iface, setIface] = useState('');
  const [risenOnly, setRisenOnly] = useState(false);
  const hostRef = useRef<HTMLDivElement>(null);
  const key = ['device-interface-errors', deviceId, iface] as const;
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) =>
      apiFetch<unknown>(`/admin/api/devices/${deviceId}/interface-errors?${interfaceErrorsQuery(iface)}`, { signal }),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });
  const load = useFilterLoad({ query, queryKey: key, filters: iface, restore: setIface, what: 'interface errors' });
  const rows = useMemo(() => normaliseInterfaceErrors(load.data), [load.data]);
  const names = useMemo(() => interfaceErrorNames(rows, interfaceNames), [rows, interfaceNames]);
  const shown = risenOnly ? rows.filter(interfaceErrorsRose) : rows;

  return (
    <Panel
      title="Interface errors"
      testId="interface-errors-panel"
      subtitle="Cumulative error and discard counters from the interface table, newest first"
      controls={
        <>
          <FilterSelect aria-label="Interface" value={iface} onChange={(e) => setIface(e.target.value)}>
            <option value="">All interfaces</option>
            {names.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </FilterSelect>
          <FilterButton aria-pressed={risenOnly} onClick={() => setRisenOnly((v) => !v)}>
            {risenOnly ? 'Showing rises only' : 'Only rising counters'}
          </FilterButton>
        </>
      }
    >
      <LoadNotice notice={load.notice} className="mb-2" />
      {load.showError ? (
        <PanelError what="interface errors" error={query.error} onRetry={() => void query.refetch()} />
      ) : (
        <div className="fwmon-load-host" ref={hostRef}>
          <ResponsiveDataView
            data={shown}
            columns={interfaceErrorColumns}
            isLoading={query.isLoading}
            getRowId={(r) => `${r.id}-${r.interface}-${r.timestamp}`}
            emptyTitle={
              rows.length === 0
                ? 'No interface error samples for this device.'
                : 'No counter rose between these samples.'
            }
            emptyDescription={
              rows.length === 0
                ? 'The collector reads the interface table over SSH on FortiGates with SSH polling enabled.'
                : undefined
            }
            renderMobileCard={(r) => (
              <div className="space-y-0.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-text">{r.interface}</span>
                  <span className="font-mono text-[11px] text-text-dim">{formatShortDateTime(r.timestamp)}</span>
                </div>
                <div className="font-mono text-[11px] text-text-dim">
                  In {formatNumber(r.inErrors)} err / {formatNumber(r.inDiscards)} disc · Out {formatNumber(r.outErrors)} err /{' '}
                  {formatNumber(r.outDiscards)} disc
                </div>
                <div className="text-[11px] text-text-dim">
                  Since previous: in <Rise value={r.delta.inErrors} />/<Rise value={r.delta.inDiscards} />, out{' '}
                  <Rise value={r.delta.outErrors} />/<Rise value={r.delta.outDiscards} />
                </div>
              </div>
            )}
          />
          <LoadingOverlay {...load.overlay} hostRef={hostRef} />
        </div>
      )}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Security counters over time
// ---------------------------------------------------------------------------

/**
 * The security counters over time, beside the latest-value cards. The
 * FortiGate counters are cumulative, so the chart draws what each sample
 * added.
 */
export function SecurityHistoryPanel({ deviceId }: { deviceId: number }) {
  const [hours, setHours] = useState<number>(24);
  const shownHours = useRef(hours);
  const key = ['device-security-history', deviceId, hours] as const;
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) =>
      apiFetch<unknown>(`/admin/api/devices/${deviceId}/security-stats?hours=${hours}`, { signal }),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });
  useEffect(() => {
    if (query.isSuccess && !query.isPlaceholderData) shownHours.current = hours;
  }, [query.isSuccess, query.isPlaceholderData, hours]);
  const load = useChartLoad({
    query,
    queryKey: key,
    what: 'security history',
    emptyMessage: 'No security samples in this window.',
    // Cancel puts the pills back to the window that is on screen.
    onCancelled: () => setHours(shownHours.current),
  });
  const samples = useMemo(() => normaliseSecurityHistory(load.data), [load.data]);
  const chart = useMemo(() => securityHistorySeries(samples), [samples]);

  return (
    <Panel
      title="Security events over time"
      testId="security-history-panel"
      subtitle={`What each sample added to the counters · ${samples.length} samples`}
      controls={
        <WindowPills
          label="Security history window"
          options={SECURITY_HISTORY_WINDOWS}
          value={hours}
          onChange={setHours}
        />
      }
    >
      <TimeSeriesChart
        timestamps={chart.timestamps}
        series={chart.series}
        kind="count"
        height={200}
        spanGaps={false}
        seriesToggle
        showHoverReadout
        {...load.chartProps}
      />
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Raw samples of one interface
// ---------------------------------------------------------------------------

const sampleColumns: ColumnDef<InterfaceSample, unknown>[] = [
  {
    accessorKey: 'timestamp',
    header: 'Sampled',
    cell: ({ row }) => <span className="font-mono text-[11px]">{formatShortDateTime(row.original.timestamp)}</span>,
  },
  {
    accessorKey: 'status',
    header: 'Status',
    cell: ({ row }) => (
      <span
        className={cn(
          'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
          row.original.status === 'up' ? 'bg-sig-ok/15 text-sig-ok-text' : 'bg-sig-crit/15 text-sig-crit-text',
          row.original.statusChanged && 'ring-1 ring-sig-warn',
        )}
        title={row.original.statusChanged ? 'Changed since the previous sample' : undefined}
      >
        {row.original.status || 'unknown'}
        {row.original.adminStatus && row.original.adminStatus !== row.original.status ? ` (admin ${row.original.adminStatus})` : ''}
      </span>
    ),
  },
  { id: 'inDiscards', header: 'In discards', cell: ({ row }) => <Rise value={row.original.delta.inDiscards} /> },
  { id: 'outDiscards', header: 'Out discards', cell: ({ row }) => <Rise value={row.original.delta.outDiscards} /> },
  { id: 'inErrors', header: 'In errors', cell: ({ row }) => <Rise value={row.original.delta.inErrors} /> },
  { id: 'outErrors', header: 'Out errors', cell: ({ row }) => <Rise value={row.original.delta.outErrors} /> },
];

/**
 * The raw samples of one interface: status, discards and errors per poll —
 * what the bucketed traffic chart above it cannot show.
 */
export function InterfaceSamplesTable({ deviceId, ifIndex, name }: { deviceId: number; ifIndex: number; name: string }) {
  const [hours, setHours] = useState<number>(1);
  const hostRef = useRef<HTMLDivElement>(null);
  const key = ['interface-samples', deviceId, ifIndex, hours] as const;
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) =>
      apiFetch<unknown>(`/admin/api/devices/${deviceId}/interfaces/${ifIndex}/history?hours=${hours}`, { signal }),
    placeholderData: (previous, previousQuery) =>
      // Another interface starts empty rather than showing this one's samples.
      previousQuery?.queryKey[2] === ifIndex ? previous : undefined,
    refetchInterval: 60_000,
  });
  const load = useFilterLoad({ query, queryKey: key, filters: hours, restore: setHours, what: 'interface samples' });
  const samples = useMemo(() => normaliseInterfaceHistory(load.data), [load.data]);
  const totals = useMemo(() => interfaceHistoryTotals(samples), [samples]);

  return (
    <Panel
      title={`${name} — raw samples`}
      testId="interface-samples"
      subtitle={
        samples.length
          ? `${samples.length} samples${samples.length >= INTERFACE_HISTORY_LIMIT ? ` (the newest ${INTERFACE_HISTORY_LIMIT})` : ''} · discards in ${formatNumber(totals.inDiscards)} / out ${formatNumber(totals.outDiscards)} · ${totals.statusChanges} status change${totals.statusChanges === 1 ? '' : 's'} · newest ${formatRelativeTime(samples[0]?.timestamp)}`
          : 'Status and the counter rises of every poll'
      }
      controls={
        <WindowPills label="Interface samples window" options={INTERFACE_HISTORY_WINDOWS} value={hours} onChange={setHours} />
      }
    >
      <LoadNotice notice={load.notice} className="mb-2" />
      {load.showError ? (
        <PanelError what="interface samples" error={query.error} onRetry={() => void query.refetch()} />
      ) : (
        <div className="fwmon-load-host max-h-96 overflow-auto" ref={hostRef}>
          <ResponsiveDataView
            data={samples}
            columns={sampleColumns}
            isLoading={query.isLoading}
            getRowId={(s) => `${s.id}-${s.timestamp}`}
            emptyTitle="No samples of this interface in this window."
            renderMobileCard={(s) => (
              <div className="space-y-0.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-text">{formatShortDateTime(s.timestamp)}</span>
                  <span className="text-[11px] font-semibold uppercase text-text-dim">
                    {s.status || 'unknown'}
                    {s.statusChanged ? ' (changed)' : ''}
                  </span>
                </div>
                <div className="text-[11px] text-text-dim">
                  Discards in <Rise value={s.delta.inDiscards} /> out <Rise value={s.delta.outDiscards} /> · Errors in{' '}
                  <Rise value={s.delta.inErrors} /> out <Rise value={s.delta.outErrors} />
                </div>
              </div>
            )}
          />
          <LoadingOverlay {...load.overlay} hostRef={hostRef} />
        </div>
      )}
    </Panel>
  );
}
