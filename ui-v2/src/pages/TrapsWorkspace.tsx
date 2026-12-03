import { useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { RadioTower } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatDateTime, formatNumber, formatRelativeTime, formatShortDateTime } from '@/lib/utils';
import { timeBucketSeries } from '@/lib/events';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { RefreshButton } from '@/components/ui/refresh-button';
import { buildTrapQuery, LIST_PAGE_SIZE, type TrapFilters } from '@/lib/list-filters';
import { EventFilterBar } from '@/components/events/event-filter-bar';
import { EventPager } from '@/components/events/event-pager';
import { SkeletonValue } from '@/components/ui/skeleton';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { BarList } from '@/components/ui/bar-list';
import { DetailSection } from '@/components/ui/detail-section';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { ColumnDef } from '@tanstack/react-table';
import { FilterInput, FilterSearch, FilterSelect } from '@/components/ui/filter-bar';
import { parseTrapsUrlFilters, writeTrapsUrlFilters, type TrapsUrlFilters } from '@/lib/traps-url';
import { hoursRangeLabel } from '@/lib/syslog-stats';
import { useDebouncedText } from '@/lib/use-debounced-text';
import { useFilterLoad } from '@/lib/use-filter-load';
import { useChartLoad } from '@/lib/use-chart-load';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';
import type { FilterChip } from '@/components/ui/filter-chips';

interface TrapRow {
  id: number;
  timestamp: string;
  device_id?: number;
  probe_id?: number;
  source_ip?: string;
  trap_oid: string;
  trap_type?: string;
  severity?: string;
  message?: string;
  processed?: boolean;
}

interface TrapStats {
  total?: number;
  by_severity?: Array<{ key: string; count: number }>;
  by_type?: Array<{ key: string; count: number }>;
  over_time?: Array<{ bucket: string; count: number }>;
}

const RANGES = [
  { value: '1h', hours: 1 },
  { value: '6h', hours: 6 },
  { value: '12h', hours: 12 },
  { value: '24h', hours: 24 },
  { value: '7d', hours: 168 },
  { value: '30d', hours: 720 },
] as const;

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-sig-crit/15 text-sig-crit-text',
  high: 'bg-sig-crit/15 text-sig-crit-text',
  warning: 'bg-sig-warn/15 text-sig-warn-text',
  error: 'bg-sig-warn/15 text-sig-warn-text',
  info: 'bg-accent/15 text-accent-text',
};

export function TrapsWorkspace() {
  /*
   * The filters live in the URL (`hours`, `severity`, `trap_type` - the
   * legacy keys - and `device_id`), so a filtered view can be bookmarked and
   * shared. The search box is not one of them: it only narrows the rows
   * already loaded.
   */
  const [searchParams, setSearchParams] = useSearchParams();
  const urlFilters = useMemo(() => parseTrapsUrlFilters(searchParams), [searchParams]);
  const { hours, deviceId, trapType, severity: severityFilter } = urlFilters;
  const range = hoursRangeLabel(hours);
  const updateFilters = (patch: Partial<TrapsUrlFilters>) => {
    setSearchParams(writeTrapsUrlFilters(searchParams, patch), { replace: true });
  };

  const [searchQuery, setSearchQuery] = useState('');
  const [selectedTrap, setSelectedTrap] = useState<TrapRow | null>(null);
  const [page, setPage] = useState(0);
  // The trap type is an exact match on the server, so it is applied when the
  // operator pauses: every half-typed prefix would otherwise empty the list.
  const trapTypeBox = useDebouncedText(trapType, (next) => updateFilters({ trapType: next }));

  // Any filter change - from the bar, the Back button or a link - starts
  // again at the first page.
  const filterKeyOf = (f: TrapsUrlFilters) => [f.hours, f.deviceId, f.trapType, f.severity].join('|');
  const filterKey = filterKeyOf(urlFilters);
  const [seenFilterKey, setSeenFilterKey] = useState(filterKey);
  if (seenFilterKey !== filterKey) {
    setSeenFilterKey(filterKey);
    setPage(0);
  }

  /*
   * The server's filters for `GET /admin/api/traps`: device_id, severity
   * (an EXACT match here, unlike syslog's ceiling), trap_type and hours.
   * The console offered only the severity.
   */
  const trapFilters = useMemo<TrapFilters>(
    () => ({ severity: severityFilter, deviceId, trapType }),
    [severityFilter, deviceId, trapType],
  );

  // `search` is client-side over the loaded page (the server ignores it).
  const listKey = ['snmp-traps', hours, trapFilters, page] as const;
  const listQuery = useQuery({
    queryKey: listKey,
    queryFn: ({ signal }) => {
      const params = buildTrapQuery(trapFilters, hours, LIST_PAGE_SIZE, page * LIST_PAGE_SIZE);
      // The endpoint answers a bare array (null for a nil slice).
      return apiFetch<TrapRow[] | null>(`/admin/api/traps?${params.toString()}`, { signal });
    },
    refetchInterval: 15_000,
    // A filter change keeps the previous rows under the loading overlay.
    placeholderData: keepPreviousData,
  });
  const { isLoading, error: listErrorValue, refetch: refetchList } = listQuery;
  const listLoad = useFilterLoad({
    query: listQuery,
    queryKey: listKey,
    filters: { ...urlFilters, page },
    restore: (f) => {
      setSeenFilterKey(filterKeyOf(f));
      setPage(f.page);
      setSearchParams(
        (current) =>
          writeTrapsUrlFilters(current, {
            hours: f.hours,
            deviceId: f.deviceId,
            trapType: f.trapType,
            severity: f.severity,
          }),
        { replace: true },
      );
    },
    what: 'traps',
    label: 'Loading traps…',
  });
  const trapsRes = listLoad.data;
  const listHostRef = useRef<HTMLDivElement | null>(null);

  const statsKey = ['trap-stats', hours] as const;
  const statsQuery = useQuery({
    queryKey: statsKey,
    queryFn: ({ signal }) =>
      apiFetch<TrapStats | null>(`/admin/api/traps/stats?hours=${hours}`, { signal }),
    refetchInterval: 30_000,
    placeholderData: keepPreviousData,
  });
  const statsLoad = useChartLoad({
    query: statsQuery,
    queryKey: statsKey,
    what: 'trap volume',
    emptyMessage: 'No traps in this window.',
  });
  const stats = statsLoad.data;
  const { error: statsErrorValue, refetch: refetchStats } = statsQuery;
  const statsError = statsQuery.isError && stats === undefined;
  // The tile carries no range of its own: it only shows a number that
  // answers the window the pills name now.
  const statsCurrent = statsQuery.data !== undefined && !statsQuery.isPlaceholderData;
  const statsLoading = statsQuery.isFetching && !statsCurrent;

  const allTraps: TrapRow[] = useMemo(() => trapsRes ?? [], [trapsRes]);

  const { data: devices } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/devices'),
    staleTime: 300_000,
  });
  const deviceName = (id?: number) =>
    id ? ((devices ?? []).find((d) => d.id === id)?.name ?? `DEV-${id}`) : '';

  const needle = searchQuery.trim().toLowerCase();
  const traps = needle
    ? allTraps.filter((t) =>
        [t.trap_oid, t.trap_type, t.source_ip, t.severity, t.message]
          .filter(Boolean)
          .some((v) => String(v).toLowerCase().includes(needle)),
      )
    : allTraps;

  const chart = useMemo(() => timeBucketSeries(stats?.over_time), [stats]);
  const severityOptions = (stats?.by_severity ?? [])
    .map((row) => row.key)
    .filter((key) => key !== '');
  // A linked severity the window's statistics do not hold still needs its
  // option, or the select would read "All severities" over a filtered list.
  if (severityFilter && !severityOptions.includes(severityFilter)) {
    severityOptions.unshift(severityFilter);
  }
  const severityRows = (stats?.by_severity ?? []).map((row) => ({
    key: row.key || 'unknown',
    value: row.count,
  }));
  const typeRows = (stats?.by_type ?? []).map((row) => ({ key: row.key, value: row.count }));

  const columns = useMemo<ColumnDef<TrapRow, unknown>[]>(
    () => [
      {
        accessorKey: 'timestamp',
        header: 'Time',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap font-mono text-xs text-text-dim"
            title={formatRelativeTime(row.original.timestamp)}
          >
            {formatShortDateTime(row.original.timestamp)}
          </span>
        ),
      },
      {
        accessorKey: 'source_ip',
        header: 'Source Device',
        cell: ({ row }) =>
          row.original.source_ip ? (
            // An operator triaging a trap usually wants the syslog around
            // it, so the source address opens the syslog page filtered to it.
            <Link
              to={`/syslog?search=${encodeURIComponent(row.original.source_ip)}`}
              onClick={(e) => e.stopPropagation()}
              title={`Show syslog entries from ${row.original.source_ip}`}
              className="font-mono text-xs text-accent-text underline-offset-2 hover:underline"
            >
              {row.original.source_ip}
            </Link>
          ) : (
            <span className="font-mono text-xs text-text">
              DEV-{row.original.device_id ?? '?'}
            </span>
          ),
      },
      {
        accessorKey: 'trap_type',
        header: 'Trap Type / OID',
        cell: ({ row }) => (
          <div>
            <div className="font-semibold text-xs text-text">
              {row.original.trap_type || 'SNMP Trap'}
            </div>
            <div className="font-mono text-[11px] text-accent">{row.original.trap_oid}</div>
          </div>
        ),
      },
      {
        accessorKey: 'severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
              SEVERITY_STYLE[(row.original.severity ?? '').toLowerCase()] ??
                'bg-bg-panel text-text-dim',
            )}
          >
            {row.original.severity || '—'}
          </span>
        ),
      },
      {
        accessorKey: 'message',
        header: 'Message',
        cell: ({ row }) => (
          <span className="line-clamp-2 max-w-xl text-[11px] text-text-dim">
            {row.original.message || '—'}
          </span>
        ),
      },
    ],
    [],
  );

  const extraChips: FilterChip[] = [
    ...(severityFilter !== ''
      ? [
          {
            key: 'severity',
            label: `Severity: ${severityFilter}`,
            onRemove: () => updateFilters({ severity: '' }),
          },
        ]
      : []),
    ...(trapType !== ''
      ? [
          {
            key: 'trapType',
            label: `Trap type: ${trapType}`,
            onRemove: () => {
              trapTypeBox.setDraft('');
              updateFilters({ trapType: '' });
            },
          },
        ]
      : []),
    ...(searchQuery.trim() !== ''
      ? [{ key: 'search', label: `Search: ${searchQuery.trim()}`, onRemove: () => setSearchQuery('') }]
      : []),
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
            <RadioTower className="h-3.5 w-3.5" />
            Telemetry / SNMP Traps Explorer
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            Real-Time SNMPv2c / v3 Trap Stream & VarBind Inspector
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label="Time window"
            className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1"
          >
            {RANGES.map((r) => (
              <button
                key={r.value}
                type="button"
                aria-pressed={hours === r.hours}
                onClick={() => updateFilters({ hours: r.hours })}
                className={cn(
                  'rounded px-2 py-1 font-mono text-[11px] font-medium',
                  hours === r.hours ? 'bg-accent text-on-accent' : 'text-text-dim hover:text-text',
                )}
              >
                {r.value}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* A failed statistics request must not read as "0 traps". */}
      {statsError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>
            Could not load the trap statistics:{' '}
            {statsErrorValue instanceof Error ? statsErrorValue.message : 'request failed'}
          </span>
          <button
            type="button"
            onClick={() => void refetchStats()}
            className="min-h-6 rounded-md border border-border bg-bg-panel px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Retry
          </button>
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
            <div className="rounded-xl border border-border bg-bg-card p-4 xl:col-span-2">
              <TimeSeriesChart
                title={`Trap volume — ${range}`}
                timestamps={chart.timestamps}
                series={[{ label: 'Traps', color: 'var(--fwmon-series-3)', values: chart.values }]}
                kind="count"
                {...statsLoad.chartProps}
              />
            </div>
            <div className="space-y-3">
              <div className="rounded-xl border border-border bg-bg-card p-3.5">
                <div className="text-[10px] uppercase text-text-faint">Traps in {range}</div>
                <div className="mt-0.5 font-mono text-lg font-bold text-text">
                  <SkeletonValue loading={statsLoading} width="w-12" height="1.25rem" />
                  {statsLoading ? null : statsCurrent ? formatNumber(stats?.total ?? 0) : '—'}
                </div>
              </div>
              <BarList title="Severity" rows={severityRows} empty="No severity data." />
            </div>
          </div>

          {typeRows.length > 0 && (
            <BarList title="Top trap types" rows={typeRows} empty="No trap type data." />
          )}
        </>
      )}

      <EventFilterBar
        filters={{ deviceId }}
        onChange={(next) => updateFilters({ deviceId: next.deviceId ?? '' })}
        // The window is not a filter and stays.
        onClear={() => {
          trapTypeBox.setDraft('');
          setSearchQuery('');
          updateFilters({ deviceId: '', severity: '', trapType: '' });
        }}
        extraActiveCount={
          (severityFilter !== '' ? 1 : 0) +
          (trapTypeBox.draft.trim() !== '' ? 1 : 0) +
          (searchQuery.trim() !== '' ? 1 : 0)
        }
        extraChips={extraChips}
        // The trap endpoint has no probe parameter.
        withProbe={false}
        testId="traps-filter-bar"
        search={
          <FilterSearch
            type="search"
            value={searchQuery}
            // No page reset: this box filters the rows already loaded, as
            // its placeholder says, so changing page would discard them.
            onChange={setSearchQuery}
            placeholder="Search the loaded page only (OID, type, message)..."
            ariaLabel="Search the loaded traps by OID, type or message"
            mono
          />
        }
        trailing={
          <RefreshButton
            queryKeys={[['snmp-traps'], ['trap-stats']]}
            label="Refresh"
            className="h-7 py-0"
          />
        }
      >
        <FilterSelect
          value={severityFilter}
          onChange={(e) => updateFilters({ severity: e.target.value })}
          aria-label="Filter by trap severity"
        >
          <option value="">All severities</option>
          {severityOptions.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </FilterSelect>
        <FilterInput
          type="text"
          value={trapTypeBox.draft}
          onChange={(e) => trapTypeBox.setDraft(e.target.value)}
          onBlur={trapTypeBox.flush}
          onKeyDown={(e) => {
            if (e.key === 'Enter') trapTypeBox.flush();
          }}
          placeholder="Trap type (exact)"
          aria-label="Filter by trap type"
        />
      </EventFilterBar>

      <LoadNotice notice={listLoad.notice} />

      <div className="fwmon-load-host" ref={listHostRef}>
        <ResponsiveDataView
          data={traps}
          columns={columns}
          isLoading={isLoading}
          isError={listLoad.showError}
          error={listErrorValue}
          onRetry={() => void refetchList()}
          onRowClick={(row) => setSelectedTrap(row)}
          // With no total, a last page that came back exactly full leads to an
          // empty one: that is the end of the list, not an empty window.
          emptyTitle={
            page > 0 && !needle
              ? 'No more traps in this window.'
              : 'No SNMP traps received in this window.'
          }
          renderMobileCard={(t) => (
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-xs text-text">{t.trap_type || 'SNMP Trap'}</span>
                <span className="font-mono text-[11px] text-text-dim">
                  {formatShortDateTime(t.timestamp)}
                </span>
              </div>
              <div className="font-mono text-xs text-accent break-all">{t.trap_oid}</div>
              {t.message && <div className="text-[11px] text-text-dim">{t.message}</div>}
            </div>
          )}
        />
        <LoadingOverlay {...listLoad.overlay} hostRef={listHostRef} />
      </div>

      <EventPager
        page={page}
        pageSize={LIST_PAGE_SIZE}
        onChange={setPage}
        // The trap endpoint reports no total, so the pager cannot count the
        // pages: it offers "Next" while the page it loaded came back FULL,
        // and stops on the first short page. Without this every trap past
        // the first 100 rows of the window was unreachable.
        hasMore={allTraps.length >= LIST_PAGE_SIZE}
      />


      <SlideOverDrawer
        open={Boolean(selectedTrap)}
        onOpenChange={(open) => {
          if (!open) setSelectedTrap(null);
        }}
        title="SNMP Trap Inspector"
        subtitle={selectedTrap?.trap_oid}
        size="lg"
      >
        {selectedTrap && (
          <div className="space-y-4">
            <DetailSection
              title="Trap"
              fields={[
                [
                  'When',
                  selectedTrap.timestamp ? formatDateTime(selectedTrap.timestamp) : '—',
                ],
                ['OID', selectedTrap.trap_oid],
                ['Type', selectedTrap.trap_type],
                ['Severity', selectedTrap.severity],
              ]}
            />
            <DetailSection
              title="Source"
              fields={[
                [
                  'Source IP',
                  selectedTrap.source_ip ? (
                    <Link
                      to={`/syslog?search=${encodeURIComponent(selectedTrap.source_ip)}`}
                      title={`Show syslog entries from ${selectedTrap.source_ip}`}
                      className="text-accent-text underline"
                    >
                      {selectedTrap.source_ip}
                    </Link>
                  ) : (
                    ''
                  ),
                ],
                [
                  'Device',
                  selectedTrap.device_id ? (
                    <Link
                      to={`/devices/${selectedTrap.device_id}`}
                      className="text-accent-text underline"
                    >
                      {deviceName(selectedTrap.device_id)}
                    </Link>
                  ) : (
                    ''
                  ),
                ],
                ['Probe', selectedTrap.probe_id ? `#${selectedTrap.probe_id}` : ''],
              ]}
            />
            <DetailSection title="Message" fields={[['Message', selectedTrap.message]]} />
            <details className="rounded-lg border border-border bg-bg-card p-3">
              <summary className="cursor-pointer text-xs font-semibold text-text">
                Raw JSON
              </summary>
              <pre className="mt-2 max-h-64 overflow-auto rounded border border-border bg-bg-panel p-2 font-mono text-[10px] text-text-dim">
                {JSON.stringify(selectedTrap, null, 2)}
              </pre>
            </details>
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
}
