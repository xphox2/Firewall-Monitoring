import { useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { ScrollText } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatDateTime, formatNumber, formatRelativeTime, formatShortDateTime } from '@/lib/utils';
import { timeBucketSeries } from '@/lib/events';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { BarList } from '@/components/ui/bar-list';
import { SkeletonValue } from '@/components/ui/skeleton';
import { DetailSection } from '@/components/ui/detail-section';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { buildSyslogQuery, LIST_PAGE_SIZE, type SyslogFilters } from '@/lib/list-filters';
import { EventFilterBar } from '@/components/events/event-filter-bar';
import { EventPager } from '@/components/events/event-pager';
import { ColumnDef } from '@tanstack/react-table';
import { FilterSearch, FilterSelect } from '@/components/ui/filter-bar';
import { ParsedSyslogFields } from '@/components/alerts/parsed-syslog-fields';
import { parseSyslogKeyValues, syslogTypeTone } from '@/lib/syslog-parse';
import { parseSyslogUrlFilters, writeSyslogUrlFilters, type SyslogUrlFilters } from '@/lib/syslog-url';
import { hoursRangeLabel, syslogStatsBasis } from '@/lib/syslog-stats';
import { useDebouncedText } from '@/lib/use-debounced-text';
import { useFilterLoad } from '@/lib/use-filter-load';
import { useChartLoad } from '@/lib/use-chart-load';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';
import type { FilterChip } from '@/components/ui/filter-chips';

interface SyslogRow {
  id: number;
  timestamp: string;
  device_id?: number;
  probe_id?: number;
  hostname?: string;
  app_name?: string;
  process_id?: string;
  message_id?: string;
  structured_data?: string;
  source_ip?: string;
  severity: number;
  facility?: number;
  priority?: number;
  message: string;
}

interface SyslogStats {
  total?: number;
  /** Set when the answer comes from the ingest meter (whole UTC hours). */
  window_from?: string | null;
  partial?: boolean;
  coverage_from?: string | null;
  by_severity?: Array<{ key: string; count: number }>;
  over_time?: Array<{ bucket: string; count: number }>;
}

const SEVERITY_NAMES: Record<number, { label: string; badgeClass: string }> = {
  0: { label: '0 Emerg', badgeClass: 'bg-sig-crit/20 text-sig-crit-text' },
  1: { label: '1 Alert', badgeClass: 'bg-sig-crit/20 text-sig-crit-text' },
  2: { label: '2 Crit', badgeClass: 'bg-sig-crit/15 text-sig-crit-text' },
  3: { label: '3 Error', badgeClass: 'bg-sig-warn/20 text-sig-warn-text' },
  4: { label: '4 Warn', badgeClass: 'bg-sig-warn/15 text-sig-warn-text' },
  5: { label: '5 Notice', badgeClass: 'bg-accent/15 text-accent-text' },
  6: { label: '6 Info', badgeClass: 'bg-bg-panel text-text-dim' },
  7: { label: '7 Debug', badgeClass: 'bg-bg-panel text-text-faint' },
};

const FACILITIES: Record<number, string> = {
  0: 'kern',
  1: 'user',
  2: 'mail',
  3: 'daemon',
  4: 'auth',
  5: 'syslog',
  6: 'lpr',
  7: 'news',
  8: 'uucp',
  9: 'cron',
  10: 'authpriv',
  11: 'ftp',
  12: 'ntp',
  13: 'audit',
  14: 'alert',
  15: 'clock',
  16: 'local0',
  17: 'local1',
  18: 'local2',
  19: 'local3',
  20: 'local4',
  21: 'local5',
  22: 'local6',
  23: 'local7',
};

const RANGES = [
  { value: '1h', hours: 1 },
  { value: '6h', hours: 6 },
  { value: '12h', hours: 12 },
  { value: '24h', hours: 24 },
  { value: '7d', hours: 168 },
  { value: '30d', hours: 720 },
] as const;

const TYPE_TONE: Record<string, string> = {
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  notice: 'bg-accent/15 text-accent-text',
  info: 'bg-accent/15 text-accent-text',
};

/** The opt-in auto-refresh period. */
const AUTO_REFRESH_MS = 10_000;

interface SyslogListResponse {
  messages?: SyslogRow[] | null;
  total?: number;
  total_capped?: boolean;
}

export function SyslogWorkspace() {
  /*
   * The filters live in the URL (`hours`, `device_id`, `probe_id`,
   * `severity`, `search` - the legacy keys), so a pivot from another page
   * ("Related syslog" on an alert, a trap's source address) lands on the
   * filtered view and a filtered view can be bookmarked.
   */
  const [searchParams, setSearchParams] = useSearchParams();
  const urlFilters = useMemo(() => parseSyslogUrlFilters(searchParams), [searchParams]);
  const { hours, deviceId, probeId, severity: severityFilter, search } = urlFilters;
  const rangeLabel = hoursRangeLabel(hours);

  const [selected, setSelected] = useState<SyslogRow | null>(null);
  const [page, setPage] = useState(0);
  // Auto-refresh is opt-in: a poll re-runs the full-text scan and shifts the
  // rows under an operator who is reading page 3.
  const [autoRefresh, setAutoRefresh] = useState(false);

  const updateFilters = (patch: Partial<SyslogUrlFilters>) => {
    setSearchParams(writeSyslogUrlFilters(searchParams, patch), { replace: true });
  };

  // Full-text search is a LIKE scan over the window (the handler says so
  // itself), so it is applied when the operator pauses, not per keystroke.
  const searchBox = useDebouncedText(search, (next) => updateFilters({ search: next }));

  // Any filter change - from the bar, the Back button or a link - starts
  // again at the first page. Reset during render so no request goes out
  // with the new filters and the old offset.
  const filterKeyOf = (f: SyslogUrlFilters) =>
    [f.hours, f.deviceId, f.probeId, f.severity, f.search].join('|');
  const filterKey = filterKeyOf(urlFilters);
  const [seenFilterKey, setSeenFilterKey] = useState(filterKey);
  if (seenFilterKey !== filterKey) {
    setSeenFilterKey(filterKey);
    setPage(0);
  }

  /*
   * The server's filters for `GET /admin/api/syslog`: probe_id, device_id,
   * severity, search.
   *
   * `severity` is a CEILING here — the server returns everything at or
   * below it — so the label says so.
   */
  const syslogFilters = useMemo<SyslogFilters>(
    () => ({ severity: severityFilter, search, deviceId, probeId }),
    [severityFilter, search, deviceId, probeId],
  );

  const listKey = ['raw-syslog', hours, syslogFilters, page] as const;
  const listQuery = useQuery({
    queryKey: listKey,
    queryFn: ({ signal }) => {
      const params = buildSyslogQuery(syslogFilters, hours, LIST_PAGE_SIZE, page * LIST_PAGE_SIZE);
      return apiFetch<SyslogListResponse | null>(`/admin/api/syslog?${params.toString()}`, {
        signal,
      });
    },
    refetchInterval: autoRefresh ? AUTO_REFRESH_MS : false,
    // A filter change keeps the previous rows under the loading overlay.
    placeholderData: keepPreviousData,
  });
  const { isLoading, error: listErrorValue, refetch: refetchList } = listQuery;
  // Cancel, a failed load and a failed refresh keep the rows on screen and
  // say so; Cancel and a failure also put the filters back to those rows.
  const listLoad = useFilterLoad({
    query: listQuery,
    queryKey: listKey,
    filters: { ...urlFilters, page },
    restore: (f) => {
      setSeenFilterKey(filterKeyOf(f));
      setPage(f.page);
      setSearchParams(
        (current) =>
          writeSyslogUrlFilters(current, {
            hours: f.hours,
            deviceId: f.deviceId,
            probeId: f.probeId,
            severity: f.severity,
            search: f.search,
          }),
        { replace: true },
      );
    },
    what: 'syslog messages',
    label: 'Loading syslog messages…',
  });
  const syslogRes = listLoad.data;
  const listHostRef = useRef<HTMLDivElement | null>(null);

  const statsKey = ['syslog-stats', hours] as const;
  const statsQuery = useQuery({
    queryKey: statsKey,
    queryFn: ({ signal }) =>
      apiFetch<SyslogStats | null>(`/admin/api/syslog/stats?hours=${hours}`, { signal }),
    refetchInterval: autoRefresh ? 30_000 : false,
    placeholderData: keepPreviousData,
  });
  const statsLoad = useChartLoad({
    query: statsQuery,
    queryKey: statsKey,
    what: 'syslog volume',
    emptyMessage: 'No syslog messages in this window.',
  });
  const stats = statsLoad.data;
  const { error: statsErrorValue, refetch: refetchStats } = statsQuery;
  // Nothing to draw and the request failed: the page says so, with Retry.
  const statsError = statsQuery.isError && stats === undefined;
  // The tiles carry no range of their own, so they only show numbers that
  // answer the window the pills name now.
  const statsCurrent = statsQuery.data !== undefined && !statsQuery.isPlaceholderData;
  const statsLoading = statsQuery.isFetching && !statsCurrent;

  const selectedId = selected?.id ?? null;
  const {
    data: detailRes,
    isError: detailError,
    error: detailErrorValue,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ['syslog-detail', selectedId, selected?.timestamp],
    // The row's own timestamp names the partition, so the lookup is one
    // single-leaf fetch instead of an index scan per partition.
    queryFn: () =>
      apiFetch<SyslogRow>(
        `/admin/api/syslog/${selectedId}${
          selected?.timestamp ? `?ts=${encodeURIComponent(selected.timestamp)}` : ''
        }`,
      ),
    enabled: selectedId !== null,
    retry: false,
  });
  // The clicked row already holds every field the detail shows, so the
  // drawer opens at once and survives a failed detail request.
  const detail: SyslogRow | null = detailRes ?? selected;

  const messages: SyslogRow[] = syslogRes?.messages ?? [];
  // The server reports the total and whether it was CAPPED (the count stops
  // at 10,000, so a capped total is a lower bound).
  const syslogTotal: number | undefined = syslogRes?.total;
  const syslogCapped = Boolean(syslogRes?.total_capped);

  const { data: devices } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/devices'),
    staleTime: 300_000,
  });
  const deviceName = (id?: number) =>
    id ? ((devices ?? []).find((d) => d.id === id)?.name ?? `DEV-${id}`) : '';

  const chart = useMemo(() => timeBucketSeries(stats?.over_time), [stats]);
  // by_severity keys are display names ("Emergency", "Critical", …) from the
  // stats meter, not numeric ids.
  const severityRows = (stats?.by_severity ?? []).map((row) => ({
    key: row.key || 'Unknown',
    value: row.count,
  }));

  const columns = useMemo<ColumnDef<SyslogRow, unknown>[]>(
    () => {
      // A cell that narrows the list to "everything from this source".
      const pivot = (value: string | undefined) =>
        value ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setSearchParams(
                (current) => writeSyslogUrlFilters(current, { search: value }),
                { replace: true },
              );
            }}
            title={`Show all syslog entries from ${value}`}
            className="font-mono text-xs text-accent-text underline-offset-2 hover:underline"
          >
            {value}
          </button>
        ) : (
          <span className="text-text-faint">—</span>
        );
      return [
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
          header: 'Source IP',
          cell: ({ row }) => pivot(row.original.source_ip),
        },
        {
          accessorKey: 'hostname',
          header: 'Hostname',
          meta: { hideUntil: 'md' },
          cell: ({ row }) => (
            <div>
              {pivot(row.original.hostname)}
              {row.original.app_name && (
                <div className="text-[10px] text-text-faint">{row.original.app_name}</div>
              )}
            </div>
          ),
        },
        {
          accessorKey: 'severity',
          header: 'Severity',
          cell: ({ row }) => {
            const sev = SEVERITY_NAMES[row.original.severity] ?? SEVERITY_NAMES[6];
            return (
              <span
                className={cn(
                  'whitespace-nowrap rounded px-2 py-0.5 font-mono text-[10px] font-semibold uppercase',
                  sev.badgeClass,
                )}
              >
                {sev.label}
              </span>
            );
          },
        },
        {
          id: 'type',
          header: 'Type',
          meta: { hideUntil: 'lg' },
          cell: ({ row }) => {
            // The firewall's own `type=` category (traffic, utm, event …).
            const type = parseSyslogKeyValues(row.original.message).type;
            if (!type) return <span className="text-text-faint">—</span>;
            return (
              <span
                className={cn(
                  'rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase',
                  TYPE_TONE[syslogTypeTone(type)],
                )}
              >
                {type}
              </span>
            );
          },
        },
        {
          accessorKey: 'message',
          header: 'Raw Syslog Payload',
          cell: ({ row }) => (
            <div className="font-mono text-xs text-text truncate max-w-2xl">
              {row.original.message}
            </div>
          ),
        },
      ];
    },
    [setSearchParams],
  );

  const extraChips: FilterChip[] = [
    ...(severityFilter !== ''
      ? [
          {
            key: 'severity',
            label: `Severity: ${SEVERITY_NAMES[Number(severityFilter)]?.label ?? severityFilter}${
              severityFilter === '0' ? '' : ' or worse'
            }`,
            onRemove: () => updateFilters({ severity: '' }),
          },
        ]
      : []),
    ...(search !== ''
      ? [
          {
            key: 'search',
            label: `Search: ${search}`,
            onRemove: () => {
              searchBox.setDraft('');
              updateFilters({ search: '' });
            },
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
            <ScrollText className="h-3.5 w-3.5" />
            Telemetry / Raw Syslog Explorer
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            Raw Syslog Stream & RFC5424/3164 Inspector
          </h1>
        </div>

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

      {statsError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>
            Could not load the syslog statistics:{' '}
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
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
          <div className="rounded-xl border border-border bg-bg-card p-4 xl:col-span-2">
            <TimeSeriesChart
              title={`Syslog volume — ${rangeLabel}`}
              timestamps={chart.timestamps}
              series={[{ label: 'Messages', color: 'var(--fwmon-series-1)', values: chart.values }]}
              kind="count"
              {...statsLoad.chartProps}
            />
          </div>
          <div className="space-y-3">
            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <div className="text-[10px] uppercase text-text-faint">Messages in {rangeLabel}</div>
              <div className="mt-0.5 font-mono text-lg font-bold text-text">
                <SkeletonValue loading={statsLoading} width="w-12" height="1.25rem" />
                {statsLoading
                  ? null
                  : statsCurrent
                    ? formatNumber(stats?.total ?? 0)
                    : '—'}
              </div>
              {/* Which counter this is: stored rows, or messages received. */}
              {statsCurrent && (
                <div className="mt-0.5 text-[10px] text-text-faint">
                  {syslogStatsBasis(stats, hours, formatShortDateTime)}
                </div>
              )}
            </div>
            <BarList title="Severity" rows={severityRows} empty="No severity data." />
          </div>
        </div>
      )}

      <EventFilterBar
        filters={{ deviceId, probeId }}
        onChange={(next) =>
          updateFilters({ deviceId: next.deviceId ?? '', probeId: next.probeId ?? '' })
        }
        // The bar clears its own two fields through onChange; the window is
        // not a filter and stays.
        onClear={() => {
          searchBox.setDraft('');
          updateFilters({ deviceId: '', probeId: '', severity: '', search: '' });
        }}
        // The typed text, not the applied one: Clear appears as the operator
        // types rather than after the pause.
        extraActiveCount={
          (severityFilter !== '' ? 1 : 0) + (searchBox.draft.trim() !== '' ? 1 : 0)
        }
        extraChips={extraChips}
        testId="syslog-filter-bar"
        search={
          // A real box, sized like the search it holds: an element without one
          // (display: contents) measures as a line of its own at the top of the page.
          <div
            className="flex min-w-[200px] max-w-[360px] flex-1"
            onBlur={searchBox.flush}
            onKeyDown={(e) => {
              if (e.key === 'Enter') searchBox.flush();
            }}
          >
            <FilterSearch
              type="search"
              value={searchBox.draft}
              onChange={searchBox.setDraft}
              placeholder="Full-text search raw syslog messages..."
              ariaLabel="Full-text search raw syslog messages"
              mono
            />
          </div>
        }
        trailing={
          <>
            <label
              className="inline-flex items-center gap-1.5 text-[11px] text-text-dim"
              title="Reload the list every 10 seconds while this tab is visible"
            >
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
              />
              Auto-refresh
            </label>
            <RefreshButton
              queryKeys={[['raw-syslog'], ['syslog-stats']]}
              label="Refresh"
              className="h-7 py-0"
            />
          </>
        }
      >
        <FilterSelect
          value={severityFilter}
          onChange={(e) => updateFilters({ severity: e.target.value })}
          aria-label="Filter by syslog severity (this level and more severe)"
        >
          <option value="">All Severities (0-7)</option>
          {Object.entries(SEVERITY_NAMES).map(([k, v]) => (
            <option key={k} value={k}>
              {v.label}
              {k === '0' ? '' : ' or worse'}
            </option>
          ))}
        </FilterSelect>
      </EventFilterBar>

      <LoadNotice notice={listLoad.notice} />

      <div className="fwmon-load-host" ref={listHostRef}>
        <ResponsiveDataView
          data={messages}
          columns={columns}
          isLoading={isLoading}
          // A failed list must not read as "no messages".
          isError={listLoad.showError}
          error={listErrorValue}
          onRetry={() => void refetchList()}
          onRowClick={(row) => setSelected(row)}
          emptyTitle={
            page > 0 ? 'No more syslog messages in this window.' : 'No raw syslog messages matching filter.'
          }
          renderMobileCard={(msg) => (
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-accent">
                  {msg.hostname || msg.source_ip}
                </span>
                <span className="font-mono text-[11px] text-text-dim">
                  {formatShortDateTime(msg.timestamp)}
                </span>
              </div>
              <div className="font-mono text-xs text-text line-clamp-2 break-all">{msg.message}</div>
            </div>
          )}
        />
        <LoadingOverlay {...listLoad.overlay} hostRef={listHostRef} />
      </div>

      <EventPager
        page={page}
        total={syslogTotal}
        pageSize={LIST_PAGE_SIZE}
        onChange={setPage}
        capped={syslogCapped}
        hasMore={messages.length >= LIST_PAGE_SIZE}
      />

      <SlideOverDrawer
        open={selectedId !== null}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        title={`Syslog Message #${selectedId ?? ''}`}
        subtitle="RFC5424/3164 header, parsed fields and the raw payload."
        size="lg"
      >
        {!detail ? (
          <p className="p-6 text-center text-xs text-text-dim">Loading message…</p>
        ) : (
          <div className="space-y-4">
            {detailError && (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text"
              >
                <span>
                  Could not reload this message (
                  {detailErrorValue instanceof Error ? detailErrorValue.message : 'request failed'}
                  ). Showing the row as it was listed.
                </span>
                <button
                  type="button"
                  onClick={() => void refetchDetail()}
                  className="rounded-md border border-border bg-bg-panel px-2 py-0.5 text-[11px] font-medium text-text hover:bg-bg-hover"
                >
                  Retry
                </button>
              </div>
            )}
            <DetailSection
              title="Message"
              fields={[
                ['When', detail.timestamp ? formatDateTime(detail.timestamp) : '—'],
                ['Hostname', detail.hostname],
                ['Source IP', detail.source_ip],
                [
                  'Device',
                  detail.device_id ? (
                    <Link to={`/devices/${detail.device_id}`} className="text-accent-text underline">
                      {deviceName(detail.device_id)}
                    </Link>
                  ) : (
                    ''
                  ),
                ],
                ['App', detail.app_name],
                ['Process', detail.process_id],
                ['Message ID', detail.message_id],
              ]}
            />
            <DetailSection
              title="Priority"
              fields={[
                ['Severity', SEVERITY_NAMES[detail.severity]?.label ?? String(detail.severity)],
                [
                  'Facility',
                  detail.facility !== undefined
                    ? `${detail.facility}${
                        FACILITIES[detail.facility] ? ` (${FACILITIES[detail.facility]})` : ''
                      }`
                    : '',
                ],
                [
                  'Priority',
                  detail.priority !== undefined ? String(detail.priority) : '',
                ],
              ]}
            />
            <DetailSection
              title="Structured data"
              fields={[['SD', detail.structured_data]]}
            />
            {/* The firewall's key=value fields, labelled; nothing for a
                message that is not in that form. */}
            <ParsedSyslogFields raw={detail.message} />
            <div>
              <h4 className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-text-faint">
                Raw payload
              </h4>
              <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-bg-panel p-3 font-mono text-[11px] text-text whitespace-pre-wrap break-all">
                {detail.message}
              </pre>
            </div>
            <details className="rounded-lg border border-border bg-bg-card p-3">
              <summary className="cursor-pointer text-xs font-semibold text-text">
                Raw JSON
              </summary>
              <pre className="mt-2 max-h-64 overflow-auto rounded border border-border bg-bg-panel p-2 font-mono text-[10px] text-text-dim">
                {JSON.stringify(detail, null, 2)}
              </pre>
            </details>
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
}
