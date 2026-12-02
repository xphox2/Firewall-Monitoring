import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ScrollText } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatDateTime, formatRelativeTime } from '@/lib/utils';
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
  { value: '24h', hours: 24 },
  { value: '7d', hours: 168 },
  { value: '30d', hours: 720 },
] as const;

type Range = (typeof RANGES)[number]['value'];

export function SyslogWorkspace() {
  const [severityFilter, setSeverityFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [range, setRange] = useState<Range>('24h');
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [deviceId, setDeviceId] = useState('');
  const [probeId, setProbeId] = useState('');
  const [page, setPage] = useState(0);
  // Full-text search is a LIKE scan over the retention window (the handler says
  // so itself). Debounce so typing "severity" does not fire eight scans.
  const [debouncedSearch, setDebouncedSearch] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchQuery), 350);
    return () => clearTimeout(timer);
  }, [searchQuery]);

  const hours = RANGES.find((r) => r.value === range)?.hours ?? 24;

  /*
   * The server's filters for `GET /admin/api/syslog`: probe_id, device_id,
   * severity, search. The console offered only the severity and the search.
   *
   * `severity` is a CEILING here — the server returns everything at or
   * below it — so the label says so.
   */
  const syslogFilters = useMemo<SyslogFilters>(
    () => ({
      severity: severityFilter,
      search: debouncedSearch,
      deviceId,
      probeId,
    }),
    [severityFilter, debouncedSearch, deviceId, probeId],
  );

  const { data: syslogRes, isLoading } = useQuery({
    queryKey: ['raw-syslog', hours, syslogFilters, page],
    queryFn: () => {
      const params = buildSyslogQuery(syslogFilters, hours, LIST_PAGE_SIZE, page * LIST_PAGE_SIZE);
      return apiFetch<any>(`/admin/api/syslog?${params.toString()}`);
    },
    refetchInterval: 15_000,
  });

  const { data: stats, isError: statsError, isLoading: statsLoading } = useQuery({
    queryKey: ['syslog-stats', hours],
    queryFn: () => apiFetch<SyslogStats>(`/admin/api/syslog/stats?hours=${hours}`),
    refetchInterval: 30_000,
  });

  const { data: detail } = useQuery({
    queryKey: ['syslog-detail', selectedId],
    queryFn: () => apiFetch<SyslogRow>(`/admin/api/syslog/${selectedId}`),
    enabled: Boolean(selectedId),
  });

  const messages: SyslogRow[] = Array.isArray(syslogRes)
    ? syslogRes
    : syslogRes?.messages ?? syslogRes?.items ?? syslogRes?.data ?? [];
  // The server reports the total and whether it was CAPPED (the count stops
  // at 10,000, so a capped total is a lower bound).
  const syslogTotal: number | undefined = Array.isArray(syslogRes) ? undefined : syslogRes?.total;
  const syslogCapped: boolean = !Array.isArray(syslogRes) && Boolean(syslogRes?.total_capped);

  const chart = useMemo(() => timeBucketSeries(stats?.over_time), [stats]);
  // by_severity keys are display names ("Emergency", "Critical", …) from the
  // stats meter, not numeric ids.
  const severityRows = (stats?.by_severity ?? []).map((row) => ({
    key: row.key || 'Unknown',
    value: row.count,
  }));

  const columns = useMemo<ColumnDef<SyslogRow, unknown>[]>(
    () => [
      {
        accessorKey: 'timestamp',
        header: 'Time',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim whitespace-nowrap">
            {formatRelativeTime(row.original.timestamp)}
          </span>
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
                'rounded px-2 py-0.5 font-mono text-[10px] font-semibold uppercase',
                sev.badgeClass,
              )}
            >
              {sev.label}
            </span>
          );
        },
      },
      {
        accessorKey: 'hostname',
        header: 'Source',
        cell: ({ row }) => (
          <div>
            <div className="font-mono text-xs text-text">
              {row.original.hostname || row.original.source_ip || `Dev #${row.original.device_id ?? '?'}`}
            </div>
            {row.original.app_name && (
              <div className="text-[10px] text-text-faint">{row.original.app_name}</div>
            )}
          </div>
        ),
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
    ],
    [],
  );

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

        <div className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1">
          {RANGES.map((r) => (
            <button
              key={r.value}
              type="button"
              onClick={() => setRange(r.value)}
              className={cn(
                'rounded px-2 py-1 font-mono text-[11px] font-medium',
                range === r.value ? 'bg-accent text-on-accent' : 'text-text-dim hover:text-text',
              )}
            >
              {r.value}
            </button>
          ))}
        </div>
      </div>

      {statsError && (
        <div className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text" role="alert">
          Could not load syslog statistics.
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-3">
        <div className="rounded-xl border border-border bg-bg-card p-4 xl:col-span-2">
          <TimeSeriesChart
            title={`Syslog volume — ${range}`}
            timestamps={chart.timestamps}
            series={[{ label: 'Messages', color: 'var(--fwmon-series-1)', values: chart.values }]}
            kind="count"
            emptyMessage="No syslog messages in this window."
          />
        </div>
        <div className="space-y-3">
          <div className="rounded-xl border border-border bg-bg-card p-3.5">
            <div className="text-[10px] uppercase text-text-faint">Messages in {range}</div>
            <div className="mt-0.5 font-mono text-lg font-bold text-text">
              <SkeletonValue loading={statsLoading} width="w-12" height="1.25rem" />
              {statsLoading ? null : (stats?.total ?? 0)}
            </div>
          </div>
          <BarList title="Severity" rows={severityRows} empty="No severity data." />
        </div>
      </div>

      <EventFilterBar
        filters={{ deviceId, probeId }}
        onChange={(next) => {
          setDeviceId(next.deviceId ?? '');
          setProbeId(next.probeId ?? '');
          setPage(0);
        }}
        // The severity and the search live in their own state.
        onClear={() => {
          setSeverityFilter('');
          setSearchQuery('');
          // Now, not after the debounce: otherwise the cleared page first
          // runs the old full-text scan again.
          setDebouncedSearch('');
          setPage(0);
        }}
        // The typed text, not the debounced one: Clear appears as the
        // operator types rather than a third of a second later.
        extraActiveCount={(severityFilter !== '' ? 1 : 0) + (searchQuery.trim() !== '' ? 1 : 0)}
        testId="syslog-filter-bar"
        search={
          <FilterSearch
            type="search"
            value={searchQuery}
            onChange={(next) => {
              setSearchQuery(next);
              setPage(0);
            }}
            placeholder="Full-text search raw syslog messages..."
            ariaLabel="Full-text search raw syslog messages"
            mono
          />
        }
        trailing={
          <RefreshButton
            queryKeys={[['raw-syslog'], ['syslog-stats']]}
            label="Refresh"
            className="h-7 py-0"
          />
        }
      >
        <FilterSelect
          value={severityFilter}
          onChange={(e) => {
            setSeverityFilter(e.target.value);
            setPage(0);
          }}
          aria-label="Filter by syslog severity"
        >
          <option value="">All Severities (0-7)</option>
          {Object.entries(SEVERITY_NAMES).map(([k, v]) => (
            <option key={k} value={k}>
              {v.label}
            </option>
          ))}
        </FilterSelect>
      </EventFilterBar>

      <ResponsiveDataView
        data={messages}
        columns={columns}
        isLoading={isLoading}
        onRowClick={(row) => setSelectedId(row.id)}
        emptyTitle="No raw syslog messages matching filter."
        renderMobileCard={(msg) => (
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs font-semibold text-accent">
                {msg.hostname || msg.source_ip}
              </span>
              <span className="font-mono text-[11px] text-text-dim">
                {formatRelativeTime(msg.timestamp)}
              </span>
            </div>
            <div className="font-mono text-xs text-text line-clamp-2 break-all">{msg.message}</div>
          </div>
        )}
      />

      <EventPager
        page={page}
        total={syslogTotal}
        pageSize={LIST_PAGE_SIZE}
        onChange={setPage}
        capped={syslogCapped}
      />


      <SlideOverDrawer
        open={Boolean(selectedId)}
        onOpenChange={(open) => {
          if (!open) setSelectedId(null);
        }}
        title={`Syslog Message #${selectedId ?? ''}`}
        subtitle="RFC5424/3164 header and the raw payload."
        size="lg"
      >
        {!detail ? (
          <p className="p-6 text-center text-xs text-text-dim">Loading message…</p>
        ) : (
          <div className="space-y-4">
            <DetailSection
              title="Message"
              fields={[
                ['When', detail.timestamp ? formatDateTime(detail.timestamp) : '—'],
                ['Hostname', detail.hostname],
                ['Source IP', detail.source_ip],
                ['Device', detail.device_id ? `#${detail.device_id}` : ''],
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
