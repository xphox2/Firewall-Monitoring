import { useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  Activity,
  BarChart3,
  ShieldAlert,
} from 'lucide-react';
import { ApiError, apiFetch } from '@/lib/api';
import { useFilterLoad } from '@/lib/use-filter-load';
import { useChartLoad } from '@/lib/use-chart-load';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';
import type { FilterChip } from '@/components/ui/filter-chips';
import {
  cn,
  formatBytes,
  formatCompactNumber,
  formatDateTime,
  formatRelativeTime,
  formatShortDateTime,
} from '@/lib/utils';
import { Flag } from '@/components/ui/flag';
import {
  actionLabel,
  actionTone,
  activityLabel,
  classLabel,
  directionLabel,
  eventBytesInOutSeries,
  eventHitsSeries,
  secColumnsForClass,
  severityLabel,
  type SecColumnKey,
} from '@/lib/events';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { BarList } from '@/components/ui/bar-list';
import { DetailSection } from '@/components/ui/detail-section';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { ColumnDef } from '@tanstack/react-table';
import { EventFilterBar } from '@/components/events/event-filter-bar';
import { FilterSearch, FilterSelect } from '@/components/ui/filter-bar';
import { EventPager } from '@/components/events/event-pager';
import { secDayCountSeries, type SecDayCount } from '@/lib/events';
import {
  analyticsScopeLabel,
  buildAnalyticsQuery,
  type AnalyticsScope,
} from '@/lib/event-analytics';
import {
  buildNetEventQuery,
  buildSecEventQuery,
  EVENT_PAGE_SIZE,
  isIpOrCidr,
  type EventFilters,
} from '@/lib/event-filters';
import {
  legacyEventsTab,
  parseEventsUrlFilters,
  writeEventsUrlFilters,
  type EventsUrlFilters,
} from '@/lib/events-url';
import { hoursRangeLabel } from '@/lib/syslog-stats';
import { useDebouncedText } from '@/lib/use-debounced-text';
import { RawSyslogBridge } from '@/components/events/raw-syslog-bridge';

const EVENTS_TABS = ['stream', 'analytics', 'security', 'security-analytics'] as const;
type EventsTab = (typeof EVENTS_TABS)[number];

function isEventsTab(value: string | null | undefined): value is EventsTab {
  return (EVENTS_TABS as readonly string[]).includes(String(value ?? ''));
}

/** What every sub-tab is handed: the window and the URL-backed filters. */
interface SubTabProps {
  /** The window, in hours. */
  hours: number;
  /** The window as a label ("24h", "7d"). */
  rangeLabel: string;
  urlFilters: EventsUrlFilters;
  updateFilters: (patch: Partial<EventsUrlFilters>) => void;
}

interface NetEventRow {
  id: number;
  ts?: string;
  timestamp?: string;
  device_id: number;
  device_name?: string;
  vendor?: string;
  raw_id?: number | null;
  raw_ts?: string | null;
  activity?: number | null;
  action?: number | string;
  direction?: number | null;
  src_ip?: string | null;
  src_port?: number | null;
  src_country?: string | null;
  src_mac?: string | null;
  src_if?: string | null;
  src_zone?: string | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  dst_country?: string | null;
  dst_mac?: string | null;
  dst_if?: string | null;
  dst_zone?: string | null;
  proto?: number | string | null;
  app?: string | null;
  app_cat?: string | null;
  app_risk?: number | null;
  policy_id?: string | number | null;
  policy_name?: string | null;
  rule_key?: string | null;
  rule_uid?: string | null;
  rule_name?: string | null;
  rule_index?: number | null;
  ruleset?: string | null;
  user_name?: string | null;
  user_group?: string | null;
  src_hostname?: string | null;
  dev_type?: string | null;
  os_name?: string | null;
  bytes_in?: number | null;
  bytes_out?: number | null;
  bytes_sent?: number | null;
  bytes_rcvd?: number | null;
  pkts_in?: number | null;
  pkts_out?: number | null;
  duration_ms?: number | null;
  session_id?: string | null;
  nat_src_ip?: string | null;
  nat_src_port?: number | null;
  nat_dst_ip?: string | null;
  nat_dst_port?: number | null;
  threat_flag?: number | null;
  url_host?: string | null;
  url_path?: string | null;
  dns_qname?: string | null;
  dns_qtype?: number | null;
  web_cat?: string | null;
}

interface SecEventRow {
  id: number;
  ts?: string;
  timestamp?: string;
  device_id: number;
  device_name?: string;
  vendor?: string;
  raw_ts?: string | null;
  class?: number | null;
  event_class?: string;
  activity?: number | null;
  severity?: number | null;
  action?: number | null;
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  proto?: number | null;
  user_name?: string | null;
  src_hostname?: string | null;
  admin_user?: string | null;
  admin_src_ip?: string | null;
  admin_method?: string | null;
  sig_id?: string | null;
  sig_name?: string | null;
  signature?: string | null;
  threat_cat?: string | null;
  file_hash?: string | null;
  url_host?: string | null;
  tunnel_name?: string | null;
  tunnel_type?: string | null;
  tunnel_peer?: string | null;
  config_path?: string | null;
  config_obj?: string | null;
  config_old?: string | null;
  config_new?: string | null;
  wan_name?: string | null;
  metric_name?: string | null;
  metric_value?: number | null;
  message?: string | null;
  raw_id?: number | null;
}

const TIME_WINDOWS = [
  { label: '1h', hours: 1 },
  { label: '6h', hours: 6 },
  { label: '12h', hours: 12 },
  { label: '24h', hours: 24 },
  { label: '7d', hours: 168 },
  { label: '30d', hours: 720 },
] as const;

const ACTION_TONE_CLASS: Record<string, string> = {
  allow: 'bg-sig-ok/15 text-sig-ok-text',
  deny: 'bg-sig-crit/15 text-sig-crit-text',
  reject: 'bg-sig-warn/15 text-sig-warn-text',
  timeout: 'bg-accent/15 text-accent-text',
  neutral: 'bg-bg-panel text-text-dim',
};

/**
 * The verdict badge. Only an allow is green: a timeout, an "other" or an
 * unknown verdict is not an allow and must not look like one.
 */
function formatNetAction(raw: number | string | null | undefined): { label: string; tone: string } {
  if (typeof raw === 'number') {
    // normalize.Action: 1 allow, 2 deny, 3 reject, 4 timeout_close, 99 other.
    return { label: actionLabel(raw).toLowerCase(), tone: ACTION_TONE_CLASS[actionTone(raw)]! };
  }
  const s = String(raw ?? '').toLowerCase();
  if (!s) return { label: 'unknown', tone: ACTION_TONE_CLASS.neutral! };
  const tone =
    s.includes('deny') || s.includes('drop') || s.includes('block')
      ? 'deny'
      : s.includes('allow') || s.includes('accept') || s.includes('pass')
        ? 'allow'
        : 'neutral';
  return { label: s, tone: ACTION_TONE_CLASS[tone]! };
}

/** The device cell: a link to the device page, and the vendor it logs as. */
function DeviceCell({
  id,
  name,
  vendor,
}: {
  id: number;
  name?: string;
  vendor?: string;
}) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1 font-mono text-xs">
      {id ? (
        <Link
          to={`/devices/${id}`}
          onClick={(e) => e.stopPropagation()}
          className="text-accent-text underline-offset-2 hover:underline"
        >
          {name || `DEV-${id}`}
        </Link>
      ) : (
        <span className="text-text-dim">{name || '—'}</span>
      )}
      {vendor ? (
        <span className="rounded bg-bg-panel px-1 py-0.5 text-[9px] uppercase text-text-faint">
          {vendor}
        </span>
      ) : null}
    </span>
  );
}

/** A failed list or detail request: the reason, and a way to ask again. */
function LoadError({
  what,
  error,
  onRetry,
}: {
  what: string;
  error: unknown;
  onRetry: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
    >
      <span>
        Could not load {what}: {error instanceof Error ? error.message : 'request failed'}
      </span>
      <button
        type="button"
        onClick={onRetry}
        className="min-h-6 rounded-md border border-border bg-bg-panel px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
      >
        Retry
      </button>
    </div>
  );
}

/**
 * The state of an event detail that has no data to show.
 *
 * An event that has aged out of retention is a 404: that is said plainly
 * instead of leaving the drawer on "Loading…" for ever.
 */
function DetailState({
  isError,
  error,
  onRetry,
}: {
  isError: boolean;
  error: unknown;
  onRetry: () => void;
}) {
  if (!isError) {
    return <p className="p-6 text-center text-xs text-text-dim">Loading event…</p>;
  }
  if (error instanceof ApiError && error.status === 404) {
    return (
      <p role="status" className="p-6 text-center text-xs text-text-dim">
        This event is no longer available (it is outside retention).
      </p>
    );
  }
  return <LoadError what="this event" error={error} onRetry={onRetry} />;
}

function formatProto(proto: number | string | null | undefined): string {
  if (proto === null || proto === undefined || proto === '') return '—';
  if (typeof proto === 'number') {
    if (proto === 6) return 'TCP';
    if (proto === 17) return 'UDP';
    if (proto === 1) return 'ICMP';
    if (proto === 58) return 'ICMPv6';
    return String(proto);
  }
  return String(proto).toUpperCase();
}

export function EventsWorkspace() {
  /*
   * The tab, the window and every filter live in the URL (the legacy keys:
   * `hours`, `site_id`, `device_id`, … `sec_class`, … ), so a filtered view
   * can be bookmarked, shared and restored after a reload.
   *
   * `events_tab` is the legacy name of the tab: a legacy link
   * (`?events_tab=security`) still lands on the security stream.
   */
  const [searchParams, setSearchParams] = useSearchParams();
  const tabParam = searchParams.get('tab');
  const legacyTab = legacyEventsTab(searchParams.get('events_tab'));
  const activeTab: EventsTab = isEventsTab(tabParam)
    ? tabParam
    : isEventsTab(legacyTab)
      ? legacyTab
      : 'stream';

  const urlFilters = useMemo(() => parseEventsUrlFilters(searchParams), [searchParams]);
  const hours = urlFilters.hours;
  const rangeLabel = hoursRangeLabel(hours);

  const setTab = (tab: EventsTab) => {
    // Only the tab changes: the window and the filters stay in the URL.
    const next = new URLSearchParams(searchParams);
    next.set('tab', tab);
    next.delete('events_tab');
    setSearchParams(next, { replace: true });
  };

  const updateFilters = (patch: Partial<EventsUrlFilters>) => {
    setSearchParams(writeEventsUrlFilters(searchParams, patch), { replace: true });
  };

  const subTab: SubTabProps = { hours, rangeLabel, urlFilters, updateFilters };

  const tabButton = (tab: EventsTab, label: string, icon: React.ReactNode) => (
    <button
      type="button"
      onClick={() => setTab(tab)}
      aria-pressed={activeTab === tab}
      className={cn(
        'flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-1 text-xs font-medium transition-colors',
        activeTab === tab
          ? 'bg-bg-card text-text shadow-xs border border-border'
          : 'text-text-dim hover:text-text',
      )}
    >
      {icon}
      {label}
    </button>
  );

  return (
    <div className="space-y-4">
      {/* Compact Header so the Event Stream table sits immediately above the fold (y < 380px) */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
            <Activity className="h-3.5 w-3.5" />
            Telemetry / Normalized Firewall Events
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            Normalized Event Stream, Policy Analytics & IPS/UTM Security
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Range Pills */}
          <div
            role="group"
            aria-label="Time window"
            className="flex items-center gap-0.5 rounded-lg bg-bg-panel p-1 border border-border"
          >
            {TIME_WINDOWS.map((w) => (
              <button
                key={w.label}
                type="button"
                aria-pressed={hours === w.hours}
                onClick={() => updateFilters({ hours: w.hours })}
                className={cn(
                  'rounded px-2 py-1 text-xs font-mono font-medium transition-colors',
                  hours === w.hours
                    ? 'bg-accent text-on-accent'
                    : 'text-text-dim hover:text-text',
                )}
              >
                {w.label}
              </button>
            ))}
          </div>

          {/*
            The Sub-Tabs.

            The strip SCROLLS rather than wraps: four tab labels do not fit
            a 390px phone, and the shell clips whatever overflows, so a
            non-scrolling strip silently cut the last tab off.
          */}
          <div className="flex items-center gap-1 overflow-x-auto rounded-lg bg-bg-panel p-1 border border-border">
            {tabButton('stream', 'Event Stream', <Activity className="h-3.5 w-3.5 text-accent" />)}
            {tabButton(
              'analytics',
              'Policy & Geo Analytics',
              <BarChart3 className="h-3.5 w-3.5 text-accent" />,
            )}
            {tabButton(
              'security',
              'Security Events',
              <ShieldAlert className="h-3.5 w-3.5 text-accent" />,
            )}
            {tabButton(
              'security-analytics',
              'Security Analytics',
              <BarChart3 className="h-3.5 w-3.5 text-accent" />,
            )}
          </div>
        </div>
      </div>

      {activeTab === 'stream' && <EventStreamSubTab {...subTab} />}
      {activeTab === 'analytics' && <EventAnalyticsSubTab {...subTab} />}
      {activeTab === 'security' && <SecurityEventsSubTab {...subTab} />}
      {activeTab === 'security-analytics' && <SecurityAnalyticsSubTab {...subTab} />}
    </div>
  );
}

// ============================================================================
// SUB-TAB 1: EVENT STREAM (ABOVE THE FOLD!)
// ============================================================================
interface NetEventsResponse {
  events?: NetEventRow[] | null;
  total?: number;
  total_capped?: boolean;
}

function EventStreamSubTab({ hours, urlFilters, updateFilters }: SubTabProps) {
  const [selectedEventId, setSelectedEventId] = useState<number | null>(null);
  const [page, setPage] = useState(0);
  const offset = page * EVENT_PAGE_SIZE;

  /*
   * The server's filters for `GET /admin/api/events`: device_id, probe_id,
   * site_id, activity, action, src_ip, dst_ip and rule_key - all of them in
   * the URL.
   */
  const netFilters: EventFilters = useMemo(
    () => ({
      deviceId: urlFilters.deviceId,
      probeId: urlFilters.probeId,
      siteId: urlFilters.siteId,
      activity: urlFilters.activity,
      action: urlFilters.action,
      srcIp: urlFilters.srcIp,
      dstIp: urlFilters.dstIp,
      ruleKey: urlFilters.ruleKey,
    }),
    [urlFilters],
  );
  // What the filter bar itself edits (the action and the source address
  // have their own controls).
  const barFilters: EventFilters = {
    deviceId: urlFilters.deviceId,
    probeId: urlFilters.probeId,
    siteId: urlFilters.siteId,
    activity: urlFilters.activity,
    dstIp: urlFilters.dstIp,
    ruleKey: urlFilters.ruleKey,
  };

  // The server answers a malformed address with a 400, so the source box is
  // applied only once it holds a full address or CIDR - and when the
  // operator pauses, not per keystroke.
  const srcBox = useDebouncedText(urlFilters.srcIp, (next) => updateFilters({ srcIp: next }), {
    validate: isIpOrCidr,
  });

  // Any filter change - from the bar, the Back button or a link - starts
  // again at the first page.
  const filterKey = `${hours}|${JSON.stringify(netFilters)}`;
  const [seenFilterKey, setSeenFilterKey] = useState(filterKey);
  if (seenFilterKey !== filterKey) {
    setSeenFilterKey(filterKey);
    setPage(0);
  }

  const listKey = ['net-events', hours, netFilters, page] as const;
  const listQuery = useQuery({
    queryKey: listKey,
    queryFn: ({ signal }) => {
      const params = buildNetEventQuery(netFilters, hours, EVENT_PAGE_SIZE, offset);
      return apiFetch<NetEventsResponse | null>(`/admin/api/events?${params.toString()}`, {
        signal,
      });
    },
    refetchInterval: 15_000,
    // A filter change keeps the previous rows under the loading overlay.
    placeholderData: keepPreviousData,
  });
  const { isLoading, error: listErrorValue, refetch: refetchList } = listQuery;
  const listLoad = useFilterLoad({
    query: listQuery,
    queryKey: listKey,
    filters: { hours, netFilters, page },
    restore: (f) => {
      setSeenFilterKey(`${f.hours}|${JSON.stringify(f.netFilters)}`);
      setPage(f.page);
      updateFilters({
        hours: f.hours,
        deviceId: f.netFilters.deviceId ?? '',
        probeId: f.netFilters.probeId ?? '',
        siteId: f.netFilters.siteId ?? '',
        activity: f.netFilters.activity ?? '',
        action: f.netFilters.action ?? '',
        srcIp: f.netFilters.srcIp ?? '',
        dstIp: f.netFilters.dstIp ?? '',
        ruleKey: f.netFilters.ruleKey ?? '',
      });
    },
    what: 'events',
    label: 'Loading events…',
  });
  const eventsRes = listLoad.data;
  const listError = listLoad.showError;
  const listHostRef = useRef<HTMLDivElement | null>(null);

  const {
    data: eventDetail,
    isError: detailError,
    error: detailErrorValue,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ['net-event-detail', selectedEventId],
    queryFn: () => apiFetch<NetEventRow>(`/admin/api/events/${selectedEventId}`),
    enabled: selectedEventId !== null,
    retry: false,
  });

  const events: NetEventRow[] = eventsRes?.events ?? [];
  // The server reports the total and whether it was CAPPED (the count is
  // only computed up to a limit, so a capped total is a lower bound).
  const eventsTotal: number | undefined = eventsRes?.total;
  const eventsCapped = Boolean(eventsRes?.total_capped);

  const columns = useMemo<ColumnDef<NetEventRow, unknown>[]>(
    () => [
      {
        id: 'time',
        header: 'Time',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap font-mono text-xs text-text-dim"
            title={formatRelativeTime(row.original.ts || row.original.timestamp)}
          >
            {formatShortDateTime(row.original.ts || row.original.timestamp)}
          </span>
        ),
      },
      {
        id: 'device',
        header: 'Device',
        cell: ({ row }) => (
          <DeviceCell
            id={row.original.device_id}
            name={row.original.device_name}
            vendor={row.original.vendor}
          />
        ),
      },
      {
        accessorKey: 'src_ip',
        header: 'Source',
        cell: ({ row }) => (
          <div className="whitespace-nowrap font-mono text-xs">
            <Flag code={row.original.src_country} className="mr-1" />
            <span className="text-text">{row.original.src_ip || '—'}</span>
            {row.original.src_port ? <span className="text-text-faint">:{row.original.src_port}</span> : null}
          </div>
        ),
      },
      {
        accessorKey: 'dst_ip',
        header: 'Destination',
        cell: ({ row }) => (
          <div className="whitespace-nowrap font-mono text-xs">
            <Flag code={row.original.dst_country} className="mr-1" />
            <span className="text-text">{row.original.dst_ip || '—'}</span>
            {row.original.dst_port ? <span className="text-text-faint">:{row.original.dst_port}</span> : null}
            {row.original.proto ? (
              <span className="ml-1.5 text-[10px] uppercase text-text-faint">
                {formatProto(row.original.proto)}
              </span>
            ) : null}
          </div>
        ),
      },
      {
        id: 'action',
        header: 'Action',
        cell: ({ row }) => {
          const { label, tone } = formatNetAction(row.original.action);
          return (
            <span
              className={cn(
                'whitespace-nowrap rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                tone,
              )}
            >
              {label}
            </span>
          );
        },
      },
      {
        id: 'activity',
        header: 'Activity',
        meta: { hideUntil: 'lg' },
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">{activityLabel(row.original.activity)}</span>
        ),
      },
      {
        id: 'direction',
        header: 'Direction',
        meta: { hideUntil: 'xl' },
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {row.original.direction ? directionLabel(row.original.direction) : '—'}
          </span>
        ),
      },
      {
        id: 'app',
        header: 'App',
        meta: { hideUntil: 'lg' },
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {row.original.app || row.original.app_cat || '—'}
          </span>
        ),
      },
      {
        id: 'user',
        header: 'User',
        meta: { hideUntil: 'xl' },
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">{row.original.user_name || '—'}</span>
        ),
      },
      {
        id: 'bytes',
        header: 'Bytes ↓ / ↑',
        cell: ({ row }) => {
          const bytesIn = row.original.bytes_in ?? row.original.bytes_rcvd;
          const bytesOut = row.original.bytes_out ?? row.original.bytes_sent;
          if (bytesIn == null && bytesOut == null) {
            return <span className="font-mono text-xs text-text-faint">—</span>;
          }
          return (
            <span className="whitespace-nowrap font-mono text-xs text-text-dim">
              <span aria-label="bytes in">↓ {formatBytes(bytesIn ?? 0)}</span>{' '}
              <span aria-label="bytes out">↑ {formatBytes(bytesOut ?? 0)}</span>
            </span>
          );
        },
      },
      {
        id: 'threat',
        header: 'Threat',
        cell: ({ row }) =>
          row.original.threat_flag ? (
            <span
              className="rounded bg-sig-crit/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sig-crit-text"
              title="Threat-flagged event"
            >
              Threat
            </span>
          ) : null,
      },
    ],
    [],
  );

  return (
    <div className="space-y-3">
      {/* Compact filter bar: two lines at 1440, so the table starts high. */}
      <EventFilterBar
        testId="events-stream-filter-bar"
        filters={barFilters}
        onChange={(next) =>
          updateFilters({
            deviceId: next.deviceId ?? '',
            probeId: next.probeId ?? '',
            siteId: next.siteId ?? '',
            activity: next.activity ?? '',
            dstIp: next.dstIp ?? '',
            ruleKey: next.ruleKey ?? '',
          })
        }
        // "Clear" resets everything the operator can see, the action and the
        // source address included; the window is not a filter and stays.
        onClear={() => {
          srcBox.setDraft('');
          updateFilters({
            deviceId: '',
            probeId: '',
            siteId: '',
            activity: '',
            action: '',
            srcIp: '',
            dstIp: '',
            ruleKey: '',
          });
        }}
        withSite
        withRuleKey
        withDestination
        withActivity
        extraActiveCount={
          (urlFilters.action !== '' ? 1 : 0) + (srcBox.draft.trim() !== '' ? 1 : 0)
        }
        extraChips={[
          ...(urlFilters.action !== ''
            ? [
                {
                  key: 'action',
                  label: `Action: ${actionLabel(Number(urlFilters.action))}`,
                  onRemove: () => updateFilters({ action: '' }),
                },
              ]
            : []),
          ...(urlFilters.srcIp !== ''
            ? [
                {
                  key: 'srcIp',
                  label: `Source: ${urlFilters.srcIp}`,
                  onRemove: () => {
                    srcBox.setDraft('');
                    updateFilters({ srcIp: '' });
                  },
                },
              ]
            : []),
        ] satisfies FilterChip[]}
        search={
          // A real box, sized like the search it holds: an element without one
          // (display: contents) measures as a line of its own at the top of the page.
          <div
            className="flex min-w-[200px] max-w-[360px] flex-1"
            onBlur={srcBox.flush}
            onKeyDown={(e) => {
              if (e.key === 'Enter') srcBox.flush();
            }}
            title={srcBox.invalid ? 'Enter a full IP address or a CIDR' : undefined}
          >
            <FilterSearch
              value={srcBox.draft}
              onChange={srcBox.setDraft}
              placeholder="src IP or CIDR (exact)"
              ariaLabel="Filter by exact source IP or CIDR"
              mono
            />
          </div>
        }
        trailing={
          <RefreshButton
            queryKeys={[['net-events'], ['net-event-analytics'], ['net-event-rollups']]}
            label="Refresh"
            className="h-7 py-0"
          />
        }
      >
        <FilterSelect
          value={urlFilters.action}
          onChange={(e) => updateFilters({ action: e.target.value })}
          aria-label="Filter by firewall action"
        >
          <option value="">All Actions</option>
          <option value="1">Accept / Allow (1)</option>
          <option value="2">Deny / Drop (2)</option>
          <option value="3">Reject / Reset (3)</option>
          <option value="4">Timeout close (4)</option>
          <option value="99">Other (99)</option>
        </FilterSelect>
      </EventFilterBar>

      {srcBox.invalid && (
        <p className="text-[11px] text-sig-warn-text" role="status">
          The source filter is not applied yet: enter a full IP address or a CIDR.
        </p>
      )}

      <LoadNotice notice={listLoad.notice} />

      <div className="fwmon-load-host" ref={listHostRef}>
        <ResponsiveDataView
          data={events}
          columns={columns}
          isLoading={isLoading}
          // A failed list must not read as "no events".
          isError={listError}
          error={listErrorValue}
          onRetry={() => void refetchList()}
          onRowClick={(row) => setSelectedEventId(row.id)}
          emptyTitle={
            page > 0
              ? 'No more events in this window.'
              : 'No normalized firewall events in this window.'
          }
          renderMobileCard={(ev) => {
            const { label, tone } = formatNetAction(ev.action);
            return (
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className={cn('rounded px-2 py-0.5 text-[10px] font-semibold uppercase', tone)}>
                    {label}
                  </span>
                  <span className="font-mono text-[11px] text-text-dim">
                    {formatShortDateTime(ev.ts || ev.timestamp)}
                  </span>
                </div>
                <div className="font-mono text-xs text-text">
                  {ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port} ({formatProto(ev.proto)})
                </div>
                <div className="font-mono text-[10px] text-text-faint">
                  {ev.device_name || `DEV-${ev.device_id}`}
                </div>
              </div>
            );
          }}
        />
        <LoadingOverlay {...listLoad.overlay} hostRef={listHostRef} />
      </div>

      <EventPager
        page={page}
        total={eventsTotal}
        pageSize={EVENT_PAGE_SIZE}
        onChange={setPage}
        capped={eventsCapped}
        hasMore={events.length >= EVENT_PAGE_SIZE}
      />

      <SlideOverDrawer
        open={selectedEventId !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedEventId(null);
        }}
        title={`Normalized Event #${selectedEventId ?? ''}`}
        subtitle="Full normalized fields and the raw syslog line behind them."
      >
        {eventDetail ? (
          <NetEventInspector event={eventDetail} />
        ) : (
          <DetailState
            isError={detailError}
            error={detailErrorValue}
            onRetry={() => void refetchDetail()}
          />
        )}
      </SlideOverDrawer>
    </div>
  );
}

// ============================================================================
// SUB-TAB 2: POLICY & GEO ANALYTICS (SEPARATED FROM STREAM!)
// ============================================================================
/**
 * The first load of a panel whose charts are not drawn yet: the text, with
 * Cancel (Escape too) so a slow request can be stopped.
 */
function FirstLoad({ label, onCancel }: { label: string; onCancel?: () => void }) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  return (
    <div
      ref={hostRef}
      className="fwmon-load-host rounded-xl border border-border bg-bg-card p-6 text-center text-sm text-text-dim"
    >
      {label}
      <LoadingOverlay active label={label} dim={false} hostRef={hostRef} onCancel={onCancel} />
    </div>
  );
}

function hoursToDays(hours: number): number {
  // GetNetEventRollups only reads `days` (1..365, default 30), so the hour
  // ranges have to be expressed as whole days or the pills did nothing.
  return Math.min(365, Math.max(1, Math.ceil(hours / 24)));
}

function NetEventInspector({ event }: { event: NetEventRow }) {
  const action = formatNetAction(event.action);
  const totalBytes =
    (event.bytes_in ?? event.bytes_rcvd ?? 0) + (event.bytes_out ?? event.bytes_sent ?? 0);
  const endpoint = (ip?: string | null, port?: number | null) =>
    ip ? `${ip}${port ? `:${port}` : ''}` : '';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={cn(
            'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
            action.tone,
          )}
        >
          {action.label}
        </span>
        <span className="rounded bg-bg-panel px-2 py-0.5 text-[10px] uppercase text-text-dim">
          {activityLabel(event.activity)}
        </span>
        <span className="rounded bg-bg-panel px-2 py-0.5 text-[10px] uppercase text-text-dim">
          {directionLabel(event.direction)}
        </span>
        {event.threat_flag ? (
          <span className="rounded bg-sig-crit/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-sig-crit-text">
            threat-intel match
          </span>
        ) : null}
      </div>

      <DetailSection
        title="Event"
        fields={[
          ['When', event.ts ? formatDateTime(event.ts) : '—'],
          [
            'Device',
            <DeviceCell
              key="device"
              id={event.device_id}
              name={event.device_name}
              vendor={event.vendor}
            />,
          ],
          ['Session', event.session_id],
          ['Activity', activityLabel(event.activity)],
          ['Action', action.label],
          ['Direction', directionLabel(event.direction)],
        ]}
      />

      <DetailSection
        title="Rule & policy"
        fields={[
          ['Policy', event.policy_name || event.policy_id],
          ['Rule', event.rule_name || event.rule_key],
          ['Rule UID', event.rule_uid],
          [
            'Rule index',
            event.rule_index !== null && event.rule_index !== undefined
              ? String(event.rule_index)
              : '',
          ],
          ['Ruleset', event.ruleset],
        ]}
      />

      <DetailSection
        title="Endpoints"
        fields={[
          ['Source', endpoint(event.src_ip, event.src_port)],
          ['Source zone / if', [event.src_zone, event.src_if].filter(Boolean).join(' / ')],
          ['Source MAC', event.src_mac],
          ['Source country', event.src_country],
          ['Destination', endpoint(event.dst_ip, event.dst_port)],
          ['Destination zone / if', [event.dst_zone, event.dst_if].filter(Boolean).join(' / ')],
          ['Destination MAC', event.dst_mac],
          ['Destination country', event.dst_country],
          ['Protocol', formatProto(event.proto)],
        ]}
      />

      <DetailSection
        title="Identity & application"
        fields={[
          ['User', event.user_name],
          ['Group', event.user_group],
          ['Hostname', event.src_hostname],
          ['OS', event.os_name],
          ['Device type', event.dev_type],
          ['Application', event.app],
          ['Category', event.app_cat],
          [
            'App risk',
            event.app_risk !== null && event.app_risk !== undefined ? String(event.app_risk) : '',
          ],
        ]}
      />

      <DetailSection
        title="Traffic"
        fields={[
          ['Bytes in', event.bytes_in !== null && event.bytes_in !== undefined ? formatBytes(event.bytes_in) : ''],
          ['Bytes out', event.bytes_out !== null && event.bytes_out !== undefined ? formatBytes(event.bytes_out) : ''],
          ['Total', totalBytes > 0 ? formatBytes(totalBytes) : ''],
          ['Packets in', event.pkts_in !== null && event.pkts_in !== undefined ? formatCompactNumber(event.pkts_in) : ''],
          ['Packets out', event.pkts_out !== null && event.pkts_out !== undefined ? formatCompactNumber(event.pkts_out) : ''],
          [
            'Duration',
            event.duration_ms !== null && event.duration_ms !== undefined
              ? `${event.duration_ms} ms`
              : '',
          ],
        ]}
      />

      <DetailSection
        title="NAT"
        fields={[
          ['Translated source', endpoint(event.nat_src_ip, event.nat_src_port)],
          ['Translated destination', endpoint(event.nat_dst_ip, event.nat_dst_port)],
        ]}
      />

      <DetailSection
        title="Web & DNS"
        fields={[
          ['URL host', event.url_host],
          ['URL path', event.url_path],
          ['Web category', event.web_cat],
          ['DNS query', event.dns_qname],
          [
            'DNS type',
            event.dns_qtype !== null && event.dns_qtype !== undefined
              ? String(event.dns_qtype)
              : '',
          ],
        ]}
      />

      <RawSyslogBridge rawId={event.raw_id} rawTs={event.raw_ts} />

      <details className="rounded-lg border border-border bg-bg-card p-3">
        <summary className="cursor-pointer text-xs font-semibold text-text">
          Raw normalized JSON
        </summary>
        <pre className="mt-2 max-h-72 overflow-auto rounded border border-border bg-bg-panel p-2 font-mono text-[10px] text-text-dim">
          {JSON.stringify(event, null, 2)}
        </pre>
      </details>
    </div>
  );
}

function EventAnalyticsSubTab({ hours, rangeLabel, urlFilters, updateFilters }: SubTabProps) {
  const days = hoursToDays(hours);
  /*
   * The analytics are SCOPED by the stream's own device and site filters
   * (the same URL keys), so an operator who narrowed the stream to one
   * device sees that device's policy hits here, not the fleet's.
   */
  const scope: AnalyticsScope = useMemo(
    () => ({ deviceId: urlFilters.deviceId, siteId: urlFilters.siteId }),
    [urlFilters.deviceId, urlFilters.siteId],
  );

  /*
   * The raw dimensions (geo, users, apps, web, DNS, NAT, identity) are read
   * from the raw event table: about a minute of scans on a 7-day window,
   * against a response that must fit in 30 seconds. For a multi-day window
   * the request is NOT sent - the day-granular rollups carry the window -
   * and the page says where those cards went.
   */
  const rawAvailable = hours <= 24;

  const analyticsQuery = buildAnalyticsQuery(scope, { hours });
  const rollupsQuery = buildAnalyticsQuery(scope, { days });

  const analyticsKey = ['net-event-analytics', hours, scope.deviceId, scope.siteId] as const;
  const analyticsQ = useQuery({
    queryKey: analyticsKey,
    queryFn: ({ signal }) =>
      apiFetch<any>(`/admin/api/events/analytics?${analyticsQuery.toString()}`, { signal }),
    enabled: rawAvailable,
    // A new window or scope keeps the previous charts under the overlay.
    placeholderData: keepPreviousData,
  });
  const analyticsLoad = useChartLoad({
    query: analyticsQ,
    queryKey: analyticsKey,
    what: 'event analytics',
    enabled: rawAvailable,
  });
  const analytics = rawAvailable ? analyticsLoad.data : undefined;
  const { error, refetch } = analyticsQ;
  const isLoading = analyticsQ.isLoading;
  // Nothing to show and the request failed: the page says so, with Retry.
  const isError = analyticsQ.isError && analytics === undefined;

  const rollupsKey = ['net-event-rollups', days, scope.deviceId, scope.siteId] as const;
  const rollupsQ = useQuery({
    queryKey: rollupsKey,
    queryFn: ({ signal }) =>
      apiFetch<any>(`/admin/api/events/rollups?${rollupsQuery.toString()}`, { signal }),
    placeholderData: keepPreviousData,
  });
  const rollupsLoad = useChartLoad({ query: rollupsQ, queryKey: rollupsKey, what: 'event rollups' });
  const rollups = rollupsLoad.data;
  const { error: rollupsErrorValue, refetch: refetchRollups } = rollupsQ;
  const rollupsLoading = rollupsQ.isLoading;
  const rollupsError = rollupsQ.isError && rollups === undefined;

  const { data: scopeDevices } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/devices'),
    staleTime: 300_000,
  });
  const { data: scopeSites } = useQuery({
    queryKey: ['sites'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/sites'),
    staleTime: 300_000,
  });
  const scopeLabel = analyticsScopeLabel(scope, scopeDevices ?? [], scopeSites ?? []);

  const hourlyBytes = eventBytesInOutSeries(analytics?.policy_bytes_hourly);
  const hourlyDeny = eventHitsSeries(analytics?.deny_hourly);
  const dailyBytes = eventBytesInOutSeries(rollups?.policy_bytes);
  const dailyDeny = eventHitsSeries(rollups?.deny);
  // The first day the daily byte figures were rebuilt from corrected data.
  const repairedFrom: string = rollups?.policy_bytes_from || '';

  // A chart is drawn once there is data for it — the previous window's
  // while a new one loads (under the overlay, with Cancel).
  const rawReady = rawAvailable && analytics !== undefined;
  const rollupsReady = rollups !== undefined;

  const keyRows = (rows: Array<{ key: string; count: number }> | null | undefined) =>
    (rows ?? []).map((row) => ({ key: row.key, value: row.count ?? 0 }));

  const policies = (rollups?.policy_hits ?? []).map((p: any) => ({
    key: p.rule_key || 'Default',
    value: p.hits ?? 0,
  }));
  const directions = (rollups?.directions ?? []).map((d: any) => ({
    key: directionLabel(d.direction),
    value: d.hits ?? 0,
  }));
  const geoDst = (analytics?.geo_dst ?? []).map((g: any) => ({
    key: g.country || 'Unknown',
    value: g.hits ?? 0,
  }));
  const geoSrc = (analytics?.geo_src ?? []).map((g: any) => ({
    key: g.country || 'Unknown',
    value: g.hits ?? 0,
  }));
  const identity = (analytics?.identity ?? []).map((row: any) => ({
    // The address with its MAC beside it, when both are known.
    key:
      row.src_ip && row.src_mac
        ? `${row.src_ip} (${row.src_mac})`
        : row.src_ip || row.src_mac || 'Unknown',
    value: row.hits ?? 0,
  }));
  const nat: Array<{ src_ip?: string; dst_ip?: string; hits?: number }> = analytics?.nat ?? [];

  const bytesSeries = (data: { bytesIn: number[]; bytesOut: number[] }) => [
    { label: 'In', color: 'var(--fwmon-series-1)', values: data.bytesIn },
    { label: 'Out', color: 'var(--fwmon-series-3)', values: data.bytesOut },
  ];

  return (
    <div className="space-y-4">
      {/* The scope controls render in EVERY state — loading and failed
          included — so choosing a device neither unmounts the select under
          the operator's hands nor leaves them stuck on an error. */}
      <EventFilterBar
        testId="events-analytics-filter-bar"
        filters={{ deviceId: scope.deviceId ?? '', siteId: scope.siteId ?? '' }}
        onChange={(next) =>
          updateFilters({ deviceId: next.deviceId ?? '', siteId: next.siteId ?? '' })
        }
        // The analytics endpoints take the device and the site only.
        withSite
        withProbe={false}
      />

      <p className="text-[11px] text-text-dim">
        Scoped to <span className="font-mono text-text">{scopeLabel}</span>
      </p>

      {rawAvailable && isLoading && (
        <FirstLoad label="Loading event analytics…" onCancel={analyticsLoad.chartProps.onCancelLoad} />
      )}
      {rawAvailable && analytics === undefined && !isLoading && !isError && (
        <LoadNotice notice={analyticsLoad.chartProps.notice} />
      )}
      {rawAvailable && isError && (
        <LoadError what="the event analytics" error={error} onRetry={() => void refetch()} />
      )}

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {rawReady && (
          <div className="rounded-xl border border-border bg-bg-card p-4">
            <TimeSeriesChart
              title={`Policy bytes — per hour (${rangeLabel})`}
              timestamps={hourlyBytes.timestamps}
              series={bytesSeries(hourlyBytes)}
              kind="bytes"
              emptyMessage="No policy byte telemetry in this window."
              {...analyticsLoad.chartProps}
            />
            <p className="mt-1 text-[10px] text-text-faint">per hour · bytes at session close</p>
          </div>
        )}
        {rawReady && (
          <div className="rounded-xl border border-border bg-bg-card p-4">
            <TimeSeriesChart
              title={`Denied events — hourly (${rangeLabel})`}
              timestamps={hourlyDeny.timestamps}
              series={[{ label: 'Denies', color: 'var(--fwmon-series-2)', values: hourlyDeny.values }]}
              kind="count"
              emptyMessage="No denied events in this window."
              {...analyticsLoad.chartProps}
              notice={null}
            />
          </div>
        )}
        {days > 1 && rollupsReady && (
          <>
            <div className="rounded-xl border border-border bg-bg-card p-4">
              <TimeSeriesChart
                title={`Policy bytes — per day (${days}d)`}
                timestamps={dailyBytes.timestamps}
                series={bytesSeries(dailyBytes)}
                kind="bytes"
                emptyMessage="No rolled-up policy bytes in this window."
                {...rollupsLoad.chartProps}
              />
              <p className="mt-1 text-[10px] text-text-faint">
                per day · bytes at session close
                {repairedFrom ? ` · repaired from ${repairedFrom}` : ''}
              </p>
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-4">
              <TimeSeriesChart
                title={`Denied events — daily rollup (${days}d)`}
                timestamps={dailyDeny.timestamps}
                series={[{ label: 'Denies', color: 'var(--fwmon-series-2)', values: dailyDeny.values }]}
                kind="count"
                emptyMessage="No rolled-up denies in this window."
                {...rollupsLoad.chartProps}
                notice={null}
              />
            </div>
          </>
        )}
      </div>

      {rollupsLoading && (
        <FirstLoad label="Loading event rollups…" onCancel={rollupsLoad.chartProps.onCancelLoad} />
      )}
      {rollups === undefined && !rollupsLoading && !rollupsError && (
        <LoadNotice notice={rollupsLoad.chartProps.notice} />
      )}
      {/*
        A failed rollup request must not read as "no rollup data": the cards
        would show empty and the operator would conclude the fleet had no
        policy hits in the window.
      */}
      {rollupsError && (
        <LoadError
          what="the event rollups"
          error={rollupsErrorValue}
          onRetry={() => void refetchRollups()}
        />
      )}

      {!rawAvailable && (
        <p
          role="note"
          className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim"
        >
          Raw event dimensions (geo, users, apps, web, DNS, NAT, identity) are available for
          ranges up to 24 h; the cards for this {rangeLabel} range use the daily rollups.
        </p>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
        {rollupsReady && (
          <BarList
            title={`Top firewall policies (${days === 1 ? '24h' : `${days}d`} rollup)`}
            rows={policies}
            empty="No policy rollup data."
          />
        )}
        {rawReady && (
          <>
            <BarList title="Top destination countries" rows={geoDst} flag empty="No geo data." />
            <BarList title="Top source countries" rows={geoSrc} flag empty="No geo data." />
            <BarList title="Applications" rows={keyRows(analytics?.apps)} empty="No app telemetry." />
            <BarList
              title="Application categories"
              rows={keyRows(analytics?.app_categories)}
              empty="No category telemetry."
            />
            <BarList
              title="Web categories"
              rows={keyRows(analytics?.web_categories)}
              empty="No web-category telemetry."
            />
            <BarList title="DNS queries" rows={keyRows(analytics?.dns)} empty="No DNS telemetry." />
            <BarList title="Users" rows={keyRows(analytics?.users)} empty="No user telemetry." />
            <BarList title="Identity (source)" rows={identity} empty="No identity telemetry." />
          </>
        )}
        {rollupsReady && (
          <>
            <BarList title="Directions (rollup)" rows={directions} empty="No direction rollup." />
            <BarList
              title="Rulesets (rollup)"
              rows={keyRows(rollups?.rulesets)}
              empty="No ruleset rollup."
            />
            <BarList
              title="Rollup application categories"
              rows={keyRows(rollups?.app_categories)}
              empty="No rollup categories."
            />
          </>
        )}
      </div>

      {rawReady && nat.length > 0 && (
        <div className="rounded-xl border border-border bg-bg-card p-4">
          <h3 className="mb-2 text-xs font-semibold text-text">NAT translations</h3>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                  <th scope="col" className="px-2 py-1.5">Translated source</th>
                  <th scope="col" className="px-2 py-1.5">Destination</th>
                  <th scope="col" className="px-2 py-1.5 text-right">Hits</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60 font-mono text-[11px]">
                {nat.slice(0, 12).map((row, idx) => (
                  <tr key={`${row.src_ip}-${idx}`}>
                    <td className="px-2 py-1.5 text-text">{row.src_ip || '—'}</td>
                    <td className="px-2 py-1.5 text-text-dim">{row.dst_ip || '—'}</td>
                    <td className="px-2 py-1.5 text-right text-text-dim">{row.hits ?? 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// SUB-TAB 3: SECURITY EVENTS (IPS / AV / WEB FILTER / AUTH)
// ============================================================================
const SEC_CLASSES = [
  { value: '2004', label: 'Finding (IPS / AV)' },
  { value: '3002', label: 'Authentication' },
  { value: '4001', label: 'Network' },
  { value: '4014', label: 'VPN session' },
  { value: '5001', label: 'Device health' },
  { value: '5019', label: 'Config change' },
];

// CEF 0-10. The normalizer maps words to 2/3/5/7/9 but passes a numeric CEF
// header through as-is, so 1/4/6/8/10 also occur; the filter is an exact
// match, so every value must be selectable.
const SEC_SEVERITIES = [
  { value: '0', label: '0 — Unknown' },
  { value: '1', label: '1 — Info' },
  { value: '2', label: '2 — Info' },
  { value: '3', label: '3 — Low' },
  { value: '4', label: '4 — Medium' },
  { value: '5', label: '5 — Medium' },
  { value: '6', label: '6 — High' },
  { value: '7', label: '7 — High' },
  { value: '8', label: '8 — Critical' },
  { value: '9', label: '9 — Critical' },
  { value: '10', label: '10 — Critical' },
];

function severityTone(value: number | null | undefined): string {
  // CEF thresholds: >=7 critical, >=4 warning (matches the classic console).
  const v = value ?? 0;
  if (v >= 7) return 'bg-sig-crit/15 text-sig-crit-text';
  if (v >= 4) return 'bg-sig-warn/15 text-sig-warn-text';
  return 'bg-accent/15 text-accent-text';
}

function SecEventInspector({ event }: { event: SecEventRow }) {
  const endpoint = (ip?: string | null, port?: number | null) =>
    ip ? `${ip}${port ? `:${port}` : ''}` : '';
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="rounded bg-accent/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-accent-text">
          {classLabel(event.class)}
        </span>
        <span className="rounded bg-bg-panel px-2 py-0.5 text-[10px] uppercase text-text-dim">
          {activityLabel(event.activity)}
        </span>
        <span
          className={cn(
            'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
            severityTone(event.severity),
          )}
        >
          {severityLabel(event.severity)}
        </span>
        <span className="rounded bg-bg-panel px-2 py-0.5 text-[10px] uppercase text-text-dim">
          {actionLabel(event.action)}
        </span>
      </div>

      <DetailSection
        title="Event"
        fields={[
          ['When', event.ts ? formatDateTime(event.ts) : '—'],
          [
            'Device',
            <DeviceCell
              key="device"
              id={event.device_id}
              name={event.device_name}
              vendor={event.vendor}
            />,
          ],
          ['Class', classLabel(event.class)],
          ['Activity', activityLabel(event.activity)],
          ['Action', actionLabel(event.action)],
          ['Severity', severityLabel(event.severity)],
        ]}
      />

      <DetailSection
        title="Network"
        fields={[
          ['Source', endpoint(event.src_ip, event.src_port)],
          ['Destination', endpoint(event.dst_ip, event.dst_port)],
          ['Protocol', formatProto(event.proto)],
          ['User', event.user_name],
          ['Hostname', event.src_hostname],
        ]}
      />

      <DetailSection
        title="Finding"
        fields={[
          ['Signature ID', event.sig_id],
          ['Signature', event.sig_name || event.signature],
          ['Threat category', event.threat_cat],
          ['File hash', event.file_hash],
          ['URL host', event.url_host],
        ]}
      />

      <DetailSection
        title="Administrative action"
        fields={[
          ['Admin', event.admin_user],
          ['Source IP', event.admin_src_ip],
          ['Method', event.admin_method],
          ['Config path', event.config_path],
          ['Object', event.config_obj],
          ['Old value', event.config_old],
          ['New value', event.config_new],
        ]}
      />

      <DetailSection
        title="Tunnel & health"
        fields={[
          ['Tunnel', event.tunnel_name],
          ['Tunnel type', event.tunnel_type],
          ['Peer', event.tunnel_peer],
          ['WAN', event.wan_name],
          ['Metric', event.metric_name],
          [
            'Value',
            event.metric_value !== null && event.metric_value !== undefined
              ? String(event.metric_value)
              : '',
          ],
        ]}
      />

      <DetailSection
        title="Message"
        fields={[['Summary', event.message]]}
      />

      <RawSyslogBridge rawId={event.raw_id} rawTs={event.raw_ts} />

      <details className="rounded-lg border border-border bg-bg-card p-3">
        <summary className="cursor-pointer text-xs font-semibold text-text">
          Raw normalized JSON
        </summary>
        <pre className="mt-2 max-h-72 overflow-auto rounded border border-border bg-bg-panel p-2 font-mono text-[10px] text-text-dim">
          {JSON.stringify(event, null, 2)}
        </pre>
      </details>
    </div>
  );
}

// ============================================================================
// SUB-TAB 4: SECURITY ANALYTICS
// ============================================================================
/**
 * The security-event analytics.
 *
 * `GET /admin/api/security-events/analytics` is implemented on the server and
 * was never called by the console: the Security tab was a list and nothing
 * else. It carries the findings trend, the admin-login and config-change
 * trends, the VPN-session trend, the top-N rankings and the WAN health.
 */
function SecurityAnalyticsSubTab({ hours, urlFilters, updateFilters }: SubTabProps) {
  const days = hoursToDays(hours);
  // The device scope is the security stream's own device filter
  // (`sec_device`), so narrowing the list narrows its analytics too. The
  // security stream has no site filter, so the site stays on this tab.
  const [siteId, setSiteId] = useState('');
  const scope: AnalyticsScope = useMemo(
    () => ({ deviceId: urlFilters.secDevice, siteId }),
    [urlFilters.secDevice, siteId],
  );

  /*
   * The window.
   *
   * The endpoint takes `days` OR `hours`, and the server gives `days`
   * PRECEDENCE whenever it is set. So sending both made every sub-24h pill
   * show the same "since UTC midnight" window - the 1h, 6h, 12h and 24h
   * pills were all the same. So the sub-24h windows send `hours` and only
   * the multi-day ones send `days`.
   */
  const isLongWindow = hours > 24;
  const windowParams = isLongWindow ? { days } : { hours };

  // The analytics are SCOPED: the endpoint takes the device and the site
  // filters the security tab carries (handlers_events.go), but the console
  // asked for the fleet-wide numbers only.
  const query = buildAnalyticsQuery(scope, windowParams);

  const analyticsKey = ['sec-event-analytics', query.toString()] as const;
  const analyticsQuery = useQuery({
    queryKey: analyticsKey,
    queryFn: ({ signal }) =>
      apiFetch<any>(`/admin/api/security-events/analytics?${query.toString()}`, { signal }),
    // A new window or scope keeps the previous charts under the overlay.
    placeholderData: keepPreviousData,
  });
  const analyticsLoad = useChartLoad({
    query: analyticsQuery,
    queryKey: analyticsKey,
    what: 'security analytics',
  });
  const data = analyticsLoad.data;
  const { error, refetch } = analyticsQuery;
  // Nothing to show and the request failed: the page says so, with Retry.
  const isError = analyticsQuery.isError && data === undefined;
  // One notice for the four charts (they are one request), on the first.
  const chartProps = analyticsLoad.chartProps;
  const quietChartProps = { ...chartProps, notice: null };

  const { data: scopeDevices } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/devices'),
    staleTime: 300_000,
  });
  const { data: scopeSites } = useQuery({
    queryKey: ['sites'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/sites'),
    staleTime: 300_000,
  });
  const scopeLabel = analyticsScopeLabel(scope, scopeDevices ?? [], scopeSites ?? []);

  // The scope controls render in EVERY state — loading and failed included —
  // and always as the first child of the same wrapper, so choosing a device
  // neither unmounts the select under the operator's hands nor leaves them
  // stuck on an error with no way to change the scope.
  const scopeBar = (
    <>
      <EventFilterBar
        testId="events-security-analytics-filter-bar"
        filters={{ deviceId: scope.deviceId ?? '', siteId: scope.siteId ?? '' }}
        onChange={(next) => {
          setSiteId(next.siteId ?? '');
          updateFilters({ secDevice: next.deviceId ?? '' });
        }}
        // The analytics endpoints take the device and the site only.
        withSite
        withProbe={false}
      />

      <p className="text-[11px] text-text-dim">
        Scoped to <span className="font-mono text-text">{scopeLabel}</span>
      </p>
    </>
  );

  if (isError) {
    return (
      <div className="space-y-4">
        {scopeBar}
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>
            Could not load security analytics:{' '}
            {error instanceof Error ? error.message : 'request failed'}
          </span>
          <button
            type="button"
            onClick={() => void refetch()}
            className="min-h-6 rounded-md border border-border bg-bg-panel px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  const findings = secDayCountSeries(data?.findings as SecDayCount[] | undefined);
  const adminLogins = secDayCountSeries(data?.admin_logins as SecDayCount[] | undefined);
  const configChanges = secDayCountSeries(data?.config_changes as SecDayCount[] | undefined);
  const vpnSessions = secDayCountSeries(data?.vpn_sessions as SecDayCount[] | undefined);

  const keyRows = (rows: Array<{ key: string; count: number }> | undefined) =>
    (rows ?? []).map((row) => ({ key: row.key, value: Number(row.count) || 0 }));

  const wanHealth = (data?.wan_health ?? []) as Array<{
    day: string;
    wan_name: string;
    avg: number;
    last: number;
  }>;

  return (
    <div className="space-y-4">
      {scopeBar}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <TimeSeriesChart
          title="Security findings over time"
          kind="count"
          timestamps={findings.timestamps}
          series={[{ label: 'Findings', color: 'var(--fwmon-series-2)', values: findings.values }]}
          emptyMessage="No security findings in this window."
          {...chartProps}
        />
        <TimeSeriesChart
          title="Admin logins over time"
          kind="count"
          timestamps={adminLogins.timestamps}
          series={[{ label: 'Admin logins', color: 'var(--fwmon-series-1)', values: adminLogins.values }]}
          emptyMessage="No admin logins in this window."
          {...quietChartProps}
        />
        <TimeSeriesChart
          title="Configuration changes over time"
          kind="count"
          timestamps={configChanges.timestamps}
          series={[{ label: 'Config changes', color: 'var(--fwmon-series-3)', values: configChanges.values }]}
          emptyMessage="No configuration changes in this window."
          {...quietChartProps}
        />
        <TimeSeriesChart
          title="VPN sessions over time"
          kind="count"
          timestamps={vpnSessions.timestamps}
          series={[{ label: 'VPN sessions', color: 'var(--fwmon-series-4)', values: vpnSessions.values }]}
          emptyMessage="No VPN sessions in this window."
          {...quietChartProps}
        />
      </div>

      {data === undefined ? (
        <div className="rounded-xl border border-border bg-bg-card p-8 text-center text-sm text-text-dim">
          {analyticsQuery.isFetching ? 'Loading security analytics…' : 'Security analytics not loaded.'}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
          <BarList
            title="Top signatures"
            rows={(data?.top_signatures ?? []).map((r: any) => ({
              key: r.sig_name || 'Unknown',
              value: Number(r.count) || 0,
            }))}
            empty="No signatures in this window."
          />
          <BarList
            title="Top admin users"
            rows={keyRows(data?.top_admin_users)}
            empty="No admin activity in this window."
          />
          <BarList
            title="Top admin source addresses"
            rows={keyRows(data?.top_admin_src_ips)}
            empty="No admin activity in this window."
          />
          <BarList
            title="Top configuration paths"
            rows={keyRows(data?.top_config_paths)}
            empty="No configuration changes in this window."
          />
          <BarList
            title="Top configuration admins"
            rows={keyRows(data?.top_config_admins)}
            empty="No configuration changes in this window."
          />
          <BarList
            title="Top tunnels"
            rows={keyRows(data?.top_tunnels)}
            empty="No tunnel activity in this window."
          />
          <BarList
            title="Top tunnel peers"
            rows={keyRows(data?.top_tunnel_peers)}
            empty="No tunnel activity in this window."
          />
        </div>
      )}

      <div className="rounded-xl border border-border bg-bg-card p-4">
        <h3 className="mb-2 text-xs font-semibold text-text">WAN health</h3>
        {wanHealth.length === 0 ? (
          <p className="text-[11px] text-text-faint">No WAN health readings in this window.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                  <th scope="col" className="px-2 py-1.5">Day</th>
                  <th scope="col" className="px-2 py-1.5">WAN</th>
                  <th scope="col" className="px-2 py-1.5 text-right">Average</th>
                  <th scope="col" className="px-2 py-1.5 text-right">Latest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {wanHealth.map((w, i) => (
                  <tr key={`${w.day}-${w.wan_name}-${i}`}>
                    <td className="px-2 py-1.5 font-mono text-text-dim">{w.day}</td>
                    <td className="px-2 py-1.5 font-mono text-text">{w.wan_name}</td>
                    <td className="px-2 py-1.5 text-right font-mono text-text-dim">
                      {Number(w.avg).toFixed(2)}
                    </td>
                    <td className="px-2 py-1.5 text-right font-mono text-text">
                      {Number(w.last).toFixed(2)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

interface SecEventsResponse {
  events?: SecEventRow[] | null;
  total?: number;
  total_capped?: boolean;
}

const SEC_PAGE_SIZE = 50;

/** One class-specific cell of the security table. */
function secCell(key: SecColumnKey, row: SecEventRow): React.ReactNode {
  switch (key) {
    case 'activity':
      return activityLabel(row.activity);
    case 'action': {
      const { label, tone } = formatNetAction(row.action);
      return (
        <span className={cn('rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase', tone)}>
          {label}
        </span>
      );
    }
    case 'metric_value':
      return row.metric_value == null ? '—' : String(row.metric_value);
    case 'sig_name':
      return row.sig_name || row.signature || '—';
    default: {
      const value = row[key];
      return value == null || value === '' ? '—' : String(value);
    }
  }
}

function SecurityEventsSubTab({ hours, urlFilters, updateFilters }: SubTabProps) {
  const [selectedSecId, setSelectedSecId] = useState<number | null>(null);
  // The probe, the activity and the action are not legacy URL keys of the
  // security stream, so they stay on the tab.
  const [local, setLocal] = useState<{ probeId: string; activity: string }>({
    probeId: '',
    activity: '',
  });
  const [page, setPage] = useState(0);
  const offset = page * SEC_PAGE_SIZE;

  /*
   * The server's filters for `GET /admin/api/security-events`: device_id,
   * probe_id, class, activity, action, severity, admin_user, sig_name,
   * tunnel_name and wan_name. There is NO site_id on this endpoint — the
   * security events are filtered by device or probe, not by site.
   */
  const secFilters: EventFilters = useMemo(
    () => ({
      deviceId: urlFilters.secDevice,
      probeId: local.probeId,
      activity: local.activity,
      class: urlFilters.secClass,
      severity: urlFilters.secSeverity,
      adminUser: urlFilters.secAdminUser,
      sigName: urlFilters.secSigName,
      tunnelName: urlFilters.secTunnelName,
      wanName: urlFilters.secWanName,
    }),
    [urlFilters, local],
  );
  // What the filter bar itself edits (the class and the severity have
  // their own selects).
  const barFilters: EventFilters = {
    deviceId: urlFilters.secDevice,
    probeId: local.probeId,
    activity: local.activity,
    adminUser: urlFilters.secAdminUser,
    sigName: urlFilters.secSigName,
    tunnelName: urlFilters.secTunnelName,
    wanName: urlFilters.secWanName,
  };

  const filterKey = `${hours}|${JSON.stringify(secFilters)}`;
  const [seenFilterKey, setSeenFilterKey] = useState(filterKey);
  if (seenFilterKey !== filterKey) {
    setSeenFilterKey(filterKey);
    setPage(0);
  }

  const listKey = ['sec-events', hours, secFilters, page] as const;
  const listQuery = useQuery({
    queryKey: listKey,
    queryFn: ({ signal }) => {
      const params = buildSecEventQuery(secFilters, hours, SEC_PAGE_SIZE, offset);
      return apiFetch<SecEventsResponse | null>(`/admin/api/security-events?${params.toString()}`, {
        signal,
      });
    },
    // A filter change keeps the previous rows under the loading overlay.
    placeholderData: keepPreviousData,
  });
  const { isLoading, error, refetch } = listQuery;
  const listLoad = useFilterLoad({
    query: listQuery,
    queryKey: listKey,
    filters: { hours, secFilters, page },
    restore: (f) => {
      setSeenFilterKey(`${f.hours}|${JSON.stringify(f.secFilters)}`);
      setPage(f.page);
      setLocal({ probeId: f.secFilters.probeId ?? '', activity: f.secFilters.activity ?? '' });
      updateFilters({
        hours: f.hours,
        secDevice: f.secFilters.deviceId ?? '',
        secClass: f.secFilters.class ?? '',
        secSeverity: f.secFilters.severity ?? '',
        secAdminUser: f.secFilters.adminUser ?? '',
        secSigName: f.secFilters.sigName ?? '',
        secTunnelName: f.secFilters.tunnelName ?? '',
        secWanName: f.secFilters.wanName ?? '',
      });
    },
    what: 'security events',
    label: 'Loading security events…',
  });
  const secRes = listLoad.data;
  const isError = listLoad.showError;
  const listHostRef = useRef<HTMLDivElement | null>(null);

  const {
    data: secDetail,
    isError: detailError,
    error: detailErrorValue,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ['sec-event-detail', selectedSecId],
    queryFn: () => apiFetch<SecEventRow>(`/admin/api/security-events/${selectedSecId}`),
    enabled: selectedSecId !== null,
    retry: false,
  });

  const secEvents: SecEventRow[] = secRes?.events ?? [];
  // The server reports the total and whether it was CAPPED (the count is
  // only computed up to a limit, so a capped total is a lower bound).
  const secTotal: number | undefined = secRes?.total;
  const secCapped = Boolean(secRes?.total_capped);

  /*
   * The columns follow the class filter: a finding shows its signature, a
   * login its admin user, a config change its path, a VPN session its
   * tunnel, a health reading its WAN and metric. With no class selected the
   * generic activity / action / message set is shown.
   */
  const secClass = urlFilters.secClass;
  const columns = useMemo<ColumnDef<SecEventRow, unknown>[]>(
    () => [
      {
        id: 'time',
        header: 'Time',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap font-mono text-xs text-text-dim"
            title={formatRelativeTime(row.original.ts || row.original.timestamp)}
          >
            {formatShortDateTime(row.original.ts || row.original.timestamp)}
          </span>
        ),
      },
      {
        id: 'device',
        header: 'Device',
        cell: ({ row }) => (
          <DeviceCell
            id={row.original.device_id}
            name={row.original.device_name}
            vendor={row.original.vendor}
          />
        ),
      },
      {
        id: 'class',
        header: 'Class',
        cell: ({ row }) => (
          <span className="whitespace-nowrap rounded bg-accent/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-accent-text">
            {classLabel(row.original.class)}
          </span>
        ),
      },
      {
        id: 'severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span
            className={cn(
              'whitespace-nowrap rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
              severityTone(row.original.severity),
            )}
          >
            {severityLabel(row.original.severity)}
          </span>
        ),
      },
      ...secColumnsForClass(secClass).map(
        ([key, header]): ColumnDef<SecEventRow, unknown> => ({
          id: key,
          header,
          cell: ({ row }) => (
            <span
              className={cn(
                'text-xs text-text',
                key === 'message' ? 'line-clamp-2 max-w-xl' : 'break-all font-mono text-[11px]',
              )}
            >
              {secCell(key, row.original)}
            </span>
          ),
        }),
      ),
    ],
    [secClass],
  );

  return (
    <div className="space-y-3">
      <EventFilterBar
        filters={barFilters}
        onChange={(next) => {
          setLocal({ probeId: next.probeId ?? '', activity: next.activity ?? '' });
          updateFilters({
            secDevice: next.deviceId ?? '',
            secAdminUser: next.adminUser ?? '',
            secSigName: next.sigName ?? '',
            secTunnelName: next.tunnelName ?? '',
            secWanName: next.wanName ?? '',
          });
        }}
        // "Clear" resets the class and the severity too; the window stays.
        onClear={() => {
          setLocal({ probeId: '', activity: '' });
          updateFilters({
            secClass: '',
            secDevice: '',
            secSeverity: '',
            secAdminUser: '',
            secSigName: '',
            secTunnelName: '',
            secWanName: '',
          });
        }}
        withSecText
        withActivity
        testId="events-security-filter-bar"
        extraActiveCount={
          (urlFilters.secClass !== '' ? 1 : 0) + (urlFilters.secSeverity !== '' ? 1 : 0)
        }
        extraChips={[
          ...(urlFilters.secClass !== ''
            ? [
                {
                  key: 'class',
                  label: `Class: ${
                    SEC_CLASSES.find((c) => c.value === urlFilters.secClass)?.label ?? urlFilters.secClass
                  }`,
                  onRemove: () => updateFilters({ secClass: '' }),
                },
              ]
            : []),
          ...(urlFilters.secSeverity !== ''
            ? [
                {
                  key: 'severity',
                  label: `Severity: ${
                    SEC_SEVERITIES.find((v) => v.value === urlFilters.secSeverity)?.label ??
                    urlFilters.secSeverity
                  }`,
                  onRemove: () => updateFilters({ secSeverity: '' }),
                },
              ]
            : []),
        ] satisfies FilterChip[]}
        trailing={
          <RefreshButton
            queryKeys={[['sec-events'], ['sec-event-analytics']]}
            label="Refresh"
            className="h-7 py-0"
          />
        }
        leading={
          <>
            <FilterSelect
              value={urlFilters.secClass}
              onChange={(e) => updateFilters({ secClass: e.target.value })}
              aria-label="Filter by event class"
            >
              <option value="">All classes</option>
              {SEC_CLASSES.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </FilterSelect>
            <FilterSelect
              value={urlFilters.secSeverity}
              onChange={(e) => updateFilters({ secSeverity: e.target.value })}
              aria-label="Filter by severity"
            >
              <option value="">All severities</option>
              {SEC_SEVERITIES.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </FilterSelect>
          </>
        }
      />

      <LoadNotice notice={listLoad.notice} />

      <div className="fwmon-load-host" ref={listHostRef}>
        <ResponsiveDataView
          data={secEvents}
          columns={columns}
          isLoading={isLoading}
          // A failed list must not read as "no security events".
          isError={isError}
          error={error}
          onRetry={() => void refetch()}
          onRowClick={(row) => setSelectedSecId(row.id)}
          emptyTitle={
            page > 0 ? 'No more security events in this window.' : 'No security events in this window.'
          }
          emptyDescription="Adjust the class/severity filters or widen the window."
          renderMobileCard={(ev) => (
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-xs uppercase text-accent">
                  {classLabel(ev.class)}
                </span>
                <span className="font-mono text-[11px] text-text-dim">
                  {formatShortDateTime(ev.ts || ev.timestamp)}
                </span>
              </div>
              <div className="text-xs text-text">
                {ev.sig_name || ev.signature || ev.message}
              </div>
              <div className="font-mono text-[10px] text-text-faint">
                {ev.device_name || `DEV-${ev.device_id}`}
              </div>
            </div>
          )}
        />
        <LoadingOverlay {...listLoad.overlay} hostRef={listHostRef} />
      </div>

      <EventPager
        page={page}
        total={secTotal}
        pageSize={SEC_PAGE_SIZE}
        onChange={setPage}
        capped={secCapped}
        hasMore={secEvents.length >= SEC_PAGE_SIZE}
      />

      <SlideOverDrawer
        open={selectedSecId !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedSecId(null);
        }}
        title={`Security Event #${selectedSecId ?? ''}`}
        subtitle="Normalized finding, endpoint, identity and administrative context."
        size="lg"
      >
        {secDetail ? (
          <SecEventInspector event={secDetail} />
        ) : (
          <DetailState
            isError={detailError}
            error={detailErrorValue}
            onRetry={() => void refetchDetail()}
          />
        )}
      </SlideOverDrawer>
    </div>
  );
}
