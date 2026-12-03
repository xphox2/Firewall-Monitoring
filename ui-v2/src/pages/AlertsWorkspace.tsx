import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { keepPreviousData, useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Bell,
  Flame,
  History,
  Check,
  CheckCheck,
  BellOff,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatDateTime, formatRelativeTime, formatShortDateTime } from '@/lib/utils';
import {
  ALERT_RANGES,
  ALERT_STATE_LABEL,
  EMPTY_ALERT_FILTERS,
  alertDeviceLabel,
  alertIncidentId,
  alertState,
  alertStateDetail,
  buildAlertBulkFilterQuery,
  buildAlertQuery,
  isSelectableAlert,
  pageRange,
  trendBars,
  type AlertFilters,
  type AlertRow,
  type IncidentRow,
  type LinkedDetection,
} from '@/lib/alerts';
import { parseAlertParam } from '@/lib/alert-link';
import {
  parseAlertHours,
  parseAlertUrlFilters,
  sanitizeAlertType,
  writeAlertHours,
  writeAlertUrlFilters,
  type AlertUrlFilters,
} from '@/lib/alerts-url';
import { useAlertRoles } from '@/components/alerts/use-alert-roles';
import { EventPager } from '@/components/events/event-pager';
import { useFilterLoad } from '@/lib/use-filter-load';
import { useChartLoad } from '@/lib/use-chart-load';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';
import { FilterChips, type FilterChip } from '@/components/ui/filter-chips';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { BarList } from '@/components/ui/bar-list';
import { SkeletonValue } from '@/components/ui/skeleton';
import { AlertDetailDrawer } from '@/components/alerts/alert-detail-drawer';
import { IncidentDrawer } from '@/components/alerts/incident-drawer';
import { useToast } from '@/components/ui/toast';
import { ColumnDef } from '@tanstack/react-table';
import { Input, Textarea } from '@/components/ui/input';
import { FilterBar, FilterButton, FilterSelect } from '@/components/ui/filter-bar';
import { Button } from '@/components/ui/button';
import { deviceOptionLabel, retiredSuffix } from '@/lib/device-label';

type AlertsTab = 'open' | 'incidents' | 'history';

const PAGE_SIZE = 50;

/** Storm incidents per page. */
const INCIDENT_PAGE_SIZE = 50;

/** The longest window is 30 days of daily bars; an hourly one is 24 bars. */
const TREND_MAX_BARS = 62;

interface AlertStats {
  total: number;
  by_severity?: Array<{ key: string; count: number }>;
  by_type?: Array<{ key: string; count: number }>;
  over_time?: Array<{ bucket: string; count: number }>;
}

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-sig-crit/15 text-sig-crit-text',
  warning: 'bg-sig-warn/15 text-sig-warn-text',
  info: 'bg-accent/15 text-accent-text',
};

const STATE_STYLE: Record<string, string> = {
  open: 'bg-sig-crit/15 text-sig-crit-text',
  acknowledged: 'bg-sig-ok/15 text-sig-ok-text',
  snoozed: 'bg-accent/15 text-accent-text',
  resolved: 'bg-bg-panel text-text-faint',
  suppressed: 'bg-bg-panel text-text-dim',
};

/** A device in the filter and in the retired lookup. */
interface DeviceOption {
  id: number;
  name: string;
  retired_at?: string | null;
}

export function AlertsWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { toast } = useToast();

  /*
   * The tab, and the acknowledgement filter that rides with it.
   *
   * The tab IS the acknowledgement filter: the open tab is the
   * unacknowledged set and the history tab the acknowledged one, so the
   * `acknowledged` parameter carries the same choice in the URL. A link
   * that names it (`/alerts?acknowledged=true`) opens the acknowledged
   * set even without a tab; when both are present the tab wins, because it
   * is the view the operator picked.
   */
  const tabParam = searchParams.get('tab');
  const acknowledgedParam = parseAlertUrlFilters(searchParams).acknowledged;
  const activeTab: AlertsTab =
    tabParam === 'open' || tabParam === 'incidents' || tabParam === 'history'
      ? tabParam
      : acknowledgedParam === 'true'
        ? 'history'
        : 'open';

  /*
   * The `alert` parameter owns the detail drawer.
   *
   * It is what a notification link carries (?alert=<id>), and it is what
   * the operator copies when they share an alert with a colleague. The
   * drawer therefore lives HERE, not inside the list: the alert behind a
   * link is often already acknowledged, and it must open on whatever tab is
   * active.
   */
  const alertParam = searchParams.get('alert');
  const alertId = parseAlertParam(alertParam);
  const [incidentId, setIncidentId] = useState<number | null>(null);
  const [incidentRow, setIncidentRow] = useState<IncidentRow | null>(null);
  // The row the operator clicked: it opens the drawer with the data already
  // on screen, while a deep link has only the id.
  const [selectedRow, setSelectedRow] = useState<AlertRow | null>(null);

  const {
    data: alertDetail,
    isLoading: alertLoading,
    isError: alertError,
  } = useQuery({
    queryKey: ['alert-detail', alertId],
    queryFn: () =>
      apiFetch<{ alert?: AlertRow; detections?: LinkedDetection[] }>(
        `/admin/api/alerts/${alertId}`,
      ),
    enabled: alertId !== null,
  });

  const setParams = useCallback(
    (mutate: (params: URLSearchParams) => void) => {
      const next = new URLSearchParams(searchParams);
      mutate(next);
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const setTab = (tab: AlertsTab) => {
    // The drawer follows the tab: the alert may be acknowledged (history)
    // or resolved, and the operator must still see what it was.
    setParams((params) => {
      params.set('tab', tab);
      // The acknowledgement filter follows the tab too, so the URL always
      // says which set is on screen — a copied link opens the same set.
      if (tab === 'open') params.set('acknowledged', 'false');
      else if (tab === 'history') params.set('acknowledged', 'true');
      else params.delete('acknowledged');
    });
  };

  const openAlertRow = (row: AlertRow) => {
    setSelectedRow(row);
    setParams((params) => params.set('alert', String(row.id)));
  };

  const openAlertId = (id: number) => {
    setSelectedRow(null);
    setParams((params) => params.set('alert', String(id)));
  };

  const closeAlert = () => {
    setSelectedRow(null);
    setParams((params) => params.delete('alert'));
  };

  const openIncident = (incident: IncidentRow | null, id: number) => {
    setIncidentRow(incident);
    setIncidentId(id);
  };

  // A dead link: the id is not an alert id, or the alert is gone. Say so
  // and drop the parameter, so the operator is not left with a dead drawer.
  useEffect(() => {
    if (alertParam !== null && alertId === null) {
      toast({
        title: 'Alert link is not valid',
        description: `"${alertParam}" is not an alert id.`,
        variant: 'error',
      });
      setParams((params) => params.delete('alert'));
      return;
    }
    // Only when the alert never loaded: a failed background refetch of an
    // alert already on screen must not close the drawer as "not found".
    if (alertError && !alertDetail) {
      toast({
        title: 'Alert not found',
        description: `Alert #${alertId} could not be loaded.`,
        variant: 'error',
      });
      setParams((params) => params.delete('alert'));
    }
  }, [alertParam, alertId, alertError, alertDetail, setParams, toast]);

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-border pb-3">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
            <Bell className="h-3.5 w-3.5" />
            Security & Alerts / Incident Response
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            Alert Queue, Storm Incidents & History
          </h1>
        </div>

        <div className="flex items-center gap-1 rounded-lg border border-border bg-bg-panel p-1">
          <button
            type="button"
            onClick={() => setTab('open')}
            className={cn(
              'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
              activeTab === 'open'
                ? 'bg-bg-card text-text shadow-xs border border-border'
                : 'text-text-dim hover:text-text',
            )}
          >
            <Bell className="h-3.5 w-3.5 text-accent" />
            Open Alerts
          </button>
          <button
            type="button"
            onClick={() => setTab('incidents')}
            className={cn(
              'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
              activeTab === 'incidents'
                ? 'bg-bg-card text-text shadow-xs border border-border'
                : 'text-text-dim hover:text-text',
            )}
          >
            <Flame className="h-3.5 w-3.5 text-sig-warn-text" />
            Storm Incidents
          </button>
          <button
            type="button"
            onClick={() => setTab('history')}
            className={cn(
              'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
              activeTab === 'history'
                ? 'bg-bg-card text-text shadow-xs border border-border'
                : 'text-text-dim hover:text-text',
            )}
          >
            <History className="h-3.5 w-3.5 text-accent" />
            Alert History
          </button>
        </div>
      </div>

      {activeTab === 'open' && (
        <AlertsQueue acknowledged={false} onOpenAlert={openAlertRow} onOpenIncident={openIncident} />
      )}
      {activeTab === 'incidents' && (
        <StormIncidentsSubTab onOpenIncident={openIncident} />
      )}
      {activeTab === 'history' && (
        <AlertsQueue acknowledged={true} onOpenAlert={openAlertRow} onOpenIncident={openIncident} />
      )}

      <AlertDetailDrawer
        // The clicked row stands in only for ITS alert: when the parameter
        // names another id (an incident member, an edited URL) the drawer
        // waits for that alert instead of showing the wrong one.
        alert={alertDetail?.alert ?? (selectedRow?.id === alertId ? selectedRow : null)}
        alertId={alertId}
        loading={alertLoading}
        detections={alertDetail?.detections ?? []}
        onClose={closeAlert}
        onOpenIncident={(id) => openIncident(null, id)}
      />

      <IncidentDrawer
        incidentId={incidentId}
        incident={incidentRow}
        onClose={() => {
          setIncidentId(null);
          setIncidentRow(null);
        }}
        onOpenAlert={(id) => {
          setIncidentId(null);
          setIncidentRow(null);
          openAlertId(id);
        }}
      />
    </div>
  );
}

interface AlertsQueueProps {
  /** The open tab is acknowledged=false, the history tab acknowledged=true. */
  acknowledged: boolean;
  /** Open one alert (the row click sets the `?alert=` parameter). */
  onOpenAlert: (row: AlertRow) => void;
  /** Open the incident an alert is grouped under. */
  onOpenIncident: (incident: IncidentRow | null, id: number) => void;
}

function AlertsQueue({ acknowledged, onOpenAlert, onOpenIncident }: AlertsQueueProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const { canOperate, operatorTitle } = useAlertRoles();
  const [trendType, setTrendType] = useState('');
  // "Include snoozed" is a VIEW toggle, not one of the shared filters: it
  // is not part of the URL contract, so it stays in the component.
  const [includeSnoozed, setIncludeSnoozed] = useState(false);
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [bulkSnoozeOpen, setBulkSnoozeOpen] = useState(false);
  // "Select all N matching" — the cross-page selection. When it is on, the
  // bulk actions apply to every alert matching the filters, not just the rows
  // on this page.
  const [selectAllMatching, setSelectAllMatching] = useState(false);
  const [bulkHours, setBulkHours] = useState('1');
  const [bulkReason, setBulkReason] = useState('');
  // The bulk acknowledge asks first: it shows how many alerts it will
  // acknowledge and takes the optional notes that go with them.
  const [bulkAckOpen, setBulkAckOpen] = useState(false);
  const [bulkAckNotes, setBulkAckNotes] = useState('');

  // The statistics window lives in the URL too (`hours`, the legacy key),
  // so a shared link opens the same window.
  const hours = parseAlertHours(searchParams);
  const range = ALERT_RANGES.find((r) => r.hours === hours)?.value ?? '24h';
  const setRange = (value: string) => {
    const next = ALERT_RANGES.find((r) => r.value === value)?.hours ?? 24;
    setSearchParams(writeAlertHours(searchParams, next), { replace: true });
  };

  const { data: devicesRes } = useQuery({
    queryKey: ['alert-devices'],
    queryFn: () => apiFetch<DeviceOption[] | null>('/admin/api/devices'),
  });
  const { data: sitesRes } = useQuery({
    queryKey: ['alert-sites'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/sites'),
  });
  const devices = useMemo(() => devicesRes ?? [], [devicesRes]);
  const sites = useMemo(() => sitesRes ?? [], [sitesRes]);
  // id → retirement time, so a label can name the day (two retirements of
  // the same name are told apart).
  const retiredDeviceIds = useMemo(
    () => new Map(devices.filter((d) => d.retired_at).map((d) => [d.id, d.retired_at ?? null])),
    [devices],
  );

  /*
   * The filters live in the URL.
   *
   * The legacy console read them out of the query string and wrote them
   * back on every change, so a copied link opened the same view and the
   * Back button undid the last filter change. Here the URL IS the state:
   * the filters are read from it on every render and written back with
   * `replace`, so no history entry is piled up per keystroke.
   *
   * The alert type is validated by its SHAPE, not against the page's type
   * list: that list is built from the alerts present in the selected
   * window (and under the selected device), so a membership test would
   * silently clear a valid filter the moment the window moved. A value
   * that is not a type at all is dropped.
   */
  const rawAlertType = sanitizeAlertType(searchParams.get('alert_type'));
  const urlFilters = useMemo(() => parseAlertUrlFilters(searchParams), [searchParams]);

  const statsKey = ['alert-stats', hours, urlFilters.deviceId] as const;
  const statsQuery = useQuery({
    queryKey: statsKey,
    queryFn: ({ signal }) =>
      apiFetch<AlertStats>(
        `/admin/api/alerts/stats?hours=${hours}${urlFilters.deviceId ? `&device_id=${urlFilters.deviceId}` : ''}`,
        { signal },
      ),
    refetchInterval: 30_000,
    // A new window keeps the previous chart under the overlay (with Cancel).
    placeholderData: keepPreviousData,
  });
  const statsLoad = useChartLoad({
    query: statsQuery,
    queryKey: statsKey,
    what: 'alert volume',
    emptyMessage: 'No alerts in this window.',
    enabled: !trendType,
  });
  const stats = statsLoad.data;
  const { error: statsErrorValue, refetch: refetchStats } = statsQuery;
  // Nothing to show and the request failed: say so, with Retry.
  const statsError = statsQuery.isError && stats === undefined;

  const typeStatsKey = ['alert-stats-type', hours, urlFilters.deviceId, trendType] as const;
  const typeStatsQuery = useQuery({
    queryKey: typeStatsKey,
    queryFn: ({ signal }) =>
      apiFetch<AlertStats>(
        `/admin/api/alerts/stats?hours=${hours}&alert_type=${encodeURIComponent(trendType)}${
          urlFilters.deviceId ? `&device_id=${urlFilters.deviceId}` : ''
        }`,
        { signal },
      ),
    enabled: Boolean(trendType),
    refetchInterval: 30_000,
    placeholderData: keepPreviousData,
  });
  const typeStatsLoad = useChartLoad({
    query: typeStatsQuery,
    queryKey: typeStatsKey,
    what: `volume for ${trendType}`,
    emptyMessage: 'No alerts in this window.',
    enabled: Boolean(trendType),
  });
  const typeStats = typeStatsLoad.data;
  const {
    isFetching: typeStatsLoading,
    error: typeStatsErrorValue,
    refetch: refetchTypeStats,
  } = typeStatsQuery;
  const typeStatsError = typeStatsQuery.isError && typeStats === undefined;

  // The volume card, total and severity tiles follow the selected type; the
  // by-type distribution always stays fleet-wide.
  const activeStats = trendType ? typeStats : stats;
  const activeLoad = trendType ? typeStatsLoad : statsLoad;
  const volumeHostRef = useRef<HTMLDivElement | null>(null);
  const activeQuery = trendType ? typeStatsQuery : statsQuery;
  // The tiles carry no window of their own: they show numbers only when
  // they answer the window (and type) the controls name now.
  const tilesCurrent = activeQuery.data !== undefined && !activeQuery.isPlaceholderData;
  const statsLoading = activeQuery.isFetching && !tilesCurrent;

  /*
   * The types the page offers.
   *
   * The list is built from the alerts present in the selected window, so
   * it MOVES: a type that fired yesterday is not in today's list. The type
   * the URL names is therefore added to it, so a shared link keeps its
   * filter instead of silently clearing it when the window changes.
   */
  const alertTypes = useMemo(
    () => (stats?.by_type ?? []).map((t) => t.key).filter(Boolean),
    [stats],
  );
  const knownTypes = useMemo(() => {
    const set = new Set(alertTypes);
    if (rawAlertType) set.add(rawAlertType);
    return Array.from(set);
  }, [alertTypes, rawAlertType]);

  const filters: AlertFilters = useMemo(
    () => ({
      deviceId: urlFilters.deviceId,
      siteId: urlFilters.siteId,
      severity: urlFilters.severity,
      alertType: urlFilters.alertType,
      includeSnoozed,
    }),
    [urlFilters, includeSnoozed],
  );

  /*
   * A filter change that did not come from the filter bar.
   *
   * Back/Forward, an edited address and an in-app link to this page all
   * change the URL — and with it the filters — without going through
   * updateFilters. The page index and the selection belong to the previous
   * filter: left alone, the list would ask for an offset past the new
   * result, and the bulk bar would act on rows that are no longer shown.
   * Reset during render (not in an effect), so no request goes out with the
   * new filters and the stale offset.
   */
  const filterKeyOf = (f: { deviceId: string; siteId: string; severity: string; alertType: string }) =>
    [f.deviceId, f.siteId, f.severity, f.alertType].join('|');
  const filterKey = filterKeyOf(urlFilters);
  const [seenFilterKey, setSeenFilterKey] = useState(filterKey);
  if (seenFilterKey !== filterKey) {
    setSeenFilterKey(filterKey);
    setPage(0);
    setSelected(new Set());
    setSelectAllMatching(false);
  }

  const offset = page * PAGE_SIZE;
  const listKey = ['alerts-list', acknowledged, filters, page] as const;
  const listQuery = useQuery({
    queryKey: listKey,
    queryFn: ({ signal }) =>
      apiFetch<{ alerts?: AlertRow[]; total?: number }>(
        `/admin/api/alerts?${buildAlertQuery({ acknowledged, filters, offset, limit: PAGE_SIZE })}`,
        { signal },
      ),
    refetchInterval: 15_000,
    // A filter or page change keeps the previous rows under the overlay.
    placeholderData: keepPreviousData,
  });
  const { isLoading, error: listErrorValue, refetch: refetchList } = listQuery;
  // Cancel and a failed load put the filters (the snoozed toggle and the
  // page included) back to the rows on screen and say so, with Retry.
  const listLoad = useFilterLoad({
    query: listQuery,
    queryKey: listKey,
    filters: { filters, page },
    restore: ({ filters: f, page: p }) => {
      setIncludeSnoozed(f.includeSnoozed);
      setSeenFilterKey(filterKeyOf(f));
      setPage(p);
      setSelected(new Set());
      setSelectAllMatching(false);
      setSearchParams(
        (current) =>
          writeAlertUrlFilters(
            current,
            {
              deviceId: f.deviceId,
              siteId: f.siteId,
              severity: f.severity,
              alertType: f.alertType,
              acknowledged: acknowledged ? 'true' : 'false',
            },
            { alertTypes: knownTypes },
          ),
        { replace: true },
      );
    },
    what: 'alerts',
    label: 'Loading alerts…',
  });
  const listRes = listLoad.data;
  const listError = listLoad.showError;
  const listHostRef = useRef<HTMLDivElement | null>(null);

  const alerts = useMemo(() => listRes?.alerts ?? [], [listRes]);
  const total = listRes?.total ?? 0;

  /*
   * The rows the selection may hold.
   *
   * The list polls every 15 seconds, so a row that was on screen can be
   * gone: acknowledged by somebody else, resolved, or filtered away by the
   * server. A selection that keeps such a row counts alerts the operator
   * cannot see and acts on them — so the selection is pruned to the open
   * rows that are actually on screen.
   */
  const selectableIds = useMemo(
    () => alerts.filter(isSelectableAlert).map((a) => a.id),
    [alerts],
  );

  useEffect(() => {
    setSelected((current) => {
      if (current.size === 0) return current;
      const visible = new Set(selectableIds);
      const next = new Set(Array.from(current).filter((id) => visible.has(id)));
      // The same set: nothing changed, so the state keeps its identity.
      return next.size === current.size ? current : next;
    });
  }, [selectableIds]);

  // The cross-page action carries every filter the list carries, site
  // included; the server scopes it with the list's own predicates.
  const buildBulkFilterQuery = (ack: boolean) =>
    buildAlertBulkFilterQuery(filters, ack);

  const updateFilters = (patch: Partial<AlertFilters>) => {
    // Reset synchronously with the filter change: an effect would render once
    // with the new filters and the stale offset and fire a wasted request.
    if (patch.includeSnoozed !== undefined) setIncludeSnoozed(patch.includeSnoozed);
    const urlPatch: Partial<AlertUrlFilters> = {
      deviceId: patch.deviceId ?? urlFilters.deviceId,
      siteId: patch.siteId ?? urlFilters.siteId,
      severity: patch.severity ?? urlFilters.severity,
      alertType: patch.alertType ?? urlFilters.alertType,
      // The tab decides the set, so the parameter is written from the tab:
      // a hand-edited URL whose `acknowledged` disagrees with its `tab` is
      // put right on the first filter change.
      acknowledged: acknowledged ? 'true' : 'false',
    };
    setSearchParams(writeAlertUrlFilters(searchParams, urlPatch, { alertTypes: knownTypes }), {
      replace: true,
    });
    setPage(0);
    setSelected(new Set());
    // A filter change invalidates the cross-page selection: it was scoped to
    // the previous filter.
    setSelectAllMatching(false);
  };

  /*
   * Step back when the last row of the last page is acknowledged.
   *
   * The page the operator is on empties out, and the list would read "No
   * open alerts." while N open alerts sit on an earlier page. The legacy
   * console did the same (it reloaded the previous offset when a page came
   * back empty).
   */
  useEffect(() => {
    if (isLoading || listError) return;
    if (alerts.length === 0 && page > 0) {
      setPage((p) => Math.max(0, p - 1));
    }
  }, [alerts.length, page, isLoading, listError]);

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['alerts-list'] });
    queryClient.invalidateQueries({ queryKey: ['alert-stats'] });
    // The per-type volume is its own query (a different key), so the
    // prefix does not cover it: without this the chart kept the old
    // numbers after an acknowledge or a snooze changed the set.
    queryClient.invalidateQueries({ queryKey: ['alert-stats-type'] });
  };

  // The notes are the ones typed in the confirmation, and only those: with
  // none, the server keeps each alert's own notes. It also skips rows that
  // were acknowledged in the meantime — so the toast reports the server's
  // count, not the selection's.
  const closeBulkAck = () => {
    setBulkAckOpen(false);
    setBulkAckNotes('');
  };

  const bulkAck = useMutation({
    mutationFn: async () => {
      const ids = Array.from(selected);
      if (ids.length === 0) throw new Error('No alerts are selected');
      const notes = bulkAckNotes.trim();
      return apiFetch<{ acknowledged?: number }>('/admin/api/alerts/bulk-acknowledge', {
        method: 'POST',
        body: notes ? { ids, notes } : { ids },
      });
    },
    onSuccess: (res) => {
      toast({
        title: `Acknowledged ${res?.acknowledged ?? selected.size} alert(s)`,
        variant: 'success',
      });
      setSelected(new Set());
      closeBulkAck();
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Bulk acknowledge failed', description: err.message, variant: 'error' }),
  });

  const bulkSnooze = useMutation({
    mutationFn: async () => {
      // The selection is pruned as the list polls, so it can empty out while
      // the form is open: an empty id list is a 400, not a snooze.
      const ids = Array.from(selected);
      if (ids.length === 0) throw new Error('No alerts are selected');
      return apiFetch('/admin/api/alerts/bulk-snooze', {
        method: 'POST',
        body: {
          ids,
          hours: Math.max(1, Number(bulkHours) || 1),
          reason: bulkReason.trim(),
        },
      });
    },
    onSuccess: () => {
      toast({ title: `Snoozed ${selected.size} alert(s)`, variant: 'info' });
      setSelected(new Set());
      setBulkSnoozeOpen(false);
      setBulkReason('');
      setBulkHours('1');
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Bulk snooze failed', description: err.message, variant: 'error' }),
  });

  // The by-FILTER bulk acknowledge: every alert matching the filters.
  //
  // It only ever runs on the OPEN tab, and it always asks the server for
  // acknowledged=false — the set the operator is looking at. (The server
  // refuses to re-acknowledge an acknowledged alert whatever the filter
  // says; this keeps the request honest about its scope.) With no notes
  // typed, every alert keeps the notes it has.
  const bulkAckFilter = useMutation({
    mutationFn: async () => {
      const notes = bulkAckNotes.trim();
      return apiFetch<{ acknowledged: number }>(
        `/admin/api/alerts/bulk-acknowledge-filter?${buildBulkFilterQuery(false)}`,
        { method: 'POST', body: notes ? { notes } : undefined },
      );
    },
    onSuccess: (res) => {
      toast({
        title: `Acknowledged ${res.acknowledged} matching alert(s)`,
        variant: 'success',
      });
      setSelectAllMatching(false);
      setSelected(new Set());
      closeBulkAck();
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Bulk acknowledge failed', description: err.message, variant: 'error' }),
  });

  // The by-FILTER bulk snooze. This one is NEW: the legacy console had no
  // bulk-snooze-by-filter UI, but the endpoint was already live.
  const bulkSnoozeFilter = useMutation({
    mutationFn: async () =>
      apiFetch<{ snoozed: number }>(
        `/admin/api/alerts/bulk-snooze-filter?${buildBulkFilterQuery(acknowledged)}`,
        {
          method: 'POST',
          body: {
            hours: Math.max(1, Number(bulkHours) || 1),
            reason: bulkReason.trim(),
          },
        },
      ),
    onSuccess: (res) => {
      toast({
        title: `Snoozed ${res.snoozed} matching alert(s)`,
        variant: 'info',
      });
      setSelectAllMatching(false);
      setSelected(new Set());
      setBulkSnoozeOpen(false);
      setBulkReason('');
      setBulkHours('1');
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Bulk snooze failed', description: err.message, variant: 'error' }),
  });

  /*
   * The row acknowledge.
   *
   * It sends no notes: the server keeps the notes an alert already has when
   * the acknowledge carries none. Echoing the row's notes back would write a
   * copy that can be up to one poll old over a note saved in the meantime.
   */
  const ackOne = useMutation({
    mutationFn: async (row: AlertRow) =>
      apiFetch(`/admin/api/alerts/${row.id}/acknowledge`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Alert acknowledged', variant: 'success' });
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Acknowledge failed', description: err.message, variant: 'error' }),
  });

  // A fat-fingered long snooze is a one-click reversal from the list.
  const unsnoozeOne = useMutation({
    mutationFn: async (row: AlertRow) =>
      apiFetch(`/admin/api/alerts/${row.id}/unsnooze`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Snooze cleared', variant: 'info' });
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Unsnooze failed', description: err.message, variant: 'error' }),
  });

  const toggleSelected = (id: number) => {
    // Changing the row selection by hand leaves the "all matching" mode: the
    // operator is now choosing rows, and the bar must act on THOSE rows.
    setSelectAllMatching(false);
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  // Only OPEN rows carry a checkbox: an acknowledged, resolved or
  // maintenance-suppressed row has nothing left to acknowledge.
  const allPageSelected =
    selectableIds.length > 0 && selectableIds.every((id) => selected.has(id));

  const columns = useMemo<ColumnDef<AlertRow, unknown>[]>(
    () => [
      {
        id: 'select',
        header: () => (
          <input
            type="checkbox"
            aria-label="Select all alerts on this page"
            checked={allPageSelected}
            disabled={selectableIds.length === 0 || !canOperate}
            title={operatorTitle}
            onChange={() => {
              setSelectAllMatching(false);
              setSelected((current) => {
                const next = new Set(current);
                if (allPageSelected) selectableIds.forEach((id) => next.delete(id));
                else selectableIds.forEach((id) => next.add(id));
                return next;
              });
            }}
          />
        ),
        cell: ({ row }) =>
          isSelectableAlert(row.original) ? (
            <input
              type="checkbox"
              aria-label={`Select alert ${row.original.id}`}
              checked={selected.has(row.original.id)}
              disabled={!canOperate}
              title={operatorTitle}
              onClick={(e) => e.stopPropagation()}
              onChange={() => toggleSelected(row.original.id)}
            />
          ) : null,
      },
      {
        accessorKey: 'timestamp',
        header: 'Triggered',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap font-mono text-xs text-text-dim"
            title={formatRelativeTime(row.original.timestamp || row.original.created_at)}
          >
            {formatShortDateTime(row.original.timestamp || row.original.created_at)}
          </span>
        ),
      },
      {
        accessorKey: 'severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
              SEVERITY_STYLE[row.original.severity] ?? 'bg-bg-panel text-text-dim',
            )}
          >
            {row.original.severity}
          </span>
        ),
      },
      {
        accessorKey: 'alert_type',
        header: 'Type / Message',
        cell: ({ row }) => {
          const incidentId = alertIncidentId(row.original);
          return (
            <div className="min-w-[190px]">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-xs font-semibold text-text">
                  {row.original.alert_type || 'Alert'}
                </span>
                {incidentId !== null && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpenIncident(null, incidentId);
                    }}
                    aria-label={`Open incident ${incidentId}`}
                    title="Grouped under this incident — the individual notifications are muted."
                    className="rounded bg-sig-crit/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sig-crit-text hover:opacity-80"
                  >
                    INC#{incidentId}
                  </button>
                )}
              </div>
              <div className="line-clamp-2 text-[11px] text-text-dim">{row.original.message}</div>
            </div>
          );
        },
      },
      {
        id: 'device',
        header: 'Device',
        cell: ({ row }) => {
          const device = alertDeviceLabel(row.original);
          if (device.deviceId === null) {
            return (
              <span className="text-[11px] text-text-faint" title={device.title}>
                {device.text}
              </span>
            );
          }
          return (
            <span className="font-mono text-[11px]">
              <Link
                to={`/devices/${device.deviceId}`}
                onClick={(e) => e.stopPropagation()}
                className="text-accent-text underline"
              >
                {device.text}
              </Link>
              {retiredDeviceIds.has(device.deviceId) ? (
                <span className="ml-1 text-text-faint">
                  {retiredSuffix(retiredDeviceIds.get(device.deviceId)).trim()}
                </span>
              ) : null}
            </span>
          );
        },
      },
      {
        id: 'site',
        header: 'Site',
        meta: { hideUntil: 'lg' },
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">{row.original.site_name || '—'}</span>
        ),
      },
      {
        id: 'state',
        header: 'State',
        cell: ({ row }) => {
          const state = alertState(row.original);
          return (
            <div className="flex flex-col items-start gap-0.5">
              <span
                className={cn(
                  'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                  STATE_STYLE[state],
                )}
                title={alertStateDetail(row.original, formatDateTime) || undefined}
              >
                {ALERT_STATE_LABEL[state]}
              </span>
              {state === 'snoozed' && (
                <span className="whitespace-nowrap font-mono text-[10px] text-text-faint">
                  until {formatShortDateTime(row.original.snoozed_until)}
                </span>
              )}
            </div>
          );
        },
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div
            className="flex justify-end gap-1.5"
            onClick={(e) => e.stopPropagation()}
          >
            {alertState(row.original) === 'snoozed' && (
              <button
                type="button"
                onClick={() => unsnoozeOne.mutate(row.original)}
                disabled={!canOperate || unsnoozeOne.isPending}
                title={operatorTitle}
                aria-label={`Unsnooze alert ${row.original.id}`}
                className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                <BellOff className="h-3 w-3 text-sig-warn-text" /> Unsnooze
              </button>
            )}
            {isSelectableAlert(row.original) && (
              <button
                type="button"
                onClick={() => ackOne.mutate(row.original)}
                disabled={!canOperate}
                title={operatorTitle}
                aria-label={`Acknowledge alert ${row.original.id}`}
                className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Check className="h-3 w-3 text-sig-ok-text" /> Ack
              </button>
            )}
          </div>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [
      selected,
      allPageSelected,
      selectableIds,
      alerts,
      ackOne,
      unsnoozeOne,
      onOpenIncident,
      canOperate,
      operatorTitle,
      retiredDeviceIds,
    ],
  );

  const severityCounts = useMemo(() => {
    const map = new Map((activeStats?.by_severity ?? []).map((s) => [s.key, s.count]));
    return {
      critical: map.get('critical') ?? 0,
      warning: map.get('warning') ?? 0,
      info: map.get('info') ?? 0,
    };
  }, [activeStats]);
  const bars = useMemo(
    // Every bucket of the window: twelve bars showed half of a 24 h window
    // and twelve days of a 30-day one.
    () => trendBars(activeStats?.over_time, TREND_MAX_BARS, hours > 48),
    [activeStats, hours],
  );
  const maxBar = Math.max(1, ...bars.map((b) => b.count));

  // The active filters at a glance, each removable on its own.
  const filterChips: FilterChip[] = [];
  if (filters.deviceId) {
    const device = devices.find((d) => String(d.id) === filters.deviceId);
    filterChips.push({
      key: 'device',
      label: `Device: ${device ? deviceOptionLabel(device) : `#${filters.deviceId}`}`,
      onRemove: () => updateFilters({ deviceId: '' }),
    });
  }
  if (filters.siteId) {
    const site = sites.find((x) => String(x.id) === filters.siteId);
    filterChips.push({
      key: 'site',
      label: `Site: ${
        filters.siteId === 'unassigned' ? 'Unassigned' : (site?.name ?? `#${filters.siteId}`)
      }`,
      onRemove: () => updateFilters({ siteId: '' }),
    });
  }
  if (filters.severity) {
    filterChips.push({
      key: 'severity',
      label: `Severity: ${filters.severity}`,
      onRemove: () => updateFilters({ severity: '' }),
    });
  }
  if (filters.alertType) {
    filterChips.push({
      key: 'type',
      label: `Type: ${filters.alertType}`,
      onRemove: () => updateFilters({ alertType: '' }),
    });
  }
  if (filters.includeSnoozed) {
    filterChips.push({
      key: 'snoozed',
      label: 'Including snoozed',
      onRemove: () => updateFilters({ includeSnoozed: false }),
    });
  }

  // A range/device change can drop the selected type from the window; leaving
  // the state set would render a controlled select with no matching option.
  useEffect(() => {
    if (trendType && alertTypes.length > 0 && !alertTypes.includes(trendType)) {
      setTrendType('');
    }
  }, [alertTypes, trendType]);

  return (
    <div className="space-y-4">
      {/*
        A failed stats request must not read as "no alerts".
        The tiles used to show 0 and the chart said "No alerts in this
        window." — a false statement about a window the server never
        answered for.
      */}
      {statsError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>
            Could not load the alert statistics:{' '}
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
          {/* Stats for the selected window */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <div className="text-[10px] uppercase text-text-faint">Alerts in {range}</div>
              <div className="mt-0.5 font-mono text-xl font-bold text-text">
                <SkeletonValue loading={statsLoading} width="w-12" />
                {statsLoading ? null : tilesCurrent ? (activeStats?.total ?? 0) : '—'}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <div className="text-[10px] uppercase text-text-faint">Critical</div>
              <div className="mt-0.5 font-mono text-xl font-bold text-sig-crit-text">
                <SkeletonValue loading={statsLoading} width="w-10" />
                {statsLoading ? null : tilesCurrent ? severityCounts.critical : '—'}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <div className="text-[10px] uppercase text-text-faint">Warning</div>
              <div className="mt-0.5 font-mono text-xl font-bold text-sig-warn-text">
                <SkeletonValue loading={statsLoading} width="w-10" />
                {statsLoading ? null : tilesCurrent ? severityCounts.warning : '—'}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <div className="text-[10px] uppercase text-text-faint">Info</div>
              <div className="mt-0.5 font-mono text-xl font-bold text-accent">
                <SkeletonValue loading={statsLoading} width="w-10" />
                {statsLoading ? null : tilesCurrent ? severityCounts.info : '—'}
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-border bg-bg-card p-3.5">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-xs font-semibold text-text">
                Alert volume{trendType ? ` — ${trendType}` : ''}
                {trendType && typeStatsLoading ? (
                  <span className="ml-1.5 font-mono text-[10px] text-text-faint">loading…</span>
                ) : null}
              </h2>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={trendType}
                  onChange={(e) => setTrendType(e.target.value)}
                  aria-label="Alert type for the volume trend"
                  className="max-w-[220px] rounded border border-border bg-bg-panel px-2 py-1 font-mono text-[11px] text-text"
                >
                  <option value="">All types</option>
                  {alertTypes.map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </select>
                <div className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1">
                  {ALERT_RANGES.map((r) => (
                    <button
                      key={r.value}
                      type="button"
                      onClick={() => setRange(r.value)}
                      className={cn(
                        'rounded px-2 py-1 font-mono text-[11px] font-medium',
                        range === r.value
                          ? 'bg-accent text-on-accent'
                          : 'text-text-dim hover:text-text',
                      )}
                    >
                      {r.value}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <LoadNotice notice={activeLoad.chartProps.notice} className="mb-2" />
            {trendType && typeStatsError ? (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-2 py-2 text-[11px] text-sig-crit-text"
              >
                <span>
                  Could not load the volume for {trendType}:{' '}
                  {typeStatsErrorValue instanceof Error
                    ? typeStatsErrorValue.message
                    : 'request failed'}
                </span>
                <button
                  type="button"
                  onClick={() => void refetchTypeStats()}
                  className="min-h-6 rounded-md border border-border bg-bg-panel px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
                >
                  Retry
                </button>
              </div>
            ) : (
              <div className="fwmon-load-host" ref={volumeHostRef}>
                {bars.length === 0 ? (
                  <p className="py-3 text-center text-[11px] text-text-faint">
                    {activeLoad.chartProps.isLoading
                      ? 'Loading…'
                      : (activeLoad.chartProps.emptyMessage ?? 'No alerts in this window.')}
                  </p>
                ) : (
                  <div
                    className="flex items-end gap-1.5 overflow-x-auto pb-1"
                    style={{ height: 90 }}
                  >
                    {bars.map((bar, idx) => (
                      <div
                        key={`${bar.label}-${idx}`}
                        className="flex min-w-[28px] flex-1 flex-col items-center gap-1"
                      >
                        <div className="text-[9px] font-mono text-text-faint">{bar.count}</div>
                        <div
                          className="w-full rounded-t bg-accent/70"
                          style={{ height: `${Math.max(2, (bar.count / maxBar) * 52)}px` }}
                          title={`${bar.label}: ${bar.count}`}
                        />
                        <div className="font-mono text-[9px] text-text-faint">{bar.label}</div>
                      </div>
                    ))}
                  </div>
                )}
                <LoadingOverlay
                  active={activeLoad.chartProps.isLoading}
                  label="Loading alert volume…"
                  dim={bars.length > 0}
                  hostRef={volumeHostRef}
                  onCancel={activeLoad.chartProps.onCancelLoad}
                />
              </div>
            )}
          </div>

          <div>
            <BarList
              title={`Alerts by type — ${range}`}
              rows={(stats?.by_type ?? []).map((row) => ({ key: row.key, value: row.count }))}
              empty="No alerts in this window."
              footer={
                (stats?.by_type ?? []).length > 8
                  ? `+${(stats?.by_type ?? []).length - 8} more type(s) not shown`
                  : undefined
              }
            />
          </div>
        </>
      )}

      {/* Filters */}
      <FilterBar testId="alerts-filter-bar">
        <FilterSelect
          value={filters.deviceId}
          onChange={(e) => updateFilters({ deviceId: e.target.value })}
          aria-label="Filter by device"
        >
          <option value="">All devices</option>
          {/* A linked device the list does not hold (a retired one) still
              needs its option, or the select would read "All devices" while
              the list is filtered. */}
          {filters.deviceId && !devices.some((d) => String(d.id) === filters.deviceId) && (
            <option value={filters.deviceId}>Device #{filters.deviceId}</option>
          )}
          {devices.map((d) => (
            <option key={d.id} value={d.id}>
              {deviceOptionLabel(d)}
            </option>
          ))}
        </FilterSelect>
        <FilterSelect
          value={filters.siteId}
          onChange={(e) => updateFilters({ siteId: e.target.value })}
          aria-label="Filter by site"
        >
          <option value="">All sites</option>
          <option value="unassigned">Unassigned</option>
          {filters.siteId &&
            filters.siteId !== 'unassigned' &&
            !sites.some((s) => String(s.id) === filters.siteId) && (
              <option value={filters.siteId}>Site #{filters.siteId}</option>
            )}
          {sites.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </FilterSelect>
        <FilterSelect
          value={filters.severity}
          onChange={(e) => updateFilters({ severity: e.target.value })}
          aria-label="Filter by severity"
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="warning">Warning</option>
          <option value="info">Info</option>
        </FilterSelect>
        <FilterSelect
          value={filters.alertType}
          onChange={(e) => updateFilters({ alertType: e.target.value })}
          aria-label="Filter by alert type"
        >
          <option value="">All types</option>
          {knownTypes.map((type) => (
            <option key={type} value={type}>
              {type}
            </option>
          ))}
        </FilterSelect>
        <label className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
          <input
            type="checkbox"
            checked={filters.includeSnoozed}
            onChange={(e) => updateFilters({ includeSnoozed: e.target.checked })}
          />
          Include snoozed
        </label>
        <FilterButton
          // Through updateFilters, like every other filter change: it also
          // drops the cross-page selection. Clearing by hand once kept it, so
          // one ticked row read "Acknowledge all N" and acted on every open
          // alert in the unfiltered set.
          onClick={() => updateFilters(EMPTY_ALERT_FILTERS)}
          className="ml-auto"
        >
          Clear
        </FilterButton>
      </FilterBar>
      <FilterChips
        chips={filterChips}
        onClearAll={() => updateFilters(EMPTY_ALERT_FILTERS)}
        testId="alerts-filter-chips"
      />

      {selected.size > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-accent/40 bg-accent/10 px-3 py-2">
          <span className="text-xs font-semibold text-text">
            {selectAllMatching
              ? `All ${total.toLocaleString()} matching alerts are selected`
              : `${selected.size} selected`}
          </span>
          <button
            type="button"
            // Asks first: the dialog names the count and takes the notes.
            onClick={() => setBulkAckOpen(true)}
            disabled={bulkAck.isPending || bulkAckFilter.isPending || !canOperate}
            title={operatorTitle}
            className="flex items-center gap-1 rounded bg-sig-ok px-2.5 py-1 text-[11px] font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            <CheckCheck className="h-3 w-3" />
            {selectAllMatching ? `Acknowledge all ${total.toLocaleString()}` : 'Acknowledge'}
          </button>
          <button
            type="button"
            onClick={() => setBulkSnoozeOpen(true)}
            disabled={!canOperate}
            title={operatorTitle}
            className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-semibold text-text disabled:cursor-not-allowed disabled:opacity-50"
          >
            <BellOff className="h-3 w-3" /> Snooze
          </button>
          <button
            type="button"
            onClick={() => {
              setSelected(new Set());
              setSelectAllMatching(false);
            }}
            className="ml-auto text-[11px] text-text-dim hover:text-text"
          >
            Clear selection
          </button>
        </div>
      )}

      {/*
        The cross-page selection. It appears once the whole page is selected
        and there are more matching rows than fit on it — the same shape the
        legacy console used.

        It is only offered on the OPEN tab: the history tab holds nothing
        that can still be acknowledged.
      */}
      {!acknowledged &&
        selected.size > 0 &&
        !selectAllMatching &&
        total > selectableIds.length &&
        selected.size === selectableIds.length && (
        <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim">
          {selected.size} selected on this page.{' '}
          <button
            type="button"
            onClick={() => setSelectAllMatching(true)}
            className="text-accent underline"
          >
            Select all {total.toLocaleString()} matching the current filter
          </button>
        </div>
      )}

      <LoadNotice notice={listLoad.notice} />

      <div className="fwmon-load-host" ref={listHostRef}>
        <ResponsiveDataView
          data={alerts}
          columns={columns}
          isLoading={isLoading}
          isError={listError}
          error={listErrorValue}
          onRetry={() => void refetchList()}
          getRowId={(row) => String(row.id)}
          onRowClick={(row) => onOpenAlert(row)}
          emptyTitle={acknowledged ? 'No acknowledged alerts.' : 'No open alerts.'}
          emptyDescription="Adjust the filters or widen the stats window."
          renderMobileCard={(a) => {
            const incidentId = alertIncidentId(a);
            return (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-text">{a.alert_type}</span>
                  <span
                    className={cn(
                      'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                      SEVERITY_STYLE[a.severity] ?? 'bg-bg-panel text-text-dim',
                    )}
                  >
                    {a.severity}
                  </span>
                </div>
                {incidentId !== null && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpenIncident(null, incidentId);
                    }}
                    aria-label={`Open incident ${incidentId}`}
                    className="rounded bg-sig-crit/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sig-crit-text"
                  >
                    INC#{incidentId}
                  </button>
                )}
                <p className="line-clamp-2 text-[11px] text-text-dim">{a.message}</p>
                <div className="flex items-center justify-between font-mono text-[10px] text-text-faint">
                  <span>
                    {alertDeviceLabel(a).text}
                    {a.site_name ? ` · ${a.site_name}` : ''}
                  </span>
                  <span>{formatShortDateTime(a.timestamp || a.created_at)}</span>
                </div>
              </div>
            );
          }}
        />
        <LoadingOverlay {...listLoad.overlay} hostRef={listHostRef} />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] text-text-dim">
          {pageRange(offset, alerts.length, total)}
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={page === 0}
            onClick={() => {
              // The selection is scoped to the page: the rows the operator
              // ticked are no longer on screen, so the bar must not act on
              // them (or on the rows of the page it moves to).
              setSelected(new Set());
              setSelectAllMatching(false);
              setPage((p) => Math.max(0, p - 1));
            }}
            className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text disabled:opacity-40"
          >
            <ChevronLeft className="h-3 w-3" /> Prev
          </button>
          <button
            type="button"
            disabled={offset + alerts.length >= total}
            onClick={() => {
              setSelected(new Set());
              setSelectAllMatching(false);
              setPage((p) => p + 1);
            }}
            className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text disabled:opacity-40"
          >
            Next <ChevronRight className="h-3 w-3" />
          </button>
        </div>
      </div>

      {/* Bulk snooze */}
      <SlideOverDrawer
        open={bulkSnoozeOpen}
        onOpenChange={setBulkSnoozeOpen}
        title={
          selectAllMatching
            ? `Snooze all ${total.toLocaleString()} matching alerts`
            : `Snooze ${selected.size} alert(s)`
        }
        size="md"
        footer={
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setBulkSnoozeOpen(false)}
              className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text-dim"
            >
              Cancel
            </button>
            <Button
              type="button"
              onClick={() => (selectAllMatching ? bulkSnoozeFilter.mutate() : bulkSnooze.mutate())}
              // The selection can empty out under the open form (the list
              // polls and prunes it): there is then nothing to snooze.
              disabled={
                bulkSnooze.isPending ||
                bulkSnoozeFilter.isPending ||
                !canOperate ||
                (!selectAllMatching && selected.size === 0)
              }
              title={
                operatorTitle ??
                (!selectAllMatching && selected.size === 0 ? 'No alerts are selected' : undefined)
              }
            >
              {selectAllMatching
                ? `Snooze all ${total.toLocaleString()} matching`
                : 'Snooze'}
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Hours</span>
            <Input mono
              type="number"
              min={1}
              value={bulkHours}
              onChange={(e) => setBulkHours(e.target.value)}
             
            />
          </label>
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Reason (optional)</span>
            <Input
              type="text"
              value={bulkReason}
              onChange={(e) => setBulkReason(e.target.value)}
              placeholder="Change window / known maintenance"
             
            />
          </label>
        </div>
      </SlideOverDrawer>

      {/* Bulk acknowledge: the count, and the notes that go with it. */}
      <SlideOverDrawer
        open={bulkAckOpen}
        onOpenChange={(open) => {
          if (open) setBulkAckOpen(true);
          else closeBulkAck();
        }}
        title={
          selectAllMatching
            ? `Acknowledge all ${total.toLocaleString()} matching alerts`
            : `Acknowledge ${selected.size} alert(s)`
        }
        subtitle="Acknowledged alerts leave the open queue. This cannot be undone."
        size="md"
        footer={
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={closeBulkAck}
              className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text-dim"
            >
              Cancel
            </button>
            <Button
              type="button"
              onClick={() => (selectAllMatching ? bulkAckFilter.mutate() : bulkAck.mutate())}
              disabled={
                bulkAck.isPending ||
                bulkAckFilter.isPending ||
                !canOperate ||
                (!selectAllMatching && selected.size === 0)
              }
              title={
                operatorTitle ??
                (!selectAllMatching && selected.size === 0 ? 'No alerts are selected' : undefined)
              }
            >
              {selectAllMatching
                ? `Acknowledge all ${total.toLocaleString()}`
                : `Acknowledge ${selected.size}`}
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <p className="text-xs text-text-dim">
            {selectAllMatching
              ? `Every open alert matching the current filter (${total.toLocaleString()}) will be acknowledged, including the ones on other pages.`
              : `${selected.size} selected alert(s) will be acknowledged.`}
          </p>
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">
              Notes (optional)
            </span>
            <Textarea
              className="p-2.5"
              rows={3}
              maxLength={4000}
              value={bulkAckNotes}
              onChange={(e) => setBulkAckNotes(e.target.value)}
              placeholder="Applied to every acknowledged alert"
            />
            <span className="mt-1 block text-[11px] text-text-faint">
              Left empty, each alert keeps the notes it already has.
            </span>
          </label>
        </div>
      </SlideOverDrawer>
    </div>
  );
}

interface StormIncidentsSubTabProps {
  /** Open the incident detail drawer. */
  onOpenIncident: (incident: IncidentRow | null, id: number) => void;
}

function StormIncidentsSubTab({ onOpenIncident }: StormIncidentsSubTabProps) {
  // The endpoint pages (`limit`, `offset`) and reports the total; without
  // them the list stopped at the server's default of 100 incidents.
  const [page, setPage] = useState(0);
  const { data: incidentsRes, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['storm-incidents', page],
    queryFn: () =>
      apiFetch<{ incidents?: IncidentRow[] | null; total?: number }>(
        `/admin/api/incidents?limit=${INCIDENT_PAGE_SIZE}&offset=${page * INCIDENT_PAGE_SIZE}`,
      ),
    placeholderData: (previous) => previous,
  });

  const incidents: IncidentRow[] = incidentsRes?.incidents ?? [];
  const incidentTotal = incidentsRes?.total;

  // The incident list does not name the device, only its id — so the
  // operator could not even approximate which alerts an incident groups.
  const { data: devices = [] } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }>>('/admin/api/devices'),
    staleTime: 300_000,
  });
  const deviceName = (id?: number) =>
    id ? devices.find((d) => d.id === id)?.name ?? `DEV-${id}` : '—';

  const columns = useMemo<ColumnDef<IncidentRow, unknown>[]>(
    () => [
      {
        accessorKey: 'title',
        header: 'Incident',
        cell: ({ row }) => (
          <div>
            <div className="text-xs font-semibold text-text">{row.original.title}</div>
            <div className="text-[11px] text-text-dim">
              {row.original.alert_count ?? 0} linked alerts
            </div>
          </div>
        ),
      },
      {
        id: 'device',
        header: 'Device',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-dim">
            {deviceName(row.original.device_id)}
          </span>
        ),
      },
      {
        accessorKey: 'severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
              SEVERITY_STYLE[row.original.severity] ?? 'bg-bg-panel text-text-dim',
            )}
          >
            {row.original.severity}
          </span>
        ),
      },
      {
        id: 'status',
        header: 'Status',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] uppercase text-text-dim">
            {row.original.resolved_at ? 'resolved' : 'open'}
          </span>
        ),
      },
      {
        accessorKey: 'started_at',
        header: 'Started',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap font-mono text-[11px] text-text-dim"
            title={formatRelativeTime(row.original.started_at)}
          >
            {formatShortDateTime(row.original.started_at)}
          </span>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [devices],
  );

  return (
    <div className="space-y-3">
    <ResponsiveDataView
      data={incidents}
      columns={columns}
      isLoading={isLoading}
      isError={isError}
      error={error}
      onRetry={() => void refetch()}
      onRowClick={(row) => onOpenIncident(row, row.id)}
      emptyTitle="No storm incidents."
      emptyDescription="Bursts that cross the digest threshold are grouped here."
      renderMobileCard={(i) => (
        <div className="space-y-1">
          <div className="text-xs font-semibold text-text">{i.title}</div>
          <div className="text-[11px] text-text-dim">
            {i.severity} · {i.resolved_at ? 'resolved' : 'open'} · {i.alert_count ?? 0} alerts
          </div>
          <div className="font-mono text-[11px] text-text-faint">
            {deviceName(i.device_id)}
          </div>
        </div>
      )}
    />
    <EventPager
      page={page}
      total={incidentTotal}
      pageSize={INCIDENT_PAGE_SIZE}
      onChange={setPage}
    />
    </div>
  );
}
