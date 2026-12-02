import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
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
import { cn, formatRelativeTime } from '@/lib/utils';
import {
  ALERT_RANGES,
  EMPTY_ALERT_FILTERS,
  alertIncidentId,
  alertState,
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
  parseAlertUrlFilters,
  sanitizeAlertType,
  writeAlertUrlFilters,
  type AlertUrlFilters,
} from '@/lib/alerts-url';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { BarList } from '@/components/ui/bar-list';
import { SkeletonValue } from '@/components/ui/skeleton';
import { AlertDetailDrawer } from '@/components/alerts/alert-detail-drawer';
import { IncidentDrawer } from '@/components/alerts/incident-drawer';
import { useToast } from '@/components/ui/toast';
import { ColumnDef } from '@tanstack/react-table';
import { Input } from '@/components/ui/input';
import { FilterBar, FilterButton, FilterSelect } from '@/components/ui/filter-bar';
import { Button } from '@/components/ui/button';

type AlertsTab = 'open' | 'incidents' | 'history';

const PAGE_SIZE = 50;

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
};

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

  const [range, setRange] = useState('24h');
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

  const hours = ALERT_RANGES.find((r) => r.value === range)?.hours ?? 24;

  const { data: devices = [] } = useQuery({
    queryKey: ['alert-devices'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }>>('/admin/api/devices'),
  });
  const { data: sites = [] } = useQuery({
    queryKey: ['alert-sites'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }>>('/admin/api/sites'),
  });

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

  const {
    data: stats,
    isLoading: statsLoading,
    isError: statsError,
    error: statsErrorValue,
    refetch: refetchStats,
  } = useQuery({
    queryKey: ['alert-stats', hours, urlFilters.deviceId],
    queryFn: () =>
      apiFetch<AlertStats>(
        `/admin/api/alerts/stats?hours=${hours}${urlFilters.deviceId ? `&device_id=${urlFilters.deviceId}` : ''}`,
      ),
    refetchInterval: 30_000,
  });

  const {
    data: typeStats,
    isFetching: typeStatsLoading,
    isError: typeStatsError,
    error: typeStatsErrorValue,
    refetch: refetchTypeStats,
  } = useQuery({
    queryKey: ['alert-stats-type', hours, urlFilters.deviceId, trendType],
    queryFn: () =>
      apiFetch<AlertStats>(
        `/admin/api/alerts/stats?hours=${hours}&alert_type=${encodeURIComponent(trendType)}${
          urlFilters.deviceId ? `&device_id=${urlFilters.deviceId}` : ''
        }`,
      ),
    enabled: Boolean(trendType),
    refetchInterval: 30_000,
    placeholderData: (previous) => previous,
  });

  // The volume card, total and severity tiles follow the selected type; the
  // by-type distribution always stays fleet-wide.
  const activeStats = trendType ? typeStats : stats;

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
  const filterKey = [
    urlFilters.deviceId,
    urlFilters.siteId,
    urlFilters.severity,
    urlFilters.alertType,
  ].join('|');
  const [seenFilterKey, setSeenFilterKey] = useState(filterKey);
  if (seenFilterKey !== filterKey) {
    setSeenFilterKey(filterKey);
    setPage(0);
    setSelected(new Set());
    setSelectAllMatching(false);
  }

  const offset = page * PAGE_SIZE;
  const {
    data: listRes,
    isLoading,
    isError: listError,
    error: listErrorValue,
    refetch: refetchList,
  } = useQuery({
    queryKey: ['alerts-list', acknowledged, filters, page],
    queryFn: () =>
      apiFetch<{ alerts?: AlertRow[]; total?: number }>(
        `/admin/api/alerts?${buildAlertQuery({ acknowledged, filters, offset, limit: PAGE_SIZE })}`,
      ),
    refetchInterval: 15_000,
  });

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

  // No notes are sent: the server keeps each alert's own notes when the
  // request carries none, and it skips rows that were acknowledged in the
  // meantime — so the toast reports the server's count, not the selection's.
  const bulkAck = useMutation({
    mutationFn: async () =>
      apiFetch<{ acknowledged?: number }>('/admin/api/alerts/bulk-acknowledge', {
        method: 'POST',
        body: { ids: Array.from(selected) },
      }),
    onSuccess: (res) => {
      toast({
        title: `Acknowledged ${res?.acknowledged ?? selected.size} alert(s)`,
        variant: 'success',
      });
      setSelected(new Set());
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Bulk acknowledge failed', description: err.message, variant: 'error' }),
  });

  const bulkSnooze = useMutation({
    mutationFn: async () =>
      apiFetch('/admin/api/alerts/bulk-snooze', {
        method: 'POST',
        body: {
          ids: Array.from(selected),
          hours: Math.max(1, Number(bulkHours) || 1),
          reason: bulkReason.trim(),
        },
      }),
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
  // says; this keeps the request honest about its scope.) No notes are
  // sent, so every alert keeps the notes it has.
  const bulkAckFilter = useMutation({
    mutationFn: async () =>
      apiFetch<{ acknowledged: number }>(
        `/admin/api/alerts/bulk-acknowledge-filter?${buildBulkFilterQuery(false)}`,
        { method: 'POST' },
      ),
    onSuccess: (res) => {
      toast({
        title: `Acknowledged ${res.acknowledged} matching alert(s)`,
        variant: 'success',
      });
      setSelectAllMatching(false);
      setSelected(new Set());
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
            disabled={selectableIds.length === 0}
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
              onClick={(e) => e.stopPropagation()}
              onChange={() => toggleSelected(row.original.id)}
            />
          ) : null,
      },
      {
        accessorKey: 'timestamp',
        header: 'Triggered',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim">
            {formatRelativeTime(row.original.timestamp || row.original.created_at)}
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
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-dim">
            {row.original.device_name || (row.original.device_id ? `#${row.original.device_id}` : '—')}
          </span>
        ),
      },
      {
        id: 'state',
        header: 'State',
        cell: ({ row }) => {
          const state = alertState(row.original);
          return (
            <span
              className={cn(
                'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                STATE_STYLE[state],
              )}
            >
              {state}
            </span>
          );
        },
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex justify-end" onClick={(e) => e.stopPropagation()}>
            {isSelectableAlert(row.original) && (
              <button
                type="button"
                onClick={() => ackOne.mutate(row.original)}
                className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text hover:bg-bg-hover"
              >
                <Check className="h-3 w-3 text-sig-ok-text" /> Ack
              </button>
            )}
          </div>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [selected, allPageSelected, selectableIds, alerts, ackOne, onOpenIncident],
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
    () => trendBars(activeStats?.over_time, 12, hours > 48),
    [activeStats, hours],
  );
  const maxBar = Math.max(1, ...bars.map((b) => b.count));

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
                {statsLoading ? null : (activeStats?.total ?? 0)}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <div className="text-[10px] uppercase text-text-faint">Critical</div>
              <div className="mt-0.5 font-mono text-xl font-bold text-sig-crit-text">
                <SkeletonValue loading={statsLoading} width="w-10" />
                {statsLoading ? null : severityCounts.critical}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <div className="text-[10px] uppercase text-text-faint">Warning</div>
              <div className="mt-0.5 font-mono text-xl font-bold text-sig-warn-text">
                <SkeletonValue loading={statsLoading} width="w-10" />
                {statsLoading ? null : severityCounts.warning}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <div className="text-[10px] uppercase text-text-faint">Info</div>
              <div className="mt-0.5 font-mono text-xl font-bold text-accent">
                <SkeletonValue loading={statsLoading} width="w-10" />
                {statsLoading ? null : severityCounts.info}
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
            {typeStatsError ? (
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
            ) : bars.length === 0 ? (
              <p className="py-3 text-center text-[11px] text-text-faint">
                No alerts in this window.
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
              {d.name}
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

      {selected.size > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-accent/40 bg-accent/10 px-3 py-2">
          <span className="text-xs font-semibold text-text">
            {selectAllMatching
              ? `All ${total.toLocaleString()} matching alerts are selected`
              : `${selected.size} selected`}
          </span>
          <button
            type="button"
            onClick={() => (selectAllMatching ? bulkAckFilter.mutate() : bulkAck.mutate())}
            disabled={bulkAck.isPending || bulkAckFilter.isPending}
            className="flex items-center gap-1 rounded bg-sig-ok px-2.5 py-1 text-[11px] font-semibold text-white disabled:opacity-50"
          >
            <CheckCheck className="h-3 w-3" />
            {selectAllMatching ? `Acknowledge all ${total.toLocaleString()}` : 'Acknowledge'}
          </button>
          <button
            type="button"
            onClick={() => setBulkSnoozeOpen(true)}
            className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-semibold text-text"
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
                <span>{a.device_name || `#${a.device_id ?? '?'}`}</span>
                <span>{formatRelativeTime(a.timestamp || a.created_at)}</span>
              </div>
            </div>
          );
        }}
      />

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
        title={`Snooze ${selected.size} alert(s)`}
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
              disabled={bulkSnooze.isPending || bulkSnoozeFilter.isPending}
              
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
    </div>
  );
}

interface StormIncidentsSubTabProps {
  /** Open the incident detail drawer. */
  onOpenIncident: (incident: IncidentRow | null, id: number) => void;
}

function StormIncidentsSubTab({ onOpenIncident }: StormIncidentsSubTabProps) {
  const { data: incidentsRes, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['storm-incidents'],
    queryFn: () => apiFetch<{ incidents?: IncidentRow[] | null }>('/admin/api/incidents'),
  });

  const incidents: IncidentRow[] = incidentsRes?.incidents ?? [];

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
          <span className="font-mono text-[11px] text-text-dim">
            {formatRelativeTime(row.original.started_at)}
          </span>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [devices],
  );

  return (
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
  );
}
