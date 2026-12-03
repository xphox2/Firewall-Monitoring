import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { type ColumnDef } from '@tanstack/react-table';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import {
  Activity,
  Server,
  Radio,
  Terminal,
  BellRing,
  HardDrive,
  Sliders,
  ArrowRight,
  ArrowUp,
  ArrowDown,
  Eye,
  EyeOff,
  Sparkles,
  Tv,
  Maximize2,
  AlertTriangle,
  RefreshCw,
  LayoutDashboard,
} from 'lucide-react';
import { apiFetch, apiFetchWithDeadline } from '@/lib/api';
import {
  cn,
  formatBytes,
  formatCompactNumber,
  formatDateTime,
  formatNumber,
  formatRelativeTime,
} from '@/lib/utils';
import {
  collectorCaption,
  fleetCaption,
  resolveSummaryStatus,
  summaryRefetchInterval,
  summaryVitals,
  type DashboardSnapshot,
} from '@/lib/dashboard-summary';
import {
  DEFAULT_HEALTH_LAYOUT,
  HEALTH_MODULE_TITLES,
  SNAPSHOT_STALE_SECONDS,
  POLL_STALE_SECONDS,
  formatAgeSeconds,
  formatUptime,
  hasHealthSnapshot,
  healthRefetchInterval,
  moduleSeverity,
  moveHealthModule,
  parseHealthLayout,
  percentSeverity,
  poolSaturation,
  probeSeverity,
  reorderHealthModule,
  resolveHealthStatus,
  sameHealthLayout,
  serializeHealthLayout,
  serviceSeverity,
  sparklinePoints,
  trendCounts,
  type DashboardHealth,
  type HealthLayoutEntry,
  type HealthModuleId,
  type HealthSeverity,
} from '@/lib/dashboard-health';
import { formatBitsPerSecond } from '@/lib/chart';
import { bucketToMs } from '@/lib/time-buckets';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { SkeletonStat, SkeletonValue } from '@/components/ui/skeleton';
import { IpRef } from '@/components/ui/ip-ref';
import { useToast } from '@/components/ui/toast';
import { useSession } from '@/lib/role-gate';
import { hasMinRole } from '@/lib/api';
import { useGeoLookup } from '@/lib/use-geo-lookup';
import {
  NOC_FEED_COUNTS,
  NOC_FEED_PREF_KEYS,
  countNewRows,
  deviceAlertsHref,
  deviceMapHref,
  feedDeviceLabel,
  feedRowHref,
  feedRowKey,
  freshFeedKeys,
  isStillFiring,
  mergeFeed,
  nocDeviceOnline,
  sanitizeFeedCount,
  sanitizeFeedKind,
  siteAlertsHref,
  siteMapHref,
  sortNocDevices,
  threatFlowsHref,
  threatService,
  type FeedRow as NocFeedRow,
  type NocFeedPayload,
} from '@/lib/noc';

type OverviewTab = 'health' | 'noc';

/** The client-side deadline of one health poll. */
const HEALTH_TIMEOUT_MS = 20_000;

const SEVERITY_TEXT: Record<HealthSeverity, string> = {
  ok: 'text-sig-ok-text',
  warn: 'text-sig-warn-text',
  crit: 'text-sig-crit-text',
};

const SEVERITY_DOT: Record<HealthSeverity, string> = {
  ok: 'bg-sig-ok',
  warn: 'bg-sig-warn',
  crit: 'bg-sig-crit',
};

const SEVERITY_WORD: Record<HealthSeverity, string> = {
  ok: 'healthy',
  warn: 'warning',
  crit: 'critical',
};

/** The focus ring for links that are styled as cards or rows. */
const LINK_FOCUS =
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent';

export function OverviewWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab: OverviewTab = searchParams.get('tab') === 'noc' ? 'noc' : 'health';

  const setTab = (tab: OverviewTab) => {
    setSearchParams({ tab }, { replace: true });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2">
            <Activity className="h-5 w-5 text-accent" />
            <h1 className="font-display text-lg sm:text-xl font-bold text-text">
              Command Overview & Live NOC Wallboard
            </h1>
          </div>
          <p className="text-xs text-text-faint mt-0.5">
            Unified NOC console across Desktop, Tablet, and Mobile viewports.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1 rounded-lg bg-bg-panel p-1 border border-border">
            <button
              type="button"
              aria-pressed={activeTab === 'health'}
              onClick={() => setTab('health')}
              className={cn(
                'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
                activeTab === 'health'
                  ? 'bg-bg-card text-text shadow-xs border border-border'
                  : 'text-text-dim hover:text-text',
              )}
            >
              <Activity className="h-3.5 w-3.5 text-accent" />
              System Health
            </button>
            <button
              type="button"
              aria-pressed={activeTab === 'noc'}
              onClick={() => setTab('noc')}
              className={cn(
                'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
                activeTab === 'noc'
                  ? 'bg-bg-card text-text shadow-xs border border-border'
                  : 'text-text-dim hover:text-text',
              )}
            >
              <Tv className="h-3.5 w-3.5 text-sig-ok-text" />
              Live NOC Stream
            </button>
          </div>
        </div>
      </div>

      {activeTab === 'noc' ? <LiveNocWallboard /> : <HealthDashboard />}
    </div>
  );
}

// ============================================================================
// SYSTEM HEALTH (summary + GET /admin/api/dashboard/health)
// ============================================================================

function HealthDashboard() {
  const { data: me } = useSession();
  const isAdmin = hasMinRole(me?.role, 'admin');

  /*
   * The summary snapshot.
   *
   * It is served from a BACKGROUND hub: the server computes it off the
   * request path and publishes it. Until the first snapshot exists the
   * endpoint answers `{"status":"computing"}` - a truthy object with none of
   * the fields. Every reader would default those fields to zero, and the
   * page would then print "All monitored firewalls reachable" on a fleet
   * nobody had measured. The sentinel is branched on ONCE, here.
   */
  const {
    data: summary,
    isLoading: summaryLoading,
    isError: summaryError,
    error: summaryErrorDetail,
    refetch: refetchSummary,
    dataUpdatedAt: summaryUpdatedAt,
  } = useQuery({
    queryKey: ['dashboard-summary'],
    queryFn: () => apiFetch<DashboardSnapshot>('/admin/api/dashboard/summary'),
    refetchInterval: (query) => summaryRefetchInterval(query.state.data),
  });

  const summaryState = resolveSummaryStatus({
    isLoading: summaryLoading,
    isError: summaryError,
    data: summary,
  });

  /*
   * The counts, or null when there is no snapshot to read them from.
   *
   * Null is the honest answer for the computing sentinel and for a failed
   * first load: the numbers are not zero, they are unknown.
   */
  const vitals = summaryVitals(summary);
  const collectors = collectorCaption(vitals);
  const devices = summary?.devices ?? [];

  return (
    <>
      {/*
        The state of the summary snapshot.

        Three states the numbers cannot describe, so they get their own
        line: the server is still computing the first snapshot, the very
        first load FAILED, or a LATER poll failed while an older
        snapshot is still on screen (stale). In the stale case the data
        stays - it was measured - but it is labelled, because a snapshot
        that is minutes old and shown without a marker reads as current.
      */}
      {summaryState === 'computing' && (
        <div
          role="status"
          className="flex items-center gap-2.5 rounded-lg border border-sig-warn/30 bg-sig-warn/[0.06] px-3.5 py-2.5 text-[11px] text-sig-warn-text"
        >
          <RefreshCw className="h-3.5 w-3.5 shrink-0 animate-spin motion-reduce:animate-none" />
          <span>
            Health snapshot is being computed. The server publishes it in the background right
            after a restart; this page keeps polling until it lands.
          </span>
        </div>
      )}

      {summaryState === 'error' && (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-2.5 rounded-lg border border-sig-crit/30 bg-sig-crit/[0.06] px-3.5 py-2.5 text-[11px] text-sig-crit-text"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="min-w-0 flex-1">
            Could not load the health snapshot.
            {summaryErrorDetail instanceof Error ? ` ${summaryErrorDetail.message}` : ''}
          </span>
          <button
            type="button"
            onClick={() => void refetchSummary()}
            className="shrink-0 rounded border border-sig-crit/40 bg-bg-panel px-2.5 py-1 text-[11px] font-semibold text-sig-crit-text"
          >
            Retry
          </button>
        </div>
      )}

      {summaryState === 'stale' && (
        <div
          role="status"
          className="flex items-center gap-2.5 rounded-lg border border-sig-warn/30 bg-sig-warn/[0.06] px-3.5 py-2.5 text-[11px] text-sig-warn-text"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="min-w-0 flex-1">
            Stale &mdash; last updated{' '}
            {summaryUpdatedAt ? formatDateTime(new Date(summaryUpdatedAt).toISOString()) : 'earlier'}.
            The latest refresh failed, so these numbers may be out of date.
          </span>
          <button
            type="button"
            onClick={() => void refetchSummary()}
            className="shrink-0 rounded border border-sig-warn/40 bg-bg-panel px-2.5 py-1 text-[11px] font-semibold text-sig-warn-text"
          >
            Retry
          </button>
        </div>
      )}

      {/*
        KPI Vitals Grid.

        Every tile is a real link, so Ctrl/Cmd-click and middle-click open
        the page in a new tab.
      */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <Link
          to="/devices"
          className={cn(
            'block rounded-lg border border-border bg-bg-card p-4 hover:border-border-strong transition-colors',
            LINK_FOCUS,
          )}
        >
          <div className="flex items-center justify-between text-xs text-text-faint">
            <span>Firewalls Online</span>
            <Server className={vitals ? 'h-4 w-4 text-sig-ok-text' : 'h-4 w-4 text-text-faint'} />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <SkeletonValue loading={summaryLoading} width="w-14" height="2rem" />
            {summaryLoading ? null : vitals ? (
              <span className="font-display text-2xl font-bold text-sig-ok-text tabular-nums">
                {vitals.online}
              </span>
            ) : (
              <span className="font-display text-2xl font-bold text-text-faint tabular-nums">
                &mdash;
              </span>
            )}
            <span className="font-mono text-xs text-text-mute">
              {vitals ? `/ ${vitals.total} total` : ''}
            </span>
          </div>
          <div className="mt-1 text-[11px] text-text-faint">
            {vitals ? (
              <>
                {vitals.offline > 0 ? (
                  <span className="text-sig-crit-text font-medium">{vitals.offline} offline</span>
                ) : (
                  fleetCaption(vitals)
                )}
              </>
            ) : summaryState === 'computing' ? (
              'Health snapshot is being computed'
            ) : summaryState === 'error' ? (
              'Health snapshot unavailable'
            ) : summaryState === 'stale' ? (
              'Health snapshot is stale'
            ) : (
              ''
            )}
          </div>
        </Link>

        <Link
          to="/collectors"
          className={cn(
            'block rounded-lg border border-border bg-bg-card p-4 hover:border-border-strong transition-colors',
            LINK_FOCUS,
          )}
        >
          <div className="flex items-center justify-between text-xs text-text-faint">
            <span>Active Collectors</span>
            <Radio className="h-4 w-4 text-accent" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <SkeletonValue loading={summaryLoading} width="w-14" height="2rem" />
            {summaryLoading ? null : vitals ? (
              <span className="font-display text-2xl font-bold text-text tabular-nums">
                {vitals.probesActive}
              </span>
            ) : (
              <span className="font-display text-2xl font-bold text-text-faint tabular-nums">
                &mdash;
              </span>
            )}
            <span className="font-mono text-xs text-text-mute">online</span>
          </div>
          {/*
            The caption may only say the collectors are fine when none is
            offline: it used to read "heartbeat nominal" next to a stale
            collector.
          */}
          <div
            className={cn(
              'mt-1 text-[11px]',
              collectors && collectors.severity !== 'ok'
                ? `${SEVERITY_TEXT[collectors.severity]} font-medium`
                : 'text-text-faint',
            )}
          >
            {collectors?.text ?? ''}
          </div>
        </Link>

        <Link
          to="/syslog"
          className={cn(
            'block rounded-lg border border-border bg-bg-card p-4 hover:border-border-strong transition-colors',
            LINK_FOCUS,
          )}
        >
          <div className="flex items-center justify-between text-xs text-text-faint">
            <span>24h Syslog Ingest</span>
            <Terminal className="h-4 w-4 text-accent" />
          </div>
          <div className="mt-2 font-display text-2xl font-bold text-text tabular-nums">
            <SkeletonValue loading={summaryLoading} width="w-20" height="2rem" />
            {summaryLoading ? null : vitals ? formatCompactNumber(vitals.syslog24h) : <>&mdash;</>}
          </div>
          <div className="mt-1 text-[11px] text-text-faint">Messages ingested (last 24h)</div>
        </Link>

        <Link
          to="/traps"
          className={cn(
            'block rounded-lg border border-border bg-bg-card p-4 hover:border-border-strong transition-colors',
            LINK_FOCUS,
          )}
        >
          <div className="flex items-center justify-between text-xs text-text-faint">
            <span>24h SNMP Traps</span>
            <BellRing className="h-4 w-4 text-sig-warn-text" />
          </div>
          <div className="mt-2 font-display text-2xl font-bold text-text tabular-nums">
            <SkeletonValue loading={summaryLoading} width="w-20" height="2rem" />
            {summaryLoading ? null : vitals ? formatCompactNumber(vitals.traps24h) : <>&mdash;</>}
          </div>
          <div className="mt-1 text-[11px] text-text-faint">Trap events received (last 24h)</div>
        </Link>
      </div>

      <HealthModules isAdmin={isAdmin} />

      {/* V2 Workspace Quick-Launch Cards */}
      <section className="rounded-lg border border-border bg-bg-card p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-accent" />
          <h2 className="font-display text-sm font-bold text-text">Configuration workspaces</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5">
          {/* Every role may read the retention windows; the archive is admin-only. */}
          <Link
            to="/configuration/storage"
            className={cn(
              'rounded-lg border border-accent/40 bg-accent/5 p-4 hover:bg-accent/10 transition-colors flex flex-col justify-between gap-3',
              LINK_FOCUS,
            )}
          >
            <div>
              <span className="inline-flex items-center gap-1.5 font-display text-xs font-bold text-accent-text">
                <HardDrive className="h-4 w-4" />
                Storage, Retention & Archive
              </span>
              <p className="text-xs text-text-dim mt-1.5">
                {isAdmin
                  ? 'Hot retention matrix, live volume projections, raw archive health and restores.'
                  : 'Retention windows and live volume projections (read-only for your role).'}
              </p>
            </div>
            <div className="inline-flex items-center gap-1 text-xs font-semibold text-accent-text">
              <span>Open Storage & Archive</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </div>
          </Link>

          <Link
            to="/configuration/alerting"
            className={cn(
              'rounded-lg border border-border bg-bg-panel/40 p-4 hover:border-border-strong transition-colors flex flex-col justify-between gap-3',
              LINK_FOCUS,
            )}
          >
            <div>
              <span className="inline-flex items-center gap-1.5 font-display text-xs font-bold text-text">
                <BellRing className="h-4 w-4 text-sig-warn-text" />
                Alerting & Detection
              </span>
              <p className="text-xs text-text-faint mt-1.5">
                Global thresholds, anomaly detection, event profiles and rules, and notification
                profiles.
              </p>
            </div>
            <div className="inline-flex items-center gap-1 text-xs font-medium text-text-dim">
              <span>Open Alerting & Rules</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </div>
          </Link>

          <Link
            to="/configuration/system"
            className={cn(
              'rounded-lg border border-border bg-bg-panel/40 p-4 hover:border-border-strong transition-colors flex flex-col justify-between gap-3',
              LINK_FOCUS,
            )}
          >
            <div>
              <span className="inline-flex items-center gap-1.5 font-display text-xs font-bold text-text">
                <Sliders className="h-4 w-4 text-accent" />
                System, Users & Access
              </span>
              <p className="text-xs text-text-faint mt-1.5">
                Users and roles, API tokens, display and timezone, scheduled reports, audit log,
                and your profile.
              </p>
            </div>
            <div className="inline-flex items-center gap-1 text-xs font-medium text-text-dim">
              <span>Open System & Access</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </div>
          </Link>
        </div>
      </section>

      {/* Monitored Firewall Fleet Quick List */}
      {devices.length > 0 && (
        <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
          <div className="border-b border-border bg-bg-panel/50 px-4 py-3 flex items-center justify-between">
            <h2 className="font-display text-sm font-bold text-text">
              Monitored Firewalls ({devices.length})
            </h2>
            <Link to="/devices" className="text-xs font-medium text-accent-text hover:underline">
              View All Firewalls →
            </Link>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 p-4">
            {devices.slice(0, 12).map((dev) => (
              <Link
                key={dev.id}
                to={`/devices/${dev.id}`}
                className={cn(
                  'rounded-md border border-border bg-bg-panel/40 px-3.5 py-2.5 flex items-center justify-between gap-2 hover:border-border-strong transition-colors',
                  LINK_FOCUS,
                )}
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-text truncate">{dev.name}</div>
                  <div className="text-[11px] text-text-faint">
                    Polled {formatRelativeTime(dev.last_polled)}
                  </div>
                </div>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                    dev.status === 'online'
                      ? 'bg-sig-ok/15 text-sig-ok-text'
                      : 'bg-sig-crit/15 text-sig-crit-text'
                  }`}
                >
                  {dev.status}
                </span>
              </Link>
            ))}
          </div>
          {devices.length > 12 && (
            <div className="border-t border-border px-4 py-2 text-[11px] text-text-faint">
              Showing 12 of {devices.length}.{' '}
              <Link to="/devices" className="font-medium text-accent-text hover:underline">
                See the other {devices.length - 12}
              </Link>
            </div>
          )}
        </section>
      )}
    </>
  );
}

// ---- health modules ----------------------------------------------------------

function Tile({
  label,
  value,
  severity,
  hint,
}: {
  label: string;
  value: ReactNode;
  severity?: HealthSeverity | null;
  hint?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-border bg-bg-panel/50 px-3 py-2">
      <div className="text-[10px] uppercase tracking-wide text-text-faint">{label}</div>
      <div
        className={cn(
          'mt-0.5 font-mono text-sm font-bold tabular-nums',
          severity ? SEVERITY_TEXT[severity] : 'text-text',
        )}
      >
        {value}
        {severity && severity !== 'ok' ? (
          <span className="sr-only"> ({SEVERITY_WORD[severity]})</span>
        ) : null}
      </div>
      {hint ? <div className="font-mono text-[10px] text-text-faint">{hint}</div> : null}
    </div>
  );
}

function Tiles({ children }: { children: ReactNode }) {
  return <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">{children}</div>;
}

function SeverityDot({ severity }: { severity: HealthSeverity }) {
  return (
    <span
      aria-hidden="true"
      className={cn('inline-block h-2 w-2 shrink-0 rounded-full', SEVERITY_DOT[severity])}
    />
  );
}

function percent(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value)
    ? 'n/a'
    : `${Math.round(value)}%`;
}

function ModuleBody({
  id,
  d,
  isAdmin,
}: {
  id: HealthModuleId;
  d: DashboardHealth;
  isAdmin: boolean;
}) {
  switch (id) {
    case 'platform': {
      const p = d.platform ?? {};
      const host = p.host ?? {};
      const rt = p.runtime ?? {};
      return (
        <Tiles>
          <Tile label="CPU" value={percent(host.cpu_percent)} severity={percentSeverity(host.cpu_percent)} />
          <Tile
            label="Memory"
            value={percent(host.mem_percent)}
            severity={percentSeverity(host.mem_percent)}
          />
          <Tile
            label="Root disk"
            value={percent(host.disk_percent)}
            severity={percentSeverity(host.disk_percent)}
          />
          {/* Shown apart from the root disk: the operator has to know WHICH volume is filling. */}
          {host.data_disk_percent != null && (
            <Tile
              label="DB volume"
              value={percent(host.data_disk_percent)}
              severity={percentSeverity(host.data_disk_percent)}
            />
          )}
          <Tile label="Load 1m" value={host.load1 != null ? host.load1.toFixed(2) : 'n/a'} />
          <Tile label="Uptime" value={formatUptime(p.uptime_seconds)} />
          <Tile label="Goroutines" value={rt.goroutines != null ? formatNumber(rt.goroutines) : 'n/a'} />
          <Tile
            label="Heap"
            value={rt.heap_alloc_mb != null ? `${Math.round(rt.heap_alloc_mb)} MB` : 'n/a'}
          />
          <Tile label="Version" value={p.version || '—'} />
        </Tiles>
      );
    }
    case 'resources':
      return <ServerTrend />;
    case 'database': {
      const db = d.platform?.db ?? {};
      const pool = poolSaturation(db.pool);
      return (
        <div className="space-y-2">
          <Tiles>
            <Tile
              label="Reachable"
              value={db.reachable ? 'Yes' : 'No'}
              severity={db.reachable ? 'ok' : 'crit'}
            />
            {/* The pool and the size are admin-only on the server; a redacted block is not "zero". */}
            {isAdmin && (
              <>
                <Tile label="Size" value={db.size_bytes != null ? formatBytes(db.size_bytes) : 'n/a'} />
                <Tile label="Pool in-use" value={pool.text} severity={pool.severity} />
                <Tile
                  label="Idle conns"
                  value={db.pool?.idle != null ? formatNumber(db.pool.idle) : 'n/a'}
                />
                <Tile
                  label="Waits"
                  value={db.pool?.wait_count != null ? formatNumber(db.pool.wait_count) : 'n/a'}
                />
              </>
            )}
          </Tiles>
          {!isAdmin && (
            <p className="text-[11px] text-text-faint">
              Database size and connection-pool figures are shown to admins.
            </p>
          )}
        </div>
      );
    }
    case 'ingestion': {
      const g = d.ingestion ?? {};
      // The totals are planner estimates, not exact counts; "~" says so.
      const approx = g.approx ? '~' : '';
      const row = (label: string, total: number | undefined, lastHour: number | undefined) => (
        <Tile
          label={label}
          value={total != null ? `${approx}${formatNumber(total)}` : 'n/a'}
          hint={lastHour != null ? `+${formatNumber(lastHour)}/hr` : undefined}
        />
      );
      const stale = g.freshness_seconds != null && g.freshness_seconds > POLL_STALE_SECONDS;
      return (
        <Tiles>
          {row('Syslog', g.syslog, g.syslog_last_hour)}
          {row('Traps', g.traps, g.traps_last_hour)}
          {row('Flows', g.flows, g.flows_last_hour)}
          {row('Pings', g.pings, g.pings_last_hour)}
          <Tile
            label="Last poll"
            value={formatAgeSeconds(g.freshness_seconds)}
            severity={stale ? 'warn' : null}
            hint={stale ? 'no device polled for over 30 minutes' : undefined}
          />
        </Tiles>
      );
    }
    case 'collectors': {
      const c = d.collectors ?? {};
      const probes = c.probes ?? [];
      return (
        <div className="space-y-2">
          <Tiles>
            <Tile
              label="Online"
              value={formatNumber(c.online ?? 0)}
              severity={(c.online ?? 0) > 0 ? 'ok' : null}
            />
            <Tile
              label="Offline"
              value={formatNumber(c.offline ?? 0)}
              severity={(c.offline ?? 0) > 0 ? 'crit' : null}
            />
            <Tile
              label="Pending"
              value={formatNumber(c.pending ?? 0)}
              severity={(c.pending ?? 0) > 0 ? 'warn' : null}
            />
          </Tiles>
          {probes.length === 0 ? (
            <p className="text-[11px] text-text-faint">No collectors configured.</p>
          ) : (
            <ul className="space-y-0.5">
              {probes.slice(0, 8).map((probe, i) => {
                const sev = probeSeverity(probe);
                return (
                  <li
                    key={`${probe.name ?? 'probe'}-${i}`}
                    className="flex items-center gap-2 text-[11px]"
                  >
                    <SeverityDot severity={sev} />
                    <span className="min-w-0 flex-1 truncate font-medium text-text">
                      {probe.name || 'Unnamed collector'}
                      <span className="sr-only"> ({SEVERITY_WORD[sev]})</span>
                    </span>
                    <span className="shrink-0 text-text-faint">{probe.site || 'no site'}</span>
                  </li>
                );
              })}
            </ul>
          )}
          <Link to="/collectors" className="inline-block text-[11px] font-medium text-accent-text hover:underline">
            {probes.length > 8 ? `All ${probes.length} collectors →` : 'Open collectors →'}
          </Link>
        </div>
      );
    }
    case 'fleet': {
      const f = d.fleet ?? {};
      const total = f.total ?? 0;
      const online = f.online ?? 0;
      const pct = total ? Math.round((online / total) * 100) : 0;
      return (
        <div className="space-y-2">
          <Tiles>
            <Tile label="Devices" value={formatNumber(total)} />
            <Tile label="Online" value={formatNumber(online)} severity="ok" />
            <Tile
              label="Offline"
              value={formatNumber(f.offline ?? 0)}
              severity={(f.offline ?? 0) > 0 ? 'crit' : null}
            />
          </Tiles>
          <div
            className="h-1.5 overflow-hidden rounded-full bg-bg-panel"
            role="img"
            aria-label={`${pct}% of the fleet online`}
          >
            <div
              className={cn('h-full', (f.offline ?? 0) > 0 ? 'bg-sig-warn' : 'bg-sig-ok')}
              style={{ width: `${pct}%` }}
            />
          </div>
          <p className="text-[11px] text-text-faint">
            {total ? `${pct}% of the fleet online` : 'No firewalls monitored'}
          </p>
        </div>
      );
    }
    case 'alerts': {
      const a = d.alerts ?? {};
      const s = a.open_by_severity ?? {};
      const critical = s.critical ?? 0;
      const warning = s.warning ?? 0;
      const tone: HealthSeverity = critical > 0 ? 'crit' : warning > 0 ? 'warn' : 'ok';
      const trend = trendCounts(a.trend?.alerts_over_time);
      const points = sparklinePoints(trend);
      return (
        <div className="space-y-2">
          <Tiles>
            <Tile
              label="Open"
              value={formatNumber(a.open_total ?? 0)}
              severity={(a.open_total ?? 0) > 0 ? tone : null}
            />
            <Tile label="Critical" value={formatNumber(critical)} severity={critical > 0 ? 'crit' : null} />
            <Tile label="Warning" value={formatNumber(warning)} severity={warning > 0 ? 'warn' : null} />
            <Tile label="Info" value={formatNumber(s.info ?? 0)} />
          </Tiles>
          <div className="text-[11px] text-text-faint">Alerts, last 24h</div>
          {points ? (
            <svg
              viewBox="0 0 100 28"
              preserveAspectRatio="none"
              className={cn('h-7 w-full', SEVERITY_TEXT[tone])}
              role="img"
              aria-label={`Alert trend over the last 24 hours, ${trend.reduce((x, y) => x + y, 0)} alerts`}
            >
              <polyline
                points={points}
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
                vectorEffect="non-scaling-stroke"
              />
            </svg>
          ) : (
            <p className="text-[11px] text-text-faint">No trend data.</p>
          )}
          <Link
            to="/alerts?acknowledged=false"
            className="inline-block text-[11px] font-medium text-accent-text hover:underline"
          >
            Open alerts →
          </Link>
        </div>
      );
    }
    case 'dataquality': {
      const stale = d.data_quality?.stale ?? [];
      const noisy = d.data_quality?.noisy ?? [];
      const max = noisy[0]?.total || 1;
      return (
        <div className="space-y-3">
          <div>
            <div className="flex items-center gap-2 text-[11px] font-semibold text-text">
              Stale devices
              <span
                className={cn(
                  'rounded px-1.5 py-0.5 font-mono text-[10px]',
                  stale.length > 0 ? 'bg-sig-warn/15 text-sig-warn-text' : 'bg-bg-panel text-text-faint',
                )}
              >
                {stale.length}
              </span>
            </div>
            {stale.length === 0 ? (
              <p className="mt-1 text-[11px] text-text-faint">All devices polled recently.</p>
            ) : (
              <ul className="mt-1 space-y-0.5">
                {stale.slice(0, 5).map((dev) => (
                  <li key={dev.id} className="flex items-center gap-2 text-[11px]">
                    <SeverityDot severity="warn" />
                    <Link
                      to={`/devices/${dev.id}`}
                      className="min-w-0 flex-1 truncate font-medium text-text hover:underline"
                    >
                      {dev.name}
                    </Link>
                    <span className="shrink-0 font-mono text-[10px] text-text-faint">
                      polled {formatRelativeTime(dev.last_polled)}
                    </span>
                  </li>
                ))}
                {stale.length > 5 && (
                  <li className="text-[11px] text-text-faint">
                    +{stale.length - 5} more not polled for over an hour
                  </li>
                )}
              </ul>
            )}
          </div>
          <div>
            <div className="text-[11px] font-semibold text-text">Noisiest devices (24h)</div>
            {noisy.length === 0 ? (
              <p className="mt-1 text-[11px] text-text-faint">Quiet — no notable volume.</p>
            ) : (
              <ul className="mt-1 space-y-1">
                {noisy.slice(0, 5).map((row) => (
                  <li key={row.device_id} className="text-[11px]">
                    <div className="flex items-center gap-2">
                      <Link
                        to={`/devices/${row.device_id}`}
                        className="min-w-0 flex-1 truncate font-medium text-text hover:underline"
                      >
                        {row.name}
                      </Link>
                      <span
                        className="shrink-0 font-mono text-text-dim"
                        title={`${formatNumber(row.alerts ?? 0)} alerts, ${formatNumber(row.syslog ?? 0)} syslog messages`}
                      >
                        {formatNumber(row.total ?? 0)}
                      </span>
                    </div>
                    <div className="mt-0.5 h-1 overflow-hidden rounded-full bg-bg-panel" aria-hidden="true">
                      <div
                        className="h-full bg-accent"
                        style={{ width: `${Math.max(4, Math.round(((row.total ?? 0) / max) * 100))}%` }}
                      />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      );
    }
    case 'services': {
      const services = d.services ?? [];
      const feeds = d.threat_feeds ?? {};
      const feedText = feeds.enabled
        ? `${formatNumber(feeds.indicator_count ?? 0)} IPs · ${formatNumber(feeds.active_sources ?? 0)} sources`
        : 'disabled';
      return (
        <ul className="space-y-1">
          {services.map((svc) => {
            const sev = serviceSeverity(svc.status);
            return (
              <li key={svc.name} className="flex items-center gap-2 text-[11px]">
                <SeverityDot severity={sev} />
                <span className="min-w-0 flex-1 truncate font-medium text-text">{svc.name}</span>
                <span className={cn('shrink-0 font-mono', sev === 'ok' ? 'text-text-dim' : SEVERITY_TEXT[sev])}>
                  {svc.status}
                </span>
              </li>
            );
          })}
          {services.length === 0 && (
            <li className="text-[11px] text-text-faint">No service status reported.</li>
          )}
          <li className="flex items-center gap-2 text-[11px]">
            <SeverityDot severity={feeds.enabled ? 'ok' : 'warn'} />
            <Link to="/threat-intel" className="min-w-0 flex-1 truncate font-medium text-text hover:underline">
              Threat feeds
            </Link>
            <span className="shrink-0 font-mono text-text-dim">{feedText}</span>
          </li>
        </ul>
      );
    }
  }
}

function HealthModules({ isAdmin }: { isAdmin: boolean }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  /*
   * The health composite.
   *
   * Every role may read it (the server redacts the database internals for
   * non-admins), so nobody polls the admin-only `/system` from this page
   * any more. Like the summary it is a background snapshot with a computing
   * sentinel; the last REAL snapshot stays on screen through a failed poll
   * or a later sentinel.
   */
  const {
    data: latest,
    isError,
    error,
    refetch,
    isFetching,
  } = useQuery({
    queryKey: ['dashboard-health'],
    queryFn: ({ signal }) =>
      apiFetchWithDeadline<DashboardHealth | null>(
        '/admin/api/dashboard/health',
        HEALTH_TIMEOUT_MS,
        { signal },
      ),
    refetchInterval: (query) => healthRefetchInterval(query.state.data),
    refetchOnWindowFocus: true,
  });

  const shownRef = useRef<DashboardHealth | null>(null);
  if (hasHealthSnapshot(latest)) shownRef.current = latest;
  const shown = shownRef.current;
  const status = resolveHealthStatus({ shown, latest, isError });
  const partialBlocks = shown?.partial ? (shown.partial_blocks ?? []) : [];
  const age = shown?.age_seconds ?? 0;

  /*
   * The per-user layout (`/admin/api/me/dashboard`): which modules are
   * shown and in which order. It is stored on the server per account, so it
   * follows the operator between browsers - and it is the same record the
   * classic console wrote.
   */
  const { data: savedLayout, isError: layoutError } = useQuery({
    queryKey: ['dashboard-layout'],
    queryFn: () => apiFetch<{ prefs?: string } | null>('/admin/api/me/dashboard'),
    staleTime: Infinity,
  });
  const saved = useMemo(() => parseHealthLayout(savedLayout), [savedLayout]);
  const [customizing, setCustomizing] = useState(false);
  const [draft, setDraft] = useState<HealthLayoutEntry[]>(saved);
  const [dragId, setDragId] = useState<HealthModuleId | null>(null);
  const layout = customizing ? draft : saved;

  const saveLayout = useMutation({
    mutationFn: (next: HealthLayoutEntry[]) =>
      apiFetch('/admin/api/me/dashboard', {
        method: 'PUT',
        body: { prefs: serializeHealthLayout(next) },
      }),
    onSuccess: (_data, next) => {
      queryClient.setQueryData(['dashboard-layout'], { prefs: serializeHealthLayout(next) });
      setCustomizing(false);
      toast({ title: 'Dashboard layout saved', variant: 'success' });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not save the layout', description: err.message, variant: 'error' }),
  });

  const visible = layout.filter((entry) => customizing || entry.visible);

  return (
    <section className="space-y-3" aria-label="System health">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <LayoutDashboard className="h-4 w-4 text-accent" />
          <h2 className="font-display text-sm font-bold text-text">System health</h2>
          {shown && (
            <span className="font-mono text-[10px] text-text-faint">
              snapshot {formatAgeSeconds(age)}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {customizing ? (
            <>
              <button
                type="button"
                onClick={() => setDraft(DEFAULT_HEALTH_LAYOUT)}
                className="rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text-dim hover:text-text"
              >
                Reset to default
              </button>
              <button
                type="button"
                onClick={() => {
                  setDraft(saved);
                  setCustomizing(false);
                }}
                className="rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text-dim hover:text-text"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={saveLayout.isPending || sameHealthLayout(draft, saved)}
                onClick={() => saveLayout.mutate(draft)}
                className="rounded-md bg-accent px-2.5 py-1 text-[11px] font-semibold text-on-accent hover:opacity-90 disabled:opacity-50"
              >
                {saveLayout.isPending ? 'Saving…' : 'Save layout'}
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => void refetch()}
                disabled={isFetching}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text-dim hover:text-text disabled:opacity-50"
              >
                <RefreshCw
                  className={cn('h-3 w-3', isFetching && 'animate-spin motion-reduce:animate-none')}
                />
                Refresh
              </button>
              <button
                type="button"
                onClick={() => {
                  setDraft(saved);
                  setCustomizing(true);
                }}
                className="rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text-dim hover:text-text"
              >
                Customize
              </button>
            </>
          )}
        </div>
      </div>

      {customizing && (
        <p className="rounded-lg border border-border bg-bg-panel/50 px-3 py-2 text-[11px] text-text-dim">
          Show or hide a panel with the eye, and reorder with the arrows or by dragging a panel
          onto another. The layout is saved to your account.
          {layoutError ? ' Your saved layout could not be loaded, so this starts from the default.' : ''}
        </p>
      )}

      {status === 'loading' && (
        <div role="status" className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <span className="sr-only">Loading system health…</span>
          {[0, 1, 2, 3].map((n) => (
            <div key={n} className="rounded-lg border border-border bg-bg-card p-3.5">
              <SkeletonStat />
            </div>
          ))}
        </div>
      )}

      {status === 'computing' && (
        <div
          role="status"
          className="flex items-center gap-2.5 rounded-lg border border-sig-warn/30 bg-sig-warn/[0.06] px-3.5 py-2.5 text-[11px] text-sig-warn-text"
        >
          <RefreshCw className="h-3.5 w-3.5 shrink-0 animate-spin motion-reduce:animate-none" />
          <span>Building the system-health snapshot… this appears within a minute.</span>
        </div>
      )}

      {status === 'error' && (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-2.5 rounded-lg border border-sig-crit/30 bg-sig-crit/[0.06] px-3.5 py-2.5 text-[11px] text-sig-crit-text"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="min-w-0 flex-1">
            Could not load system health.{error instanceof Error ? ` ${error.message}` : ''}
          </span>
          <button
            type="button"
            onClick={() => void refetch()}
            className="shrink-0 rounded border border-sig-crit/40 bg-bg-panel px-2.5 py-1 text-[11px] font-semibold text-sig-crit-text"
          >
            Retry
          </button>
        </div>
      )}

      {/*
        A partial snapshot is called out even when it is fresh: the missing
        reading renders as a confident zero rather than as old data, which
        is the more misleading failure of the two.
      */}
      {shown && partialBlocks.length > 0 && (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-2.5 rounded-lg border border-sig-crit/30 bg-sig-crit/[0.06] px-3.5 py-2.5 text-[11px] text-sig-crit-text"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="min-w-0 flex-1">
            Some readings could not be computed and are showing as zero: {partialBlocks.join(', ')}.
          </span>
          <button
            type="button"
            onClick={() => void refetch()}
            className="shrink-0 rounded border border-sig-crit/40 bg-bg-panel px-2.5 py-1 text-[11px] font-semibold text-sig-crit-text"
          >
            Retry
          </button>
        </div>
      )}

      {shown && (status === 'stale' || age > SNAPSHOT_STALE_SECONDS) && (
        <div
          role="status"
          className="flex flex-wrap items-center gap-2.5 rounded-lg border border-sig-warn/30 bg-sig-warn/[0.06] px-3.5 py-2.5 text-[11px] text-sig-warn-text"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span className="min-w-0 flex-1">
            {status === 'stale'
              ? `The latest refresh failed. Showing the snapshot from ${formatAgeSeconds(age)}.`
              : `Showing the snapshot from ${formatAgeSeconds(age)} — refreshing…`}
          </span>
          <button
            type="button"
            onClick={() => void refetch()}
            className="shrink-0 rounded border border-sig-warn/40 bg-bg-panel px-2.5 py-1 text-[11px] font-semibold text-sig-warn-text"
          >
            Retry
          </button>
        </div>
      )}

      {shown && visible.length === 0 && (
        <div className="rounded-lg border border-border bg-bg-card p-6 text-center text-xs text-text-dim">
          All panels are hidden — click Customize to show some.
        </div>
      )}

      {shown && visible.length > 0 && (
        <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2 xl:grid-cols-3">
          {visible.map((entry) => {
            const severity = moduleSeverity(entry.id, shown);
            const title = HEALTH_MODULE_TITLES[entry.id];
            const index = layout.findIndex((e) => e.id === entry.id);
            return (
              <section
                key={entry.id}
                aria-label={title}
                data-testid={`health-module-${entry.id}`}
                draggable={customizing}
                onDragStart={customizing ? () => setDragId(entry.id) : undefined}
                onDragOver={customizing ? (event) => event.preventDefault() : undefined}
                onDrop={
                  customizing
                    ? (event) => {
                        event.preventDefault();
                        if (dragId) setDraft((prev) => reorderHealthModule(prev, dragId, entry.id));
                        setDragId(null);
                      }
                    : undefined
                }
                onDragEnd={customizing ? () => setDragId(null) : undefined}
                className={cn(
                  'rounded-xl border border-border bg-bg-card p-4 space-y-3',
                  entry.id === 'resources' && 'lg:col-span-2 xl:col-span-3',
                  customizing && 'cursor-move border-dashed',
                  customizing && !entry.visible && 'opacity-50',
                  dragId === entry.id && 'border-accent',
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <h3 className="flex min-w-0 items-center gap-2 text-xs font-semibold text-text">
                    <SeverityDot severity={severity} />
                    <span className="truncate">{title}</span>
                    <span className="sr-only">— {SEVERITY_WORD[severity]}</span>
                  </h3>
                  {customizing && (
                    <div className="flex shrink-0 items-center gap-1">
                      <button
                        type="button"
                        aria-label={`Move ${title} earlier`}
                        disabled={index <= 0}
                        onClick={() => setDraft((prev) => moveHealthModule(prev, entry.id, -1))}
                        className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text disabled:opacity-40"
                      >
                        <ArrowUp className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        aria-label={`Move ${title} later`}
                        disabled={index >= layout.length - 1}
                        onClick={() => setDraft((prev) => moveHealthModule(prev, entry.id, 1))}
                        className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text disabled:opacity-40"
                      >
                        <ArrowDown className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        aria-label={entry.visible ? `Hide ${title}` : `Show ${title}`}
                        aria-pressed={entry.visible}
                        onClick={() =>
                          setDraft((prev) =>
                            prev.map((e) => (e.id === entry.id ? { ...e, visible: !e.visible } : e)),
                          )
                        }
                        className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text"
                      >
                        {entry.visible ? <Eye className="h-3 w-3" /> : <EyeOff className="h-3 w-3" />}
                      </button>
                    </div>
                  )}
                </div>
                {customizing && !entry.visible ? (
                  <p className="text-[11px] text-text-faint">Hidden.</p>
                ) : (
                  <ModuleBody id={entry.id} d={shown} isAdmin={isAdmin} />
                )}
              </section>
            );
          })}
        </div>
      )}
    </section>
  );
}

// ============================================================================
// SERVER RESOURCE TREND (GET /admin/api/system/metrics/chart)
// ============================================================================
interface ServerMetricBucket {
  bucket: string;
  cpu_percent?: number;
  mem_percent?: number;
  load1?: number;
  root_disk_percent?: number;
  data_disk_percent?: number | null;
}

const SERVER_TREND_RANGES = [
  { value: '1h', label: '1h' },
  { value: '6h', label: '6h' },
  { value: '24h', label: '24h' },
  { value: '7d', label: '7d' },
  { value: '30d', label: '30d' },
] as const;

type ServerTrendRange = (typeof SERVER_TREND_RANGES)[number]['value'];

function ServerTrend() {
  const queryClient = useQueryClient();
  const [range, setRange] = useState<ServerTrendRange>('24h');
  // The range whose data is on screen: a cancelled or failed load goes back
  // to it, so the pills never name a range the chart is not showing.
  const [shownRange, setShownRange] = useState<ServerTrendRange>('24h');
  const [noticeDismissed, setNoticeDismissed] = useState(false);

  const { data, isLoading, isError, isFetching, isPlaceholderData, isSuccess, refetch } = useQuery({
    queryKey: ['server-metric-chart', range],
    queryFn: ({ signal }) =>
      apiFetch<ServerMetricBucket[] | null>(`/admin/api/system/metrics/chart?range=${range}`, {
        signal,
      }),
    refetchInterval: 60_000,
    // A range change keeps the previous chart on screen (dimmed under the
    // loading overlay) instead of blanking it.
    placeholderData: keepPreviousData,
  });

  useEffect(() => {
    if (isSuccess && !isPlaceholderData) {
      setShownRange(range);
      setNoticeDismissed(false);
    }
  }, [isSuccess, isPlaceholderData, range]);

  const rows = Array.isArray(data) ? data : [];

  const chart = useMemo(() => {
    const points = rows
      .map((row) => ({ ts: bucketToMs(row.bucket), row }))
      .filter((point): point is { ts: number; row: ServerMetricBucket } => point.ts != null)
      .sort((a, b) => a.ts - b.ts);
    return {
      timestamps: points.map((point) => point.ts),
      cpu: points.map((point) => point.row.cpu_percent ?? null),
      mem: points.map((point) => point.row.mem_percent ?? null),
      load: points.map((point) => point.row.load1 ?? null),
      root: points.map((point) => point.row.root_disk_percent ?? null),
      // A bucket where the volume could not be probed is unknown, not 0%.
      data: points.map((point) =>
        point.row.data_disk_percent == null ? null : point.row.data_disk_percent,
      ),
    };
  }, [rows]);

  const loadingNewRange = isFetching && isPlaceholderData;
  const cancelLoad = () => {
    void queryClient.cancelQueries({ queryKey: ['server-metric-chart', range] });
    setRange(shownRange);
  };
  const hasChart = chart.timestamps.length > 0;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[11px] text-text-faint">
          Host CPU, memory and disk usage — 5-minute sampling. A gap means the volume could not be
          probed.
        </p>
        <div
          role="group"
          aria-label="Resource trend range"
          className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1"
        >
          {SERVER_TREND_RANGES.map((option) => (
            <button
              key={option.value}
              type="button"
              aria-pressed={range === option.value}
              onClick={() => setRange(option.value)}
              className={cn(
                'rounded px-2 py-1 font-mono text-[11px] font-medium',
                range === option.value ? 'bg-accent text-on-accent' : 'text-text-dim hover:text-text',
              )}
            >
              {option.label}
            </button>
          ))}
        </div>
      </div>

      {isError && !hasChart ? (
        <div
          className="flex flex-wrap items-center gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
          role="alert"
        >
          <span className="min-w-0 flex-1">Could not load the server resource history.</span>
          <button
            type="button"
            onClick={() => void refetch()}
            className="rounded border border-sig-crit/40 bg-bg-panel px-2 py-0.5 font-semibold"
          >
            Retry
          </button>
        </div>
      ) : (
        <TimeSeriesChart
          timestamps={chart.timestamps}
          series={[
            { label: 'CPU', color: 'var(--fwmon-series-1)', values: chart.cpu },
            { label: 'Memory', color: 'var(--fwmon-series-5)', values: chart.mem },
            { label: 'Root disk', color: 'var(--fwmon-series-4)', values: chart.root },
            { label: 'DB volume', color: 'var(--fwmon-series-7)', values: chart.data },
          ]}
          kind="percent"
          isLoading={isLoading || loadingNewRange}
          onCancelLoad={loadingNewRange ? cancelLoad : undefined}
          notice={
            isError && hasChart && !noticeDismissed
              ? {
                  message: 'This range failed to load — showing the previous chart.',
                  onRetry: () => void refetch(),
                  onDismiss: () => {
                    setNoticeDismissed(true);
                    setRange(shownRange);
                  },
                }
              : null
          }
          emptyMessage="No server metric samples in this window."
          spanGaps={false}
        />
      )}
    </div>
  );
}

// ============================================================================
// LIVE NOC WALLBOARD (SSE /admin/api/noc/stream + /admin/api/noc/snapshot)
// ============================================================================
interface NocDeviceRow {
  id: number;
  name: string;
  ip?: string;
  status?: string;
  worst_severity?: string;
  bits_per_second?: number;
  last_polled?: string;
}

interface NocSite {
  site_id?: number | null;
  site_name: string;
  worst_severity?: string;
  devices_online?: number;
  devices_offline?: number;
  alerts_critical?: number;
  alerts_warning?: number;
  probe_offline?: boolean;
  bits_per_second?: number;
  threat_flows?: number;
  devices?: NocDeviceRow[] | null;
}

type NocFeed = NocFeedPayload;

interface NocThreatEntry {
  addr: string;
  requests?: number;
  bytes?: number;
  service?: number;
  protocol?: number;
  internal_hosts?: string[] | null;
  internal_count?: number;
  devices?: number;
  inferred?: boolean;
  ip_match?: boolean;
  blocked?: number;
}

interface NocSnapshot {
  generated_at?: string;
  window_seconds?: number;
  total_flows?: number;
  total_bytes?: number;
  bits_per_second?: number;
  unique_sources?: number;
  unique_dests?: number;
  threat_flows?: number;
  probes_online?: number;
  probes_offline?: number;
  devices_online?: number;
  devices_offline?: number;
  active_threat_intel?: number;
  sites?: NocSite[] | null;
  feed?: NocFeed | null;
  threat_top?: {
    window_seconds?: number;
    summary?: {
      inbound?: number;
      outbound?: number;
      unclassified?: number;
      other?: number;
      blocked?: number;
    };
    outbound?: NocThreatEntry[] | null;
    inbound?: NocThreatEntry[] | null;
  } | null;
}

type FeedKind = 'all' | 'alerts' | 'detections';
type GeoMap = ReturnType<typeof useGeoLookup>;

const severityBadge: Record<string, string> = {
  ok: 'bg-sig-ok/15 text-sig-ok-text',
  critical: 'bg-sig-crit/15 text-sig-crit-text',
  warning: 'bg-sig-warn/15 text-sig-warn-text',
  info: 'bg-accent/15 text-accent-text',
};

function severityBorder(severity?: string): string {
  if (severity === 'critical') return 'border-sig-crit/50';
  if (severity === 'warning') return 'border-sig-warn/50';
  return 'border-border';
}

function lastPolledLabel(value: string | undefined): string {
  return !value || new Date(value).getFullYear() <= 1 ? 'Never' : formatRelativeTime(value);
}

function readPref(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writePref(key: string, value: string) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // private mode: the preference lasts for this visit only
  }
}

/**
 * One feed row. It is a LINK: an alert opens that alert, a detection opens
 * the flow samples for its source and destination.
 */
function FeedRow({
  row,
  generatedAt,
  geo,
  arrived = false,
}: {
  row: NocFeedRow;
  generatedAt: string | undefined;
  geo: GeoMap;
  /** Arrived since the last refresh: it slides in once. */
  arrived?: boolean;
}) {
  const { item, list } = row;
  const severity = item.severity && severityBadge[item.severity] ? item.severity : 'info';
  const device = feedDeviceLabel(item);
  const firing = isStillFiring(row, generatedAt, Date.now());
  // The EVENT time. A truncated episode began before the window, so its
  // first row is not in view and "when" is only a lower bound.
  const when = item.truncated ? '> 6h' : formatRelativeTime(item.at || item.last_seen);
  return (
    <Link
      to={feedRowHref(row)}
      title={
        list === 'alerts' ? `Open alert #${item.id}` : 'Open the flow samples for this detection'
      }
      className={cn(
        'flex items-start gap-2 border-b border-border/50 px-2 py-1.5 last:border-0 hover:bg-bg-hover',
        'focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent',
        arrived && 'fwmon-noc-feed-new',
      )}
      data-arrived={arrived || undefined}
    >
      <span
        className={cn(
          'mt-0.5 shrink-0 rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
          severityBadge[severity],
        )}
      >
        {severity}
      </span>
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-x-1.5 text-[11px]">
          <span className="font-semibold text-text">{item.type || item.kind || 'event'}</span>
          {(item.repeat ?? 1) > 1 && (
            <span className="font-mono text-[10px] text-text-faint" title="times seen">
              <span aria-hidden="true">×{item.repeat}</span>
              <span className="sr-only">seen {item.repeat} times</span>
            </span>
          )}
          {firing && (
            <span className="text-[10px] text-sig-crit-text" title="still firing">
              <span aria-hidden="true">●</span>
              <span className="sr-only">still firing</span>
            </span>
          )}
          {list === 'silenced' && (
            <span className="rounded bg-bg-panel px-1 text-[9px] uppercase text-text-faint">
              silenced
            </span>
          )}
          {device && <span className="font-mono text-[10px] text-text-dim">{device}</span>}
        </span>
        {(item.src || item.dst) && (
          <span className="flex flex-wrap items-center gap-x-1 text-[10px] text-text-dim">
            {item.src ? <IpRef ip={item.src} geo={geo[item.src] ?? null} /> : <span>—</span>}
            {item.dst ? (
              <>
                <span aria-hidden="true">→</span>
                <span className="sr-only">to</span>
                <IpRef ip={item.dst} port={item.dst_port} geo={geo[item.dst] ?? null} />
              </>
            ) : null}
          </span>
        )}
        <span className="line-clamp-2 block text-[11px] text-text-dim">{item.message}</span>
      </span>
      <span
        className="shrink-0 font-mono text-[10px] text-text-faint"
        title={item.at ? formatDateTime(item.at) : undefined}
      >
        {when}
      </span>
    </Link>
  );
}

function LiveNocWallboard() {
  const [sseConnected, setSseConnected] = useState(false);
  const [everConnected, setEverConnected] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [snapshot, setSnapshot] = useState<NocSnapshot | null>(null);
  const [feed, setFeed] = useState<NocFeed | null>(null);
  // A feed frame that arrived while the list was held; shown on release.
  const [heldFeed, setHeldFeed] = useState<NocFeed | null>(null);
  // The feed preferences persist across visits (the classic console's keys),
  // read through whitelists so a stale value cannot slice the feed to nothing.
  const [feedKind, setFeedKind] = useState<FeedKind>(() =>
    sanitizeFeedKind(readPref(NOC_FEED_PREF_KEYS.kind)),
  );
  const [feedCount, setFeedCount] = useState(() =>
    sanitizeFeedCount(readPref(NOC_FEED_PREF_KEYS.count)),
  );
  // Silenced and dismissed detections are hidden unless asked for.
  const [showSilenced, setShowSilenced] = useState(
    () => readPref(NOC_FEED_PREF_KEYS.silenced) === '1',
  );
  const [view, setView] = useState<'site' | 'device'>('site');
  const [manualPause, setManualPause] = useState(false);
  const [hoveringFeed, setHoveringFeed] = useState(false);
  const [focusInFeed, setFocusInFeed] = useState(false);
  const [drillSite, setDrillSite] = useState<NocSite | null>(null);
  const [announcement, setAnnouncement] = useState('');
  // Pausing only holds the feed; vitals keep streaming. Hovering the feed, or
  // keyboard focus inside it, also holds it so a row can be read (and
  // activated) without being re-sorted away.
  // Touch devices can synthesize mouseenter without a matching mouseleave;
  // only honour hover-hold where hovering is a real input.
  const hoverCapable =
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(hover: hover)').matches
      : false;
  const paused = manualPause || (hoverCapable && hoveringFeed) || focusInFeed;
  const pausedRef = useRef(false);

  useEffect(() => {
    pausedRef.current = paused;
    if (!paused && heldFeed) {
      setFeed(heldFeed);
      setHeldFeed(null);
    }
  }, [paused, heldFeed]);

  useEffect(() => writePref(NOC_FEED_PREF_KEYS.kind, feedKind), [feedKind]);
  useEffect(() => writePref(NOC_FEED_PREF_KEYS.count, String(feedCount)), [feedCount]);
  useEffect(
    () => writePref(NOC_FEED_PREF_KEYS.silenced, showSilenced ? '1' : '0'),
    [showSilenced],
  );

  const {
    data: initialSnapshot,
    isError: snapshotError,
    refetch: refetchSnapshot,
  } = useQuery({
    queryKey: ['noc-snapshot'],
    queryFn: () => apiFetch<NocSnapshot | null>('/admin/api/noc/snapshot'),
  });

  useEffect(() => {
    if (initialSnapshot && typeof initialSnapshot === 'object' && !Array.isArray(initialSnapshot)) {
      setSnapshot((current) => current ?? initialSnapshot);
      if (initialSnapshot.feed && !pausedRef.current) {
        setFeed((current) => current ?? initialSnapshot.feed ?? null);
      }
    }
  }, [initialSnapshot]);

  useEffect(() => {
    const es = new EventSource('/admin/api/noc/stream');
    const acceptFeed = (next: NocFeed) => {
      if (pausedRef.current) setHeldFeed(next);
      else setFeed(next);
    };
    es.onopen = () => {
      setSseConnected(true);
      setEverConnected(true);
    };
    es.onmessage = (ev) => {
      try {
        const parsed = JSON.parse(ev.data) as NocSnapshot;
        setSnapshot(parsed);
        // The one-shot carries the feed inline; the stream normally sends it
        // as a named event, but accept it here too.
        if (parsed.feed) acceptFeed(parsed.feed);
      } catch {
        // keepalive comment
      }
    };
    // The live alert/detection ticker arrives as a named event.
    const onFeed = (ev: MessageEvent) => {
      try {
        acceptFeed(JSON.parse(ev.data) as NocFeed);
      } catch {
        // ignore malformed frame
      }
    };
    es.addEventListener('feed', onFeed as EventListener);
    es.onerror = () => setSseConnected(false);
    return () => {
      es.removeEventListener('feed', onFeed as EventListener);
      es.close();
    };
  }, []);

  useEffect(() => {
    const onChange = () => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onChange);
    return () => document.removeEventListener('fullscreenchange', onChange);
  }, []);

  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else {
      document.exitFullscreen().catch(() => {});
    }
  };

  const sites = snapshot?.sites ?? [];
  // Worst severity first, then the busiest device: the device that needs
  // attention is on top without sorting anything.
  const devices: Array<NocDeviceRow & { site_name?: string }> = useMemo(
    () =>
      sortNocDevices(
        (snapshot?.sites ?? []).flatMap((site) =>
          (site.devices ?? []).map((d) => ({ ...d, site_name: site.site_name })),
        ),
      ),
    [snapshot?.sites],
  );

  const deviceColumns: ColumnDef<NocDeviceRow & { site_name?: string }, any>[] = useMemo(
    () => [
      {
        accessorKey: 'name',
        header: 'Device',
        cell: ({ row }) => (
          <div>
            <Link
              to={deviceAlertsHref(row.original.id)}
              title={`View open alerts for ${row.original.name || `DEV-${row.original.id}`}`}
              className="font-semibold text-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
            >
              {row.original.name || `DEV-${row.original.id}`}
            </Link>
            {row.original.ip && (
              <div className="font-mono text-[10px] text-text-faint">{row.original.ip}</div>
            )}
          </div>
        ),
      },
      {
        accessorKey: 'site_name',
        header: 'Site',
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">{row.original.site_name}</span>
        ),
      },
      {
        accessorKey: 'status',
        header: 'Status',
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
              nocDeviceOnline(row.original.status)
                ? 'bg-sig-ok/15 text-sig-ok-text'
                : 'bg-sig-crit/15 text-sig-crit-text',
            )}
          >
            {row.original.status || 'unknown'}
          </span>
        ),
      },
      {
        accessorKey: 'worst_severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
              severityBadge[row.original.worst_severity ?? 'ok'] ?? severityBadge.ok,
            )}
          >
            {row.original.worst_severity || 'ok'}
          </span>
        ),
      },
      {
        accessorKey: 'bits_per_second',
        header: 'Throughput',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-right block">
            {formatBitsPerSecond(row.original.bits_per_second ?? 0)}
          </span>
        ),
      },
      {
        accessorKey: 'last_polled',
        header: 'Last polled',
        cell: ({ row }) => (
          <span className="font-mono text-[10px] text-text-faint text-right block">
            {lastPolledLabel(row.original.last_polled)}
          </span>
        ),
      },
      {
        id: 'device_page',
        header: 'Details',
        enableSorting: false,
        cell: ({ row }) => (
          <span className="flex items-center gap-2.5 whitespace-nowrap">
            <Link
              to={`/devices/${row.original.id}`}
              aria-label={`Open the device page of ${row.original.name || `DEV-${row.original.id}`}`}
              className="text-[11px] font-medium text-accent-text underline-offset-2 hover:underline"
            >
              Device →
            </Link>
            <Link
              to={deviceMapHref(row.original.id)}
              aria-label={`View ${row.original.name || `DEV-${row.original.id}`} on the map`}
              className="text-[11px] font-medium text-accent-text underline-offset-2 hover:underline"
            >
              Map
            </Link>
          </span>
        ),
      },
    ],
    [],
  );

  const feedItems = useMemo(
    () => mergeFeed(feed, feedKind, feedCount, showSilenced),
    [feed, feedKind, feedCount, showSilenced],
  );
  const shownKeys = useMemo(() => new Set(feedItems.map(feedRowKey)), [feedItems]);
  // The rows that arrived since the list last changed slide in (V1's
  // `fwmon-noc-feed-new`). Worked out during render, so a new row is drawn
  // with its entrance from the first frame; the first list animates nothing.
  const [feedKeysSeen, setFeedKeysSeen] = useState<Set<string> | null>(null);
  const [arrivedKeys, setArrivedKeys] = useState<Set<string>>(() => new Set());
  if (feedKeysSeen !== shownKeys) {
    setArrivedKeys(feedKeysSeen ? freshFeedKeys(feedKeysSeen, shownKeys) : new Set());
    setFeedKeysSeen(shownKeys);
  }
  // What arrived while the list was held, counted against what is on screen.
  const heldNew = useMemo(
    () =>
      heldFeed
        ? countNewRows(mergeFeed(heldFeed, feedKind, feedCount, showSilenced), shownKeys)
        : 0,
    [heldFeed, feedKind, feedCount, showSilenced, shownKeys],
  );

  // A screen reader hears how many events arrived, at most every 15 seconds,
  // instead of the whole list being re-read on every frame.
  const previousKeysRef = useRef<Set<string> | null>(null);
  const lastAnnouncedRef = useRef(0);
  useEffect(() => {
    const previous = previousKeysRef.current;
    previousKeysRef.current = shownKeys;
    if (!previous) return;
    let fresh = 0;
    shownKeys.forEach((key) => {
      if (!previous.has(key)) fresh += 1;
    });
    const now = Date.now();
    if (fresh > 0 && now - lastAnnouncedRef.current >= 15_000) {
      lastAnnouncedRef.current = now;
      setAnnouncement(`${fresh} new event${fresh === 1 ? '' : 's'} in the live feed`);
    }
  }, [shownKeys]);

  const threats = snapshot?.threat_top;
  const summary = threats?.summary;
  const outbound = threats?.outbound ?? [];
  const inbound = threats?.inbound ?? [];

  const geoAddresses = useMemo(() => {
    const out: string[] = [];
    for (const { item } of feedItems) {
      if (item.src) out.push(item.src);
      if (item.dst) out.push(item.dst);
    }
    for (const entry of [...outbound, ...inbound]) out.push(entry.addr);
    return out;
  }, [feedItems, outbound, inbound]);
  const geo = useGeoLookup(geoAddresses);

  if (!snapshot) {
    return snapshotError ? (
      <div
        role="alert"
        className="flex flex-wrap items-center justify-center gap-2.5 rounded-xl border border-sig-crit/30 bg-sig-crit/[0.06] p-6 text-xs text-sig-crit-text"
      >
        <span>Could not load the NOC snapshot.</span>
        <button
          type="button"
          onClick={() => void refetchSnapshot()}
          className="rounded border border-sig-crit/40 bg-bg-panel px-2.5 py-1 text-[11px] font-semibold"
        >
          Retry
        </button>
      </div>
    ) : (
      <div
        role="status"
        className="rounded-xl border border-border bg-bg-card p-8 text-center text-sm text-text-dim"
      >
        Connecting to the NOC stream…
      </div>
    );
  }

  const silencedTotal = feed?.silenced_total ?? 0;
  const silencedHidden = !showSilenced && silencedTotal > 0 && feedKind !== 'alerts';
  const feedEmptyText =
    feedItems.length === 0
      ? feedKind === 'alerts'
        ? 'No alerts in the last 7 days.'
        : 'No events to show.'
      : '';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-bg-card px-4 py-3">
        <div className="flex items-center gap-2.5">
          <span
            aria-hidden="true"
            className={cn(
              'h-2.5 w-2.5 rounded-full',
              sseConnected ? 'bg-sig-ok animate-pulse motion-reduce:animate-none' : 'bg-sig-warn',
            )}
          />
          <span className="text-xs font-semibold text-text" role="status">
            {sseConnected
              ? 'Live NOC stream connected'
              : everConnected
                ? 'Stream reconnecting…'
                : 'Connecting to stream…'}
          </span>
          <span className="font-mono text-[10px] text-text-faint">
            updated {formatRelativeTime(snapshot.generated_at)}
          </span>
        </div>
        <button
          type="button"
          onClick={toggleFullscreen}
          className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
        >
          <Maximize2 className="h-3.5 w-3.5 text-accent" />
          {isFullscreen ? 'Exit fullscreen' : 'Fullscreen wallboard'}
        </button>
      </div>

      {/* Vitals */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-2.5">
        {[
          {
            label: 'Throughput',
            value: formatBitsPerSecond(snapshot.bits_per_second ?? 0),
            tone: 'text-accent-text',
          },
          {
            // Flows AND bytes of the window, as the classic wallboard showed.
            label: `Flows (${Math.max(1, Math.round((snapshot.window_seconds ?? 300) / 60))}m)`,
            value: `${formatCompactNumber(snapshot.total_flows ?? 0)} / ${formatBytes(
              snapshot.total_bytes ?? 0,
            )}`,
          },
          {
            label: 'Unique src → dst',
            value: `${formatCompactNumber(snapshot.unique_sources ?? 0)} → ${formatCompactNumber(
              snapshot.unique_dests ?? 0,
            )}`,
          },
          {
            label: 'Threat flows',
            value: formatCompactNumber(snapshot.threat_flows ?? 0),
            tone: (snapshot.threat_flows ?? 0) > 0 ? 'text-sig-crit-text' : 'text-text',
          },
          {
            label: 'Probes',
            value: `${snapshot.probes_online ?? 0} up · ${snapshot.probes_offline ?? 0} down`,
            tone: (snapshot.probes_offline ?? 0) > 0 ? 'text-sig-warn-text' : 'text-text',
          },
          {
            label: 'Devices',
            value: `${snapshot.devices_online ?? 0} up · ${snapshot.devices_offline ?? 0} down`,
            tone: (snapshot.devices_offline ?? 0) > 0 ? 'text-sig-warn-text' : 'text-text',
          },
          {
            label: 'Threat intel IOCs',
            value: formatCompactNumber(snapshot.active_threat_intel ?? 0),
          },
        ].map((tile) => (
          <div key={tile.label} className="rounded-lg border border-border bg-bg-card p-3">
            <div className="text-[10px] uppercase text-text-faint">{tile.label}</div>
            <div className={cn('mt-0.5 font-mono text-sm font-bold', tile.tone ?? 'text-text')}>
              {tile.value}
            </div>
          </div>
        ))}
      </div>

      {/* Site / device health */}
      <div className="rounded-xl border border-border bg-bg-card p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-text">
            {view === 'site' ? `Site health (${sites.length})` : `Devices (${devices.length})`}
          </h2>
          <div
            role="group"
            aria-label="Group health by"
            className="flex items-center gap-1 rounded-lg border border-border bg-bg-panel p-1"
          >
            {(['site', 'device'] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                aria-pressed={view === mode}
                onClick={() => setView(mode)}
                className={cn(
                  'rounded px-2.5 py-1 text-[11px] font-medium',
                  view === mode ? 'bg-bg-card text-text shadow-xs' : 'text-text-dim hover:text-text',
                )}
              >
                By {mode}
              </button>
            ))}
          </div>
        </div>

        {sites.length === 0 ? (
          <p className="p-4 text-center text-xs text-text-faint">
            No sites or devices reported. Add devices under{' '}
            <Link to="/collectors?tab=sites" className="font-medium text-accent-text hover:underline">
              Infrastructure → Collectors & Sites
            </Link>
            .
          </p>
        ) : view === 'site' ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-2.5">
            {sites.map((site, idx) => {
              const siteDevices = site.devices ?? [];
              const name = site.site_name || 'Site';
              return (
                /*
                  The card leads to the site's OPEN ALERTS (the Unassigned
                  bucket included). The link is the title, stretched over the
                  card, so the device chips and the snapshot button inside
                  are siblings of it rather than controls nested in a link.
                */
                <div
                  key={site.site_id ?? `unassigned-${idx}`}
                  className={cn(
                    'relative rounded-lg border bg-bg-panel p-3 space-y-1.5 hover:border-accent/60',
                    'focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-accent',
                    severityBorder(site.worst_severity),
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <Link
                      to={siteAlertsHref(site.site_id)}
                      title={`View open alerts for ${name}`}
                      className="text-xs font-semibold text-text after:absolute after:inset-0 after:content-[''] focus-visible:outline-hidden"
                    >
                      {name}
                    </Link>
                    <span
                      className={cn(
                        'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                        severityBadge[site.worst_severity ?? 'ok'] ?? severityBadge.ok,
                      )}
                    >
                      {site.worst_severity || 'ok'}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-text-dim">
                    <span>
                      {site.devices_online ?? 0} up · {site.devices_offline ?? 0} down
                    </span>
                    <span>{formatBitsPerSecond(site.bits_per_second ?? 0)}</span>
                    {(site.alerts_critical ?? 0) + (site.alerts_warning ?? 0) > 0 && (
                      <span className="text-sig-warn-text">
                        {site.alerts_critical ?? 0} crit · {site.alerts_warning ?? 0} warn
                      </span>
                    )}
                    {site.probe_offline && <span className="text-sig-crit-text">probe offline</span>}
                    {(site.threat_flows ?? 0) > 0 && (
                      <span className="text-sig-crit-text">{site.threat_flows} threat flows</span>
                    )}
                  </div>
                  <div className="relative z-10 flex flex-wrap items-center gap-1 pt-0.5">
                    {siteDevices.slice(0, 6).map((d) => (
                      <Link
                        key={d.id}
                        to={deviceAlertsHref(d.id)}
                        className={cn(
                          'rounded px-1.5 py-0.5 text-[10px] font-mono hover:underline',
                          nocDeviceOnline(d.status)
                            ? 'bg-sig-ok/10 text-sig-ok-text'
                            : 'bg-sig-crit/10 text-sig-crit-text',
                        )}
                        title={`View open alerts for ${d.name}${d.ip ? ` (${d.ip})` : ''}`}
                      >
                        {d.name}
                      </Link>
                    ))}
                    {siteDevices.length > 6 && (
                      <span className="self-center text-[10px] text-text-faint">
                        +{siteDevices.length - 6}
                      </span>
                    )}
                    <Link
                      to={siteMapHref(site.site_id)}
                      aria-label={`View ${name} on the map`}
                      className="ml-auto rounded border border-border bg-bg-card px-1.5 py-0.5 text-[10px] font-medium text-text-dim hover:text-text"
                    >
                      Map
                    </Link>
                    {site.site_id ? (
                      <button
                        type="button"
                        onClick={() => setDrillSite(site)}
                        aria-label={`Site snapshot for ${name}`}
                        className="rounded border border-border bg-bg-card px-1.5 py-0.5 text-[10px] font-medium text-text-dim hover:text-text"
                      >
                        Snapshot
                      </button>
                    ) : null}
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <ResponsiveDataView
            data={devices}
            columns={deviceColumns}
            getRowId={(d) => `${d.site_name}-${d.id}`}
            emptyTitle="No devices reported."
            emptyDescription="Add devices under Infrastructure → Collectors & Sites."
            renderMobileCard={(d) => (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Link
                    to={deviceAlertsHref(d.id)}
                    title={`View open alerts for ${d.name || `DEV-${d.id}`}`}
                    className="font-semibold text-xs text-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                  >
                    {d.name || `DEV-${d.id}`}
                  </Link>
                  <div className="flex items-center gap-1.5">
                    <span
                      className={cn(
                        'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                        nocDeviceOnline(d.status)
                          ? 'bg-sig-ok/15 text-sig-ok-text'
                          : 'bg-sig-crit/15 text-sig-crit-text',
                      )}
                    >
                      {d.status || 'unknown'}
                    </span>
                    <span
                      className={cn(
                        'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                        severityBadge[d.worst_severity ?? 'ok'] ?? severityBadge.ok,
                      )}
                    >
                      {d.worst_severity || 'ok'}
                    </span>
                  </div>
                </div>
                <div className="flex items-center justify-between text-[11px] text-text-dim">
                  <span>
                    {d.site_name}
                    {d.ip ? <span className="ml-1.5 font-mono text-text-faint">{d.ip}</span> : null}
                  </span>
                  <span className="font-mono text-text">
                    {formatBitsPerSecond(d.bits_per_second ?? 0)}
                  </span>
                </div>
                <div className="flex items-center justify-between font-mono text-[10px] text-text-faint">
                  <span className="flex items-center gap-3">
                    <Link
                      to={`/devices/${d.id}`}
                      className="font-sans text-[11px] font-medium text-accent-text hover:underline"
                    >
                      Device page →
                    </Link>
                    <Link
                      to={deviceMapHref(d.id)}
                      aria-label={`View ${d.name || `DEV-${d.id}`} on the map`}
                      className="font-sans text-[11px] font-medium text-accent-text hover:underline"
                    >
                      Map
                    </Link>
                  </span>
                  <span>{lastPolledLabel(d.last_polled)}</span>
                </div>
              </div>
            )}
          />
        )}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Live feed */}
        <div className="rounded-xl border border-border bg-bg-card overflow-hidden">
          <div className="space-y-1.5 border-b border-border bg-bg-panel/40 px-3 py-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-text">
                Live feed
                {paused && (
                  <span
                    data-testid="noc-feed-paused"
                    className="ml-2 rounded bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-sig-warn-text"
                  >
                    {manualPause ? 'paused' : 'held while reading'}
                    {heldNew > 0 ? ` · ${heldNew} new` : ''}
                  </span>
                )}
              </h2>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  aria-pressed={manualPause}
                  onClick={() => setManualPause((value) => !value)}
                  className={cn(
                    'rounded border px-2 py-1 text-[10px] font-semibold uppercase',
                    manualPause
                      ? 'border-sig-warn/40 bg-sig-warn/10 text-sig-warn-text'
                      : 'border-border bg-bg-panel text-text-dim hover:text-text',
                  )}
                >
                  {manualPause ? 'Resume' : 'Pause'}
                </button>
                <select
                  value={feedKind}
                  onChange={(e) => setFeedKind(sanitizeFeedKind(e.target.value))}
                  aria-label="Feed kind"
                  className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text"
                >
                  <option value="all">All events</option>
                  <option value="alerts">Alerts</option>
                  <option value="detections">Detections</option>
                </select>
                <select
                  value={feedCount}
                  onChange={(e) => setFeedCount(sanitizeFeedCount(e.target.value))}
                  aria-label="Feed length"
                  className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text"
                >
                  {NOC_FEED_COUNTS.map((n) => (
                    <option key={n} value={n}>
                      Last {n}
                    </option>
                  ))}
                </select>
                <label className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
                  <input
                    type="checkbox"
                    checked={showSilenced}
                    onChange={(e) => setShowSilenced(e.target.checked)}
                    className="h-3.5 w-3.5 rounded accent-accent"
                  />
                  Show silenced
                  {silencedTotal > 0 ? (
                    <span className="font-mono text-[10px] text-text-faint">({silencedTotal})</span>
                  ) : null}
                </label>
              </div>
            </div>
            <p className="text-[10px] text-text-faint">
              Alerts appear as they are raised; detections arrive on the 5-minute detector cycle.
            </p>
          </div>
          {/* The arrival announcement: polite, and at most every 15 seconds. */}
          <div role="status" className="sr-only">
            {announcement}
          </div>
          <div
            className="max-h-[420px] overflow-y-auto"
            onMouseEnter={() => setHoveringFeed(true)}
            onMouseLeave={() => setHoveringFeed(false)}
            onFocus={() => setFocusInFeed(true)}
            onBlur={(event) => {
              if (event.relatedTarget && event.currentTarget.contains(event.relatedTarget as Node)) {
                return;
              }
              setFocusInFeed(false);
            }}
          >
            {(feedEmptyText || silencedHidden) && (
              <p className="p-4 text-center text-xs text-text-faint">
                {feedEmptyText}
                {silencedHidden ? (
                  <>
                    {feedEmptyText ? ' ' : ''}
                    {formatNumber(silencedTotal)} silenced or dismissed detection
                    {silencedTotal === 1 ? '' : 's'} hidden —{' '}
                    <button
                      type="button"
                      onClick={() => setShowSilenced(true)}
                      className="font-medium text-accent-text underline-offset-2 hover:underline"
                    >
                      Show silenced
                    </button>
                  </>
                ) : null}
              </p>
            )}
            {feedItems.map((row) => (
              <FeedRow
                key={feedRowKey(row)}
                row={row}
                generatedAt={feed?.generated_at}
                geo={geo}
                arrived={arrivedKeys.has(feedRowKey(row))}
              />
            ))}
          </div>
        </div>

        {/* Threats last 60s */}
        <div className="rounded-xl border border-border bg-bg-card overflow-hidden">
          <div className="border-b border-border bg-bg-panel/40 px-3 py-2">
            <h2 className="text-sm font-semibold text-text">
              Threats — last {threats?.window_seconds ?? 60}s
            </h2>
            {summary && (
              <div className="mt-1 flex flex-wrap gap-x-3 font-mono text-[10px] text-text-dim">
                <span>{formatCompactNumber(summary.outbound ?? 0)} outbound req</span>
                <span>{formatCompactNumber(summary.inbound ?? 0)} inbound req</span>
                <span>{formatCompactNumber(summary.unclassified ?? 0)} unclassified</span>
                <span>{formatCompactNumber(summary.other ?? 0)} other</span>
                <span>{formatCompactNumber(summary.blocked ?? 0)} blocked</span>
              </div>
            )}
          </div>
          {!threats || (outbound.length === 0 && inbound.length === 0) ? (
            <p className="p-6 text-center text-xs text-text-faint">
              No threat-intel matches in the last minute.
            </p>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 divide-y sm:divide-y-0 sm:divide-x divide-border">
              {(
                [
                  {
                    title: 'Outbound',
                    hint: 'our hosts talking to flagged IPs',
                    entries: outbound,
                    isOutbound: true,
                  },
                  {
                    title: 'Inbound',
                    hint: 'flagged sources reaching us',
                    entries: inbound,
                    isOutbound: false,
                  },
                ] as const
              ).map((column) => (
                <div key={column.title} className="p-2">
                  <div className="px-1 pb-1">
                    <span className="text-[10px] font-semibold uppercase text-text-faint">
                      {column.title}
                    </span>
                    <span className="ml-1.5 text-[10px] text-text-faint">{column.hint}</span>
                  </div>
                  {column.entries.length === 0 ? (
                    <p className="px-1 py-2 text-[11px] text-text-faint">None.</p>
                  ) : (
                    <ul>
                      {column.entries.map((entry) => {
                        const hosts = entry.internal_hosts ?? [];
                        const extraHosts = (entry.internal_count ?? 0) - hosts.length;
                        return (
                          <li key={`${column.title}-${entry.addr}-${entry.service}-${entry.protocol}`}>
                            {/* The row opens the flow samples for the flagged address. */}
                            <Link
                              to={threatFlowsHref(entry.addr, column.isOutbound)}
                              title={`Open the flow samples ${column.isOutbound ? 'to' : 'from'} ${entry.addr}`}
                              className="block rounded px-1 py-1 hover:bg-bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent"
                            >
                              <span className="flex items-center justify-between gap-2">
                                <IpRef
                                  ip={entry.addr}
                                  geo={geo[entry.addr] ?? null}
                                  className="text-[11px] text-text"
                                />
                                <span className="shrink-0 font-mono text-[10px] text-text-faint">
                                  {threatService(entry.service, entry.protocol)}
                                </span>
                              </span>
                              <span className="flex flex-wrap gap-x-2 font-mono text-[10px] text-text-dim">
                                <span title="request records">
                                  {formatCompactNumber(entry.requests ?? 0)} req
                                </span>
                                <span>{formatBytes(entry.bytes ?? 0)}</span>
                                {entry.ip_match ? (
                                  <span
                                    className="text-sig-crit-text"
                                    title="the address itself is on the threat list"
                                  >
                                    IP match
                                  </span>
                                ) : (
                                  <span
                                    className="text-sig-warn-text"
                                    title="only the address's network (ASN) is on the threat list"
                                  >
                                    ASN
                                  </span>
                                )}
                                {entry.inferred && (
                                  <span
                                    className="text-text-faint"
                                    title="direction inferred from a guessed service port"
                                  >
                                    inferred
                                  </span>
                                )}
                                {(entry.blocked ?? 0) > 0 && (
                                  <span
                                    className="text-sig-ok-text"
                                    title="requests the firewall denied"
                                  >
                                    {formatCompactNumber(entry.blocked ?? 0)} blocked
                                  </span>
                                )}
                              </span>
                              <span className="block truncate font-mono text-[10px] text-text-faint">
                                {column.isOutbound ? 'from ' : 'to '}
                                {hosts.length > 0 ? hosts.join(', ') : '—'}
                                {extraHosts > 0 ? ` +${extraHosts}` : ''}
                              </span>
                            </Link>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <SiteDrilldown site={drillSite} onClose={() => setDrillSite(null)} />
    </div>
  );
}

function SiteDrilldown({ site, onClose }: { site: NocSite | null; onClose: () => void }) {
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['noc-site-drilldown', site?.site_id],
    queryFn: () =>
      apiFetch<NocSnapshot>(`/admin/api/noc/snapshot?site_id=${site?.site_id}`),
    enabled: site?.site_id != null,
    refetchInterval: 30_000,
  });
  const filtered = data?.sites?.[0];

  const siteDeviceColumns: ColumnDef<NocDeviceRow, any>[] = useMemo(
    () => [
      {
        accessorKey: 'name',
        header: 'Device',
        cell: ({ row }) => (
          <div>
            <Link
              to={`/devices/${row.original.id}`}
              className="font-semibold text-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
            >
              {row.original.name}
            </Link>
            {row.original.ip && (
              <div className="font-mono text-[10px] text-text-faint">{row.original.ip}</div>
            )}
          </div>
        ),
      },
      {
        accessorKey: 'status',
        header: 'Status',
        cell: ({ row }) => (
          <span
            className={
              nocDeviceOnline(row.original.status)
                ? 'rounded bg-sig-ok/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-ok-text'
                : 'rounded bg-sig-crit/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-crit-text'
            }
          >
            {row.original.status || 'unknown'}
          </span>
        ),
      },
      {
        accessorKey: 'worst_severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span
            className={
              row.original.worst_severity === 'critical'
                ? 'rounded bg-sig-crit/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-crit-text'
                : row.original.worst_severity === 'warning'
                  ? 'rounded bg-sig-warn/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-warn-text'
                  : 'rounded bg-sig-ok/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-ok-text'
            }
          >
            {row.original.worst_severity || 'ok'}
          </span>
        ),
      },
      {
        accessorKey: 'bits_per_second',
        header: 'Throughput',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-dim text-right block">
            {formatBitsPerSecond(row.original.bits_per_second ?? 0)}
          </span>
        ),
      },
    ],
    [],
  );

  return (
    <SlideOverDrawer
      open={Boolean(site)}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={`Site drill-down — ${site?.site_name ?? ''}`}
      subtitle="Filtered snapshot, refreshed every 30 seconds"
      size="lg"
    >
      {isLoading ? (
        <p className="p-6 text-center text-xs text-text-dim">Loading site snapshot…</p>
      ) : isError ? (
        <p className="p-6 text-center text-xs text-sig-crit-text" role="alert">
          Could not load this site's snapshot.{' '}
          <button
            type="button"
            onClick={() => void refetch()}
            className="rounded border border-sig-crit/40 bg-bg-panel px-2 py-0.5 font-semibold"
          >
            Retry
          </button>
        </p>
      ) : !filtered ? (
        <p className="p-6 text-center text-xs text-text-faint">
          No snapshot data for this site.
        </p>
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-2">
            {(
              [
                ['Throughput', formatBitsPerSecond(filtered.bits_per_second ?? 0)],
                [
                  'Devices',
                  `${filtered.devices_online ?? 0} up · ${filtered.devices_offline ?? 0} down`,
                ],
                [
                  'Alerts',
                  `${filtered.alerts_critical ?? 0} crit · ${filtered.alerts_warning ?? 0} warn`,
                ],
                ['Threat flows', formatCompactNumber(filtered.threat_flows ?? 0)],
              ] as const
            ).map(([label, value]) => (
              <div key={label} className="rounded-lg border border-border bg-bg-panel p-2.5">
                <div className="text-[10px] uppercase text-text-faint">{label}</div>
                <div className="mt-0.5 font-mono text-sm font-bold text-text">{value}</div>
              </div>
            ))}
          </div>

          {filtered.probe_offline && (
            <div className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-[11px] text-sig-crit-text">
              The site probe is offline — device status may be stale.
            </div>
          )}

          <ResponsiveDataView
            data={filtered.devices ?? []}
            columns={siteDeviceColumns}
            getRowId={(device) => String(device.id)}
            emptyTitle="No devices in this site."
            emptyDescription="This site has no assigned devices reporting."
            renderMobileCard={(device) => (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <Link
                      to={`/devices/${device.id}`}
                      className="font-semibold text-xs text-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                    >
                      {device.name}
                    </Link>
                    {device.ip && (
                      <div className="font-mono text-[10px] text-text-faint">{device.ip}</div>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span
                      className={
                        nocDeviceOnline(device.status)
                          ? 'rounded bg-sig-ok/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-ok-text'
                          : 'rounded bg-sig-crit/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-crit-text'
                      }
                    >
                      {device.status || 'unknown'}
                    </span>
                    <span
                      className={
                        device.worst_severity === 'critical'
                          ? 'rounded bg-sig-crit/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-crit-text'
                          : device.worst_severity === 'warning'
                            ? 'rounded bg-sig-warn/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-warn-text'
                            : 'rounded bg-sig-ok/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-ok-text'
                      }
                    >
                      {device.worst_severity || 'ok'}
                    </span>
                  </div>
                </div>
                <div className="text-right font-mono text-[11px] text-text-dim">
                  {formatBitsPerSecond(device.bits_per_second ?? 0)}
                </div>
              </div>
            )}
          />
        </div>
      )}
    </SlideOverDrawer>
  );
}
