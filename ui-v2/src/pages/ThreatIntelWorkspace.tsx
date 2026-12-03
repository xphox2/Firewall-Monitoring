import { useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import { keepPreviousData, useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatDate, formatRelativeTime } from '@/lib/utils';
import { Flag } from '@/components/ui/flag';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { useToast } from '@/components/ui/toast';
import { ColumnDef } from '@tanstack/react-table';
import {
  EMPTY_INDICATOR_FILTERS,
  buildIndicatorQuery,
  feedState,
  lookupVerdict,
  type FeedStatusRow,
  type IndicatorFilters,
  type ThreatLookup,
} from '@/lib/threat-intel';
import { Select } from '@/components/ui/input';
import {
  FilterBar,
  FilterButton,
  FilterInput,
  FilterSearch,
  FilterSelect,
} from '@/components/ui/filter-bar';
import { Button } from '@/components/ui/button';
import { useRouteGate } from '@/lib/role-gate';
import { useFilterLoad } from '@/lib/use-filter-load';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';

type ThreatTab = 'lookup' | 'feeds' | 'storm';

interface FeedsResponse {
  feeds_enabled?: boolean;
  interval?: string;
  ttl_days?: number;
  loaded_count?: number;
  status?: FeedStatusRow[];
  by_source?: Array<{ source: string; count: number }>;
}

interface Indicator {
  id: number;
  cidr: string;
  category?: string;
  source?: string;
  severity?: string;
  first_seen?: string;
  last_seen?: string;
  expires_at?: string | null;
}

const PAGE_SIZE = 50;

/** The categories a manual indicator can carry (the first is the default). */
const INDICATOR_CATEGORIES = [
  'malware',
  'c2',
  'scanner',
  'botnet',
  'asn-reputation',
  'other',
] as const;

function expiryLabel(value: string): string {
  const ms = new Date(value).getTime() - Date.now();
  if (!Number.isFinite(ms)) return '—';
  if (ms < 0) return 'expired';
  const days = Math.round(ms / 86_400_000);
  if (Math.abs(ms) < 86_400_000) return 'today';
  return `in ${days}d`;
}

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-sig-crit/15 text-sig-crit-text',
  warning: 'bg-sig-warn/15 text-sig-warn-text',
  info: 'bg-accent/15 text-accent-text',
};

const FEED_TONE: Record<string, string> = {
  ok: 'bg-sig-ok/15 text-sig-ok-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  muted: 'bg-bg-panel text-text-faint',
};

export function ThreatIntelWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab = (searchParams.get('tab') as ThreatTab) || 'lookup';

  const setTab = (tab: ThreatTab) => {
    setSearchParams({ tab }, { replace: true });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
            <ShieldAlert className="h-3.5 w-3.5" />
            Security & Alerts / Threat Intelligence
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            Reputation Lookup, Threat Feeds & Custom Indicators
          </h1>
        </div>

        <div className="flex items-center gap-1 rounded-lg border border-border bg-bg-panel p-1">
          {(
            [
              { id: 'lookup', label: 'IP / ASN Lookup' },
              { id: 'feeds', label: 'Feeds & Indicators' },
              { id: 'storm', label: 'Storm Tuning' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={cn(
                'rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
                activeTab === t.id
                  ? 'bg-bg-card text-text shadow-xs border border-border'
                  : 'text-text-dim hover:text-text',
              )}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {activeTab === 'lookup' && <LookupTab />}
      {activeTab === 'feeds' && <FeedsTab />}
      {activeTab === 'storm' && <StormTab />}
    </div>
  );
}

function LookupTab() {
  // A link from another page (`?q=<address>`, the legacy key) arrives with
  // the address filled in and looked up.
  const [searchParams] = useSearchParams();
  const linkedQuery = (searchParams.get('q') ?? '').trim().slice(0, 100);
  const [query, setQuery] = useState(linkedQuery);
  const [result, setResult] = useState<ThreatLookup | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  const run = async (text: string = query) => {
    if (loading) return;
    const q = text.trim();
    if (!q) return;
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<ThreatLookup>(
        `/admin/api/threat-intel/lookup?q=${encodeURIComponent(q)}`,
        { signal: controller.signal },
      );
      setResult(res);
    } catch (err) {
      // A cancelled lookup is not an error. A failed one keeps the previous
      // result on screen and says why beside the box.
      if (!controller.signal.aborted) {
        setError(err instanceof Error && err.message ? err.message : 'Lookup failed');
      }
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
      setLoading(false);
    }
  };

  const cancel = () => abortRef.current?.abort();

  useEffect(() => {
    if (linkedQuery) void run(linkedQuery);
    return () => abortRef.current?.abort();
    // Only when the linked address changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [linkedQuery]);

  const verdict = result ? lookupVerdict(result) : null;
  const scopes = result?.threats ?? (result?.threat ? [result.threat] : []);

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-border bg-bg-card p-4 space-y-3">
        <div className="flex flex-col sm:flex-row gap-2">
          <div className="relative flex-1">
            <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-faint" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void run();
                if (e.key === 'Escape' && loading) cancel();
              }}
              aria-label="Address or AS number to look up"
              placeholder="IPv4, IPv6 or AS number (e.g. 203.0.113.9, AS64500)"
              className="w-full rounded-md border border-border bg-bg-panel py-2 pl-8 pr-3 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
            />
          </div>
          <button
            type="button"
            onClick={() => void run()}
            disabled={!query.trim() || loading}
            className="rounded-md bg-accent px-4 py-2 text-xs font-semibold text-on-accent hover:opacity-90 disabled:opacity-50"
          >
            {loading ? 'Checking…' : 'Look up'}
          </button>
          {loading && (
            <button
              type="button"
              onClick={cancel}
              className="rounded-md border border-border bg-bg-panel px-3 py-2 text-xs font-medium text-text-dim hover:text-text"
            >
              Cancel
            </button>
          )}
        </div>

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              {error}
              {result ? ' The result below is from the previous lookup.' : ''}
            </span>
          </div>
        )}

        {verdict && (
          <div
            className={cn(
              'rounded-lg border px-3.5 py-3',
              verdict.tone === 'crit' && 'border-sig-crit/40 bg-sig-crit/10',
              verdict.tone === 'warn' && 'border-sig-warn/40 bg-sig-warn/10',
              verdict.tone === 'ok' && 'border-sig-ok/40 bg-sig-ok/10',
            )}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {verdict.tone === 'crit' ? (
                  <ShieldAlert className="h-5 w-5 text-sig-crit-text" />
                ) : verdict.tone === 'ok' ? (
                  <ShieldCheck className="h-5 w-5 text-sig-ok-text" />
                ) : (
                  <AlertTriangle className="h-5 w-5 text-sig-warn-text" />
                )}
                <span className="font-display text-base font-bold text-text">{verdict.label}</span>
              </div>
              <span className="font-mono text-xs text-text-dim">{result?.query}</span>
            </div>
            <p className="mt-1 text-xs text-text-dim">{verdict.detail}</p>

            {result?.kind === 'ip' && (
              <div className="mt-3 grid grid-cols-2 md:grid-cols-4 gap-2">
                <div className="rounded-lg border border-border bg-bg-panel p-2.5">
                  <div className="text-[10px] uppercase text-text-faint">Country</div>
                  <div className="mt-0.5 flex items-center gap-1.5 font-mono text-xs text-text">
                    {result.country ? (
                      <>
                        <Flag code={result.country} />
                        {result.country}
                      </>
                    ) : (
                      '—'
                    )}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-bg-panel p-2.5">
                  <div className="text-[10px] uppercase text-text-faint">ASN</div>
                  <div className="mt-0.5 font-mono text-xs text-text">
                    {result.asn ? `AS${result.asn}` : '—'}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-bg-panel p-2.5 md:col-span-2">
                  <div className="text-[10px] uppercase text-text-faint">Organisation / prefix</div>
                  <div className="mt-0.5 font-mono text-xs text-text">
                    {result.asn_org || '—'}
                    {result.asn_prefix ? ` · ${result.asn_prefix}` : ''}
                  </div>
                </div>
              </div>
            )}

            {result?.kind === 'asn' && (
              <div className="mt-3 font-mono text-xs text-text-dim">
                AS{result.asn} — reputation matching only (no geolocation for a bare ASN).
              </div>
            )}

            {scopes.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-1.5">
                {scopes.map((scope, idx) => (
                  <span
                    key={`${scope.scope}-${idx}`}
                    className={cn(
                      'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                      SEVERITY_STYLE[scope.severity ?? 'info'] ?? SEVERITY_STYLE['info'],
                    )}
                  >
                    {scope.scope}: {scope.category || 'known-bad'}
                    {scope.severity ? ` (${scope.severity})` : ''}
                  </span>
                ))}
              </div>
            )}

            {result?.geo_enabled === false && result.kind === 'ip' && (
              <p className="mt-2 text-[11px] text-text-faint">
                GeoIP enrichment is disabled on the server (GEOIP_ENABLED), so country/ASN fields
                may be empty.
              </p>
            )}

            <div className="mt-3 flex items-center gap-2 text-[11px] text-text-faint">
              <Globe className="h-3 w-3" />
              Reputation comes from the enabled feeds plus custom operator indicators.
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function FeedsTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  // Feed control (a disable purges indicators; the master switch) is admin-only.
  const feedGate = useRouteGate('PATCH', '/admin/api/threat-intel/feeds/:source');
  const masterGate = useRouteGate('PATCH', '/admin/api/threat-intel/global');

  const {
    data: feeds,
    isLoading,
    isError: feedsError,
    error: feedsErrorObj,
  } = useQuery({
    queryKey: ['threat-feeds'],
    queryFn: () => apiFetch<FeedsResponse>('/admin/api/threat-intel/feeds'),
    refetchInterval: 30_000,
  });

  const [masterConfirmOpen, setMasterConfirmOpen] = useState(false);
  const [feedToggleTarget, setFeedToggleTarget] = useState<FeedStatusRow | null>(null);

  const feedsEnabled = feeds?.feeds_enabled !== false;
  const status = feeds?.status ?? [];

  const masterMutation = useMutation({
    mutationFn: async (enabled: boolean) =>
      apiFetch('/admin/api/threat-intel/global', { method: 'PATCH', body: { enabled } }),
    onSuccess: (_data, enabled) => {
      toast({
        title: enabled ? 'Threat feeds enabled' : 'Threat feeds disabled',
        description: enabled
          ? 'Matching resumed; indicators are still loaded.'
          : 'Matching stopped; stored indicators are retained for re-enable.',
        variant: 'info',
      });
      setMasterConfirmOpen(false);
      queryClient.invalidateQueries({ queryKey: ['threat-feeds'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not change feed state', description: err.message, variant: 'error' }),
  });

  const feedToggleMutation = useMutation({
    mutationFn: async ({ source, enabled }: { source: string; enabled: boolean }) =>
      apiFetch(`/admin/api/threat-intel/feeds/${encodeURIComponent(source)}`, {
        method: 'PATCH',
        body: { enabled },
      }),
    onSuccess: (_data, vars) => {
      toast({
        title: vars.enabled ? 'Feed enabled' : 'Feed disabled',
        description: vars.enabled ? 'It will sync on the next poll.' : 'Its indicators were purged.',
        variant: 'info',
      });
      setFeedToggleTarget(null);
      queryClient.invalidateQueries({ queryKey: ['threat-feeds'] });
      queryClient.invalidateQueries({ queryKey: ['threat-indicators'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not change feed state', description: err.message, variant: 'error' }),
  });

  const columns = useMemo<ColumnDef<FeedStatusRow, unknown>[]>(
    () => [
      {
        accessorKey: 'source',
        header: 'Source',
        cell: ({ row }) => (
          <div>
            <div className="font-mono text-xs font-semibold text-text">{row.original.source}</div>
            <div className="text-[10px] text-text-faint">
              {row.original.kind || 'ip'} · {row.original.category || 'mixed'}
            </div>
          </div>
        ),
      },
      {
        accessorKey: 'entry_count',
        header: 'Entries',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-accent">{row.original.entry_count ?? 0}</span>
        ),
      },
      {
        accessorKey: 'last_sync_at',
        header: 'Last sync',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-dim">
            {row.original.last_sync_at ? formatRelativeTime(row.original.last_sync_at) : 'Never'}
          </span>
        ),
      },
      {
        id: 'status',
        header: 'Status',
        cell: ({ row }) => {
          const state = feedState(row.original);
          return (
            <span
              className={cn(
                'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                FEED_TONE[state.tone],
              )}
              title={state.detail}
            >
              {state.label}
            </span>
          );
        },
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => {
          const enabled = row.original.enabled !== false;
          return (
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => {
                  if (enabled) setFeedToggleTarget(row.original);
                  else feedToggleMutation.mutate({ source: row.original.source, enabled: true });
                }}
                disabled={!feedGate.allowed}
                title={feedGate.reason}
                className={cn(
                  'rounded border px-2 py-1 text-[10px] font-semibold uppercase disabled:cursor-not-allowed disabled:opacity-50',
                  enabled
                    ? 'border-sig-crit/30 bg-sig-crit/10 text-sig-crit-text'
                    : 'border-sig-ok/30 bg-sig-ok/10 text-sig-ok-text',
                )}
              >
                {enabled ? 'Disable' : 'Enable'}
              </button>
            </div>
          );
        },
      },
    ],
    [feedToggleMutation, feedGate.allowed, feedGate.reason],
  );

  return (
    <div className="space-y-4">
      {feedsError && (
        <div className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text" role="alert">
          Could not load threat feeds: {feedsErrorObj instanceof Error ? feedsErrorObj.message : 'request failed'}
        </div>
      )}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        <div className="rounded-lg border border-border bg-bg-card p-3">
          <div className="text-[10px] uppercase text-text-faint">Indicators loaded</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-text">
            {feeds?.loaded_count ?? 0}
          </div>
        </div>
        <div className="rounded-lg border border-border bg-bg-card p-3">
          <div className="text-[10px] uppercase text-text-faint">Feeds</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-text">{status.length}</div>
        </div>
        <div className="rounded-lg border border-border bg-bg-card p-3">
          <div className="text-[10px] uppercase text-text-faint">Sync interval</div>
          <div className="mt-0.5 font-mono text-sm text-text">{feeds?.interval || '—'}</div>
        </div>
        <div className="rounded-lg border border-border bg-bg-card p-3">
          <div className="text-[10px] uppercase text-text-faint">Indicator TTL</div>
          <div className="mt-0.5 font-mono text-sm text-text">
            {feeds?.ttl_days ? `${feeds.ttl_days} days` : '—'}
          </div>
        </div>
      </div>

      <div
        className={cn(
          'flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5',
          feedsEnabled ? 'border-sig-ok/40 bg-sig-ok/10' : 'border-sig-warn/40 bg-sig-warn/10',
        )}
      >
        <div className="flex items-center gap-2 text-xs">
          {feedsEnabled ? (
            <CheckCircle2 className="h-4 w-4 text-sig-ok-text" />
          ) : (
            <AlertTriangle className="h-4 w-4 text-sig-warn-text" />
          )}
          <span className="font-semibold text-text">
            {feedsEnabled ? 'Threat matching is ON' : 'Threat matching is OFF'}
          </span>
          <span className="text-text-dim">
            {feedsEnabled
              ? 'Flows are matched against every enabled source.'
              : 'Stored indicators are retained; matching resumes instantly.'}
          </span>
        </div>
        <button
          type="button"
          onClick={() => {
            if (feedsEnabled) setMasterConfirmOpen(true);
            else masterMutation.mutate(true);
          }}
          disabled={masterMutation.isPending || !masterGate.allowed}
          title={masterGate.reason}
          className={cn(
            'rounded-md px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50',
            feedsEnabled ? 'bg-sig-crit' : 'bg-sig-ok',
          )}
        >
          {feedsEnabled ? 'Disable all feeds' : 'Enable feeds'}
        </button>
      </div>

      <ResponsiveDataView
        data={status}
        columns={columns}
        isLoading={isLoading}
        emptyTitle="No threat feeds registered."
        emptyDescription={`The poller fetches the feeds about a minute after it starts, then every ${
          feeds?.interval || 'refresh interval'
        }.`}
        renderMobileCard={(f) => (
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs font-semibold text-text">{f.source}</span>
              <span className="font-mono text-[10px] text-accent">{f.entry_count ?? 0}</span>
            </div>
            <div className="text-[11px] text-text-dim">
              {f.last_sync_at ? formatRelativeTime(f.last_sync_at) : 'Never synced'}
            </div>
          </div>
        )}
      />

      <IndicatorsSection />

      <p className="text-[11px] text-text-faint">
        Threat data from Spamhaus, abuse.ch, blocklist.de, CINS, Emerging Threats and the Tor
        Project — fetched per deployment.
      </p>

      <ConfirmDialog
        open={masterConfirmOpen}
        onOpenChange={setMasterConfirmOpen}
        title="Disable all threat feeds?"
        description="Matching stops immediately. Stored indicators are retained and matching resumes instantly when re-enabled."
        confirmLabel="Disable matching"
        destructive
        pending={masterMutation.isPending}
        onConfirm={() => masterMutation.mutate(false)}
      />

      <ConfirmDialog
        open={!!feedToggleTarget}
        onOpenChange={(open) => {
          if (!open) setFeedToggleTarget(null);
        }}
        title={`Disable feed ${feedToggleTarget?.source ?? ''}?`}
        description="Its stored indicators are purged immediately; matching for this source stops until it is re-enabled and re-synced."
        confirmLabel="Disable feed"
        destructive
        pending={feedToggleMutation.isPending}
        onConfirm={() =>
          feedToggleTarget &&
          feedToggleMutation.mutate({ source: feedToggleTarget.source, enabled: false })
        }
      />
    </div>
  );
}

function IndicatorsSection() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const addGate = useRouteGate('POST', '/admin/api/flows/threat-intel');
  const deleteGate = useRouteGate('DELETE', '/admin/api/flows/threat-intel/:id');
  const [filters, setFilters] = useState<IndicatorFilters>(EMPTY_INDICATOR_FILTERS);
  const [page, setPage] = useState(0);
  const [cidr, setCidr] = useState('');
  const [category, setCategory] = useState<string>(INDICATOR_CATEGORIES[0]);
  const [source, setSource] = useState('manual');
  const [severity, setSeverity] = useState('warning');
  const [expires, setExpires] = useState('');
  const [indicatorToDelete, setIndicatorToDelete] = useState<Indicator | null>(null);

  const offset = page * PAGE_SIZE;
  const searchKey = ['threat-indicators', filters, page] as const;
  const searchQuery = useQuery({
    queryKey: searchKey,
    // The signal goes to the request, so Cancel (and a superseded search)
    // really aborts it rather than only discarding its answer.
    queryFn: ({ signal }) =>
      apiFetch<{ entries?: Indicator[]; total?: number }>(
        `/admin/api/threat-intel/search?${buildIndicatorQuery(filters, offset, PAGE_SIZE)}`,
        { signal },
      ),
    // A new search keeps the previous results under the overlay (Cancel).
    placeholderData: keepPreviousData,
  });
  const { isLoading, error: searchErrorObj, refetch: refetchSearch } = searchQuery;
  // Cancel and a failed search put the controls back to the search whose
  // results are on screen, and say so with Retry (V1's indicator search).
  const searchLoad = useFilterLoad({
    query: searchQuery,
    queryKey: searchKey,
    filters: { filters, page },
    restore: (f) => {
      setFilters(f.filters);
      setPage(f.page);
    },
    what: 'indicators',
    label: 'Searching indicators…',
    // The search box applies on every keystroke: a failure must not wipe it.
    restoreOnError: false,
  });
  const search = searchLoad.data;
  const searchError = searchLoad.showError;
  const searchHostRef = useRef<HTMLDivElement | null>(null);
  const entries = search?.entries ?? [];
  const total = search?.total ?? 0;

  const addMutation = useMutation({
    mutationFn: async () =>
      apiFetch('/admin/api/flows/threat-intel', {
        method: 'POST',
        body: {
          cidr: cidr.trim(),
          category,
          // (cidr, source) is the indicator's key, so the same address can
          // be kept under two sources.
          source: source.trim() || 'manual',
          severity,
          // Local midnight: the date picker speaks the operator's timezone.
          expires_at: expires ? new Date(`${expires}T00:00:00`).toISOString() : null,
        },
      }),
    onSuccess: () => {
      toast({ title: 'Custom indicator added', variant: 'success' });
      setCidr('');
      setExpires('');
      queryClient.invalidateQueries({ queryKey: ['threat-indicators'] });
      queryClient.invalidateQueries({ queryKey: ['threat-feeds'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not add indicator', description: err.message, variant: 'error' }),
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: number) =>
      apiFetch(`/admin/api/flows/threat-intel/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast({ title: 'Indicator removed', variant: 'info' });
      queryClient.invalidateQueries({ queryKey: ['threat-indicators'] });
      queryClient.invalidateQueries({ queryKey: ['threat-feeds'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Delete failed', description: err.message, variant: 'error' }),
  });

  const columns = useMemo<ColumnDef<Indicator, unknown>[]>(
    () => [
      {
        accessorKey: 'cidr',
        header: 'Indicator',
        cell: ({ row }) => (
          <span className="font-mono text-xs font-semibold text-text">{row.original.cidr}</span>
        ),
      },
      {
        accessorKey: 'category',
        header: 'Category',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-dim">{row.original.category || '—'}</span>
        ),
      },
      {
        accessorKey: 'source',
        header: 'Source',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-faint">{row.original.source || '—'}</span>
        ),
      },
      {
        accessorKey: 'severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
              SEVERITY_STYLE[row.original.severity ?? 'info'] ?? SEVERITY_STYLE['info'],
            )}
          >
            {row.original.severity || 'info'}
          </span>
        ),
      },
      {
        id: 'expires',
        header: 'Expires',
        cell: ({ row }) => (
          <span
            className="whitespace-nowrap font-mono text-[11px] text-text-dim"
            title={row.original.expires_at ? expiryLabel(row.original.expires_at) : undefined}
          >
            {row.original.expires_at ? formatDate(row.original.expires_at) : 'never'}
            {row.original.expires_at && expiryLabel(row.original.expires_at) === 'expired' ? (
              <span className="ml-1 text-sig-warn-text">expired</span>
            ) : null}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex justify-end">
            <Button  variant="danger-icon"
              type="button"
              aria-label={`Delete ${row.original.cidr}`}
              onClick={() => setIndicatorToDelete(row.original)}
              disabled={!deleteGate.allowed}
              title={deleteGate.reason}
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        ),
      },
    ],
    [deleteMutation, deleteGate.allowed, deleteGate.reason],
  );

  return (
    <div className="space-y-3">
      <div className="rounded-xl border border-border bg-bg-card p-3.5 space-y-3">
        <h2 className="text-sm font-semibold text-text">Add custom operator indicator</h2>
        <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
          <input
            type="text"
            value={cidr}
            onChange={(e) => setCidr(e.target.value)}
            placeholder="IP, CIDR or AS number (AS64496)"
            aria-label="Indicator: IP, CIDR or AS number"
            className="rounded-md border border-border bg-bg-panel px-3 py-1.5 font-mono text-xs text-text"
          />
          <Select
            className="rounded-md px-3 py-1.5"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            aria-label="Indicator category"
          >
            {INDICATOR_CATEGORIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </Select>
          <input
            type="text"
            value={source}
            maxLength={64}
            onChange={(e) => setSource(e.target.value)}
            placeholder="manual"
            aria-label="Indicator source tag"
            className="rounded-md border border-border bg-bg-panel px-3 py-1.5 font-mono text-xs text-text"
          />
          <Select  className="rounded-md px-3 py-1.5"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            aria-label="Indicator severity"
            
          >
            <option value="warning">Warning</option>
            <option value="critical">Critical</option>
            <option value="info">Info</option>
          </Select>
          <input
            type="date"
            value={expires}
            onChange={(e) => setExpires(e.target.value)}
            aria-label="Expiry date (optional)"
            className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text"
          />
        </div>
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] text-text-faint">
            The source tag defaults to <span className="font-mono">manual</span>. Expiry is
            optional.
          </span>
          <button
            type="button"
            disabled={!cidr.trim() || addMutation.isPending || !addGate.allowed}
            title={addGate.reason}
            onClick={() => addMutation.mutate()}
            className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            Add indicator
          </button>
        </div>
      </div>

      <FilterBar testId="threat-intel-filter-bar">
        <FilterSearch
          type="search"
          value={filters.q}
          onChange={(next) => {
            setFilters((f) => ({ ...f, q: next }));
            setPage(0);
          }}
          placeholder="Search indicator…"
          ariaLabel="Search indicators"
          mono
        />
        <FilterInput
          type="text"
          mono
          value={filters.source}
          onChange={(e) => {
            setFilters((f) => ({ ...f, source: e.target.value }));
            setPage(0);
          }}
          placeholder="source"
          aria-label="Filter by source"
          className="w-28"
        />
        <FilterInput
          type="text"
          mono
          value={filters.category}
          onChange={(e) => {
            setFilters((f) => ({ ...f, category: e.target.value }));
            setPage(0);
          }}
          placeholder="category"
          aria-label="Filter by category"
          className="w-28"
        />
        <FilterSelect
          value={filters.severity}
          onChange={(e) => {
            setFilters((f) => ({ ...f, severity: e.target.value }));
            setPage(0);
          }}
          aria-label="Filter by severity"
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="warning">Warning</option>
          <option value="info">Info</option>
        </FilterSelect>
        <label className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
          <input
            type="checkbox"
            checked={filters.activeOnly}
            onChange={(e) => {
              setFilters((f) => ({ ...f, activeOnly: e.target.checked }));
              setPage(0);
            }}
          />
          Active only
        </label>
        <FilterButton
          onClick={() => {
            setFilters(EMPTY_INDICATOR_FILTERS);
            setPage(0);
          }}
          className="ml-auto"
        >
          Clear
        </FilterButton>
      </FilterBar>

      <LoadNotice notice={searchLoad.notice} />

      <div className="fwmon-load-host" ref={searchHostRef}>
        <ResponsiveDataView
          data={entries}
          columns={columns}
          isLoading={isLoading}
          // A failed search must not read as "no indicators match".
          isError={searchError}
          error={searchErrorObj}
          onRetry={() => void refetchSearch()}
          emptyTitle="No indicators match."
          emptyDescription="Adjust the filters or add a custom indicator."
          renderMobileCard={(ind) => (
            <div className="flex items-center justify-between">
              <div>
                <div className="font-mono text-xs font-semibold text-text">{ind.cidr}</div>
                <div className="text-[10px] text-text-dim">
                  {ind.category || 'uncategorized'} · {ind.source || 'manual'}
                </div>
              </div>
              <span
                className={cn(
                  'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                  SEVERITY_STYLE[ind.severity ?? 'info'] ?? SEVERITY_STYLE['info'],
                )}
              >
                {ind.severity || 'info'}
              </span>
            </div>
          )}
        />
        <LoadingOverlay {...searchLoad.overlay} hostRef={searchHostRef} />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] text-text-dim">
          {entries.length === 0
            ? `0 of ${total}`
            : `${offset + 1}–${offset + entries.length} of ${total}`}
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={page === 0}
            onClick={() => setPage((p) => Math.max(0, p - 1))}
            className="rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text disabled:opacity-40"
          >
            Prev
          </button>
          <button
            type="button"
            disabled={offset + entries.length >= total}
            onClick={() => setPage((p) => p + 1)}
            className="rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text disabled:opacity-40"
          >
            Next
          </button>
        </div>
      </div>

      <ConfirmDialog
        open={!!indicatorToDelete}
        onOpenChange={(open) => {
          if (!open) setIndicatorToDelete(null);
        }}
        title={`Delete indicator ${indicatorToDelete?.cidr ?? ''}?`}
        description="A manual indicator cannot be recovered; a feed-sourced one returns on the next sync."
        confirmLabel="Delete indicator"
        destructive
        pending={deleteMutation.isPending}
        onConfirm={() => {
          if (!indicatorToDelete) return;
          deleteMutation.mutate(indicatorToDelete.id, {
            onSuccess: () => setIndicatorToDelete(null),
          });
        }}
      />
    </div>
  );
}

function StormTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const saveGate = useRouteGate('PATCH', '/admin/api/threat-intel/storm-tuning');
  const { data, isError, error, isLoading } = useQuery({
    queryKey: ['storm-tuning'],
    queryFn: () => apiFetch<{ storm_sources?: number }>('/admin/api/threat-intel/storm-tuning'),
  });
  const [value, setValue] = useState<string | null>(null);
  // While the threshold is loading the field is EMPTY, not 25: a prefilled
  // number reads as the server's value, and saving it would overwrite the
  // real threshold with a guess.
  const current = value ?? (isLoading ? '' : String(data?.storm_sources ?? 25));
  // A whole number from 0 up: the server clamps a negative to 0, which
  // would silently turn the digest OFF for somebody who typed -1.
  const valid = /^\d{1,6}$/.test(current.trim()) && Number(current) <= 100000;
  const disables = valid && Number(current) === 0;

  const save = useMutation({
    mutationFn: async () =>
      apiFetch<{ storm_sources?: number }>('/admin/api/threat-intel/storm-tuning', {
        method: 'PATCH',
        body: { storm_sources: Number(current.trim()) },
      }),
    onSuccess: (res) => {
      // The server echoes the value it stored.
      const stored = res?.storm_sources;
      toast(
        stored === 0
          ? { title: 'Storm digest disabled globally', variant: 'info' }
          : {
              title:
                stored != null
                  ? `Storm threshold saved: ${stored} sources`
                  : 'Storm threshold saved',
              variant: 'success',
            },
      );
      setValue(null);
      queryClient.invalidateQueries({ queryKey: ['storm-tuning'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Save failed', description: err.message, variant: 'error' }),
  });

  return (
    <div className="max-w-xl rounded-xl border border-border bg-bg-card p-5 space-y-3">
      {isError && (
        <div className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text" role="alert">
          Could not load the storm threshold: {error instanceof Error ? error.message : 'request failed'}
        </div>
      )}
      <h2 className="text-sm font-semibold text-text">Security storm digest threshold</h2>
      <p className="text-xs text-text-dim">
        When more distinct attacking sources than this cross the detector in a window, alerts are
        coalesced into one digest instead of one alert per source. <span className="font-mono">0</span>{' '}
        disables the digest.
      </p>
      <label className="block">
        <span className="mb-1 block text-xs font-medium text-text-dim">Distinct sources</span>
        <input
          type="number"
          min={0}
          max={100000}
          value={current}
          disabled={isLoading}
          onChange={(e) => setValue(e.target.value)}
          className="w-40 rounded-md border border-border bg-bg-panel px-3 py-2 font-mono text-xs text-text disabled:opacity-60"
        />
        {isLoading ? (
          <span className="mt-1 block text-[11px] text-text-faint">Loading the current threshold…</span>
        ) : null}
        {!isLoading && !valid ? (
          <span className="mt-1 block text-[11px] text-sig-crit-text" role="alert">
            Enter a whole number from 0 to 100000 (0 disables the digest).
          </span>
        ) : null}
        {disables && value !== null ? (
          <span className="mt-1 block text-[11px] text-sig-warn-text">
            0 turns the storm digest off for every site.
          </span>
        ) : null}
      </label>
      <Button
        type="button"
        disabled={save.isPending || value === null || !valid || isLoading || !saveGate.allowed}
        title={saveGate.reason}
        onClick={() => save.mutate()}
      >
        {save.isPending ? 'Saving…' : 'Save threshold'}
      </Button>
    </div>
  );
}
