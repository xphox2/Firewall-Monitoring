import { useEffect, useState, useMemo } from 'react';
import { useSearchParams } from 'react-router';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Radio,
  MapPin,
  Plus,
  Check,
  X,
  Key,
  PowerOff,
  RotateCcw,
  ShieldAlert,
  Trash2,
  Edit3,
  Terminal,
  ListChecks,
} from 'lucide-react';
import { apiFetch, hasMinRole, type MeResponse } from '@/lib/api';
import { cn, formatNumber, formatRelativeTime } from '@/lib/utils';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { useToast } from '@/components/ui/toast';
import { AlertConfigDrawer } from '@/components/devices/alert-config-drawer';
import { ColumnDef } from '@tanstack/react-table';
import { Input, Select, Textarea } from '@/components/ui/input';
import { Field } from '@/components/ui/field';
import { ProbeDeployDrawer } from '@/components/collectors/probe-deploy-drawer';
import { ProbeEditDrawer } from '@/components/collectors/probe-edit-drawer';
import { ProbeCommandsDrawer } from '@/components/collectors/probe-commands-drawer';
import { useLeaveGuard } from '@/lib/leave-guard';
import {
  SITE_COUNTRY_GROUPS,
  SITE_REGION_GROUPS,
  SITE_TIMEZONE_GROUPS,
  unlistedSiteChoice,
  type SiteChoiceGroup,
} from '@/lib/site-options';
import { isRealRegistrationKey } from '@/lib/probe-deploy';
import { Button } from '@/components/ui/button';
import {
  PROBE_FILTERS,
  REGENERATE_KEY_WARNING,
  TFTP_HELP,
  agentVersion,
  filterProbes,
  isApprox,
  probeFilterCounts,
  probeSiteName,
  statsProbeIds,
  type ProbeFilter,
  type ProbeGlobalStats,
  type ProbeRecord,
  type ProbeStats,
} from '@/lib/probe-list';

type CollectorsTab = 'probes' | 'sites';

interface SiteRecord {
  id: number;
  name: string;
  region?: string;
  country?: string;
  address?: string;
  timezone?: string;
  description?: string;
  parent_site_id?: number | null;
  parent_site?: { id: number; name: string } | null;
  alert_policy_id?: number | null;
  event_profile_id?: number | null;
}

export function CollectorsWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab = (searchParams.get('tab') as CollectorsTab) || 'probes';

  /*
   * A registration key is on its way.
   *
   * The key is shown ONCE, in the deploy drawer, and the drawer lives in
   * the Probes tab: switching tabs unmounts it, and a key that is issued
   * while the drawer is gone is a key nobody ever sees — the collector is
   * locked out and the key is lost. So the tab switch is refused while a
   * key request is running or a fresh key is on screen.
   */
  const [keyBusy, setKeyBusy] = useState(false);
  const keyBusyTitle =
    'A registration key is being issued or is waiting to be copied — finish it before leaving this tab';

  const setTab = (tab: CollectorsTab) => {
    if (keyBusy) return;
    setSearchParams({ tab }, { replace: true });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
            <Radio className="h-3.5 w-3.5" />
            Infrastructure / Collectors & Sites
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            Remote Collector Probes & Site Hierarchy
          </h1>
          <p className="text-xs text-text-dim mt-0.5">
            Approve and monitor remote telemetry collectors (`fwmon-collector`) and organize sites with policy inheritance.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-lg bg-bg-panel p-1 border border-border self-start">
          <button
            type="button"
            disabled={keyBusy}
            onClick={() => setTab('probes')}
            title={keyBusy ? keyBusyTitle : undefined}
            className={cn(
              'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
              activeTab === 'probes'
                ? 'bg-bg-card text-text shadow-xs border border-border'
                : 'text-text-dim hover:text-text',
              keyBusy && 'disabled:cursor-not-allowed disabled:opacity-40'
            )}
          >
            <Radio className="h-3.5 w-3.5 text-accent" />
            Collector Probes
          </button>
          <button
            type="button"
            disabled={keyBusy}
            onClick={() => setTab('sites')}
            title={keyBusy ? keyBusyTitle : undefined}
            className={cn(
              'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
              activeTab === 'sites'
                ? 'bg-bg-card text-text shadow-xs border border-border'
                : 'text-text-dim hover:text-text',
              keyBusy && 'disabled:cursor-not-allowed disabled:opacity-40'
            )}
          >
            <MapPin className="h-3.5 w-3.5 text-accent" />
            Sites Hierarchy
          </button>
        </div>
      </div>

      {activeTab === 'probes' && <ProbesSubTab onKeyBusyChange={setKeyBusy} />}
      {activeTab === 'sites' && <SitesSubTab />}
    </div>
  );
}

function ProbesSubTab({ onKeyBusyChange }: { onKeyBusyChange: (busy: boolean) => void }) {
  /*
   * The role the server demands, per route.
   *
   * cmd/api/main.go's RequireRole maps: a route in adminOnlyRoutes needs the
   * admin role, a route in neither map needs the operator role for every
   * mutation (and the viewer role for a read). So:
   *
   *   - POST   /admin/api/probes                     → operator
   *   - POST   /admin/api/probes/:id/approve         → operator
   *   - POST   /admin/api/probes/:id/reject          → operator
   *   - POST   /admin/api/probes/:id/commands        → operator
   *   - POST   /admin/api/probes/:id/decommission    → operator
   *   - POST   /admin/api/probes/:id/recommission    → operator
   *   - POST   /admin/api/probes/:id/regenerate-key  → ADMIN (adminOnlyRoutes)
   *   - PUT    /admin/api/probes/:id                 → operator
   *   - DELETE /admin/api/probes/:id                 → operator
   *
   * A control the server would refuse must not be offered: the operator
   * clicks it and gets a 403 with no explanation.
   */
  const { data: me, isLoading: meLoading } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });
  const isAdmin = me?.role === 'admin';
  // Every probe mutation but the key rotation needs the operator role
  // (RequireRole defaults every unlisted mutation to it): a viewer would
  // get a 403.
  const canOperate = hasMinRole(me?.role, 'operator');
  // Until the role is known the controls stay disabled (they must not flash
  // enabled for a viewer), but the reason shown is "checking", not a role
  // the caller may well have.
  const operatorTitle = meLoading ? 'Checking your role…' : 'Operator role required';
  const adminTitle = meLoading ? 'Checking your role…' : 'Admin role required';

  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: probesList, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['probes'],
    queryFn: () => apiFetch<ProbeRecord[]>('/admin/api/probes'),
    refetchInterval: 15_000,
  });

  const probes = probesList ?? [];

  /*
   * The data totals.
   *
   * The global card counts EVERY probe's telemetry, including the probes
   * that no longer exist — so the numbers never drop when a probe is
   * decommissioned or deleted. The per-probe counts come from one batched
   * request, not one round-trip per probe.
   */
  const { data: globalStats, isError: globalStatsError } = useQuery({
    queryKey: ['probes-stats-global'],
    queryFn: () => apiFetch<ProbeGlobalStats>('/admin/api/probes/stats/global'),
  });

  const statIds = useMemo(() => statsProbeIds(probes), [probes]);
  const {
    data: probeStats,
    isError: probeStatsError,
    error: probeStatsErrorDetail,
  } = useQuery({
    queryKey: ['probes-stats', statIds.join(',')],
    queryFn: () =>
      apiFetch<ProbeStats[]>(`/admin/api/probes/stats?ids=${statIds.join(',')}`),
    enabled: statIds.length > 0,
  });
  const statsById = useMemo(() => {
    const map = new Map<number, ProbeStats>();
    for (const row of probeStats ?? []) map.set(row.probe_id, row);
    return map;
  }, [probeStats]);

  const [filter, setFilter] = useState<ProbeFilter>('all');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [probeName, setProbeName] = useState('');
  const [probeLocation, setProbeLocation] = useState('');
  const [probeSiteId, setProbeSiteId] = useState('0');
  const [probeTftpIp, setProbeTftpIp] = useState('');
  // The collector's deploy information. The legacy console had a "Deploy
  // Info" modal; the console could rotate a key but never show the
  // environment block.
  //
  // A one-time key (after a create or a rotation) lives ONLY in this state,
  // inside the drawer: the drawer refuses to close until Done, and Done
  // clears it. There is no second copy in a banner that outlives the drawer.
  const [deployProbe, setDeployProbe] = useState<ProbeRecord | null>(null);
  // RejectProbe requires a reason; the old one-click POST sent an empty body
  // and always 400'd.
  const [rejectTarget, setRejectTarget] = useState<ProbeRecord | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  // The probe being edited (name, site, description, TFTP server IP).
  const [editTarget, setEditTarget] = useState<ProbeRecord | null>(null);
  // The probe whose key is about to be rotated — the rotation asks first.
  const [rotateTarget, setRotateTarget] = useState<ProbeRecord | null>(null);
  // The probe to delete (a pending or rejected one that never collected).
  const [deleteTarget, setDeleteTarget] = useState<ProbeRecord | null>(null);
  // The probe to retire — it asks first, as the V1 console did
  // (admin-probes.js:417): one click on an icon must not take an in-service
  // collector out of the fleet.
  const [decommissionTarget, setDecommissionTarget] = useState<ProbeRecord | null>(null);
  // The probe whose command queue is open.
  const [commandsTarget, setCommandsTarget] = useState<ProbeRecord | null>(null);

  const filteredProbes = useMemo(() => filterProbes(probes, filter), [probes, filter]);
  const filterCounts = useMemo(() => probeFilterCounts(probes), [probes]);

  // The sites a new collector can be placed in (the register form's picker).
  const { data: sitesList } = useQuery({
    queryKey: ['sites'],
    queryFn: () => apiFetch<SiteRecord[]>('/admin/api/sites'),
  });
  const sites = sitesList ?? [];

  const createProbeMutation = useMutation({
    mutationFn: async () =>
      apiFetch<ProbeRecord & { registration_key?: string }>('/admin/api/probes', {
        method: 'POST',
        // models.Probe has no `location` column; description is the free-text
        // field the register form is actually filling in. The site and the
        // TFTP server IP are the two fields the V1 form had and this one did
        // not — with no way to set them later.
        body: {
          name: probeName.trim(),
          description: probeLocation.trim(),
          site_id: Number(probeSiteId) || 0,
          tftp_server_ip: probeTftpIp.trim(),
        },
      }),
    // The answer carries the plaintext key, and a mutation keeps its last
    // answer for the cache's lifetime: without this the key would sit in
    // the mutation cache long after the drawer closed.
    gcTime: 0,
    onSuccess: (res) => {
      toast({ title: 'Collector probe registered', variant: 'success' });
      setDrawerOpen(false);
      setProbeName('');
      setProbeLocation('');
      setProbeSiteId('0');
      setProbeTftpIp('');
      // The deploy block is opened right away, with the one-time key in it:
      // the operator has to paste it into the collector's environment.
      if (res) setDeployProbe(res);
      queryClient.invalidateQueries({ queryKey: ['probes'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to create probe', description: err.message, variant: 'error' });
    },
  });

  const actionMutation = useMutation({
    mutationFn: async ({
      id,
      action,
    }: {
      id: number;
      action: 'approve' | 'decommission' | 'recommission';
    }) =>
      apiFetch(`/admin/api/probes/${id}/${action}`, {
        method: 'POST',
      }),
    onSuccess: (_res, vars) => {
      toast({ title: `Collector ${vars.action} succeeded`, variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['probes'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Probe action failed', description: err.message, variant: 'error' });
    },
  });

  /*
   * Rotate a probe's registration key.
   *
   * The old key stops working IMMEDIATELY, so the rotation asks first and
   * then SHOWS the new key: the old console threw it away with a toast that
   * said "copy it now", which locked the collector out and lost the key.
   *
   * The key is shown in the Deploy drawer, which stays open until Done and
   * rebuilds the environment block with it. A banner on the page could be
   * overwritten by a second rotation or lost by switching to the Sites tab.
   */
  const rotateKeyMutation = useMutation({
    mutationFn: async (probe: ProbeRecord) =>
      apiFetch<{ registration_key?: string }>(
        `/admin/api/probes/${probe.id}/regenerate-key`,
        { method: 'POST' },
      ),
    // The answer carries the plaintext key: it must not outlive the drawer
    // in the mutation cache.
    gcTime: 0,
    onSuccess: (res, probe) => {
      queryClient.invalidateQueries({ queryKey: ['probes'] });
      // The confirmation has done its job: the new key is shown in the
      // deploy drawer, which stays open until the operator says Done.
      setRotateTarget(null);
      if (!res?.registration_key) {
        toast({
          title: 'Registration key regenerated',
          description:
            'The server did not return the new key. The previous key no longer works — regenerate it again.',
          variant: 'warning',
        });
        return;
      }
      setDeployProbe({ ...probe, registration_key: res.registration_key });
      toast({
        title: 'Registration key regenerated',
        description: 'The previous key stopped working — give the collector the new one.',
        variant: 'success',
      });
    },
    onError: (err: Error) => {
      // The confirmation stays open: the operator has to read the failure
      // and dismiss it.
      toast({ title: 'Could not regenerate the key', description: err.message, variant: 'error' });
    },
  });

  /*
   * A fresh registration key is shown ONCE.
   *
   * The create and the rotation both answer with the plaintext key, and
   * the deploy drawer is the only place it is shown. Issuing another key
   * while that one is still on screen throws it away — the previous key
   * stops working the moment the new one is issued — so the controls that
   * issue one are disabled until the operator has taken the key.
   *
   * The drawer has its own key request, so its pending state counts too:
   * the key it is about to receive lands in the drawer, and the drawer
   * must not be unmounted while it runs.
   */
  const [drawerPending, setDrawerPending] = useState(false);
  // A key issued by the drawer's OWN button lives in the drawer's state and
  // never reaches `deployProbe`, so the drawer reports it.
  const [drawerFreshKey, setDrawerFreshKey] = useState(false);
  const keyOnScreen =
    isRealRegistrationKey(deployProbe?.registration_key) || drawerFreshKey;
  const keyBusy =
    createProbeMutation.isPending ||
    rotateKeyMutation.isPending ||
    drawerPending ||
    keyOnScreen;
  const keyBusyTitle = createProbeMutation.isPending || rotateKeyMutation.isPending || drawerPending
    ? 'A registration key is being issued…'
    : 'Copy the key on screen first — issuing another one throws it away';

  /*
   * The page must know: the tab switch unmounts this component, and a
   * component that goes away takes the key it is holding with it.
   */
  useEffect(() => {
    onKeyBusyChange(keyBusy);
    return () => onKeyBusyChange(false);
  }, [keyBusy, onKeyBusyChange]);

  /*
   * The same holds for the whole page: a reload, a closed tab or a jump
   * through the shell's navigation or command palette would discard the key
   * just as the tab switch would. The shared guard asks before a reload and
   * makes the shell refuse to navigate while the key is pending or on screen.
   */
  useLeaveGuard(
    keyBusy,
    'A collector registration key is being issued or is still on screen. Copy it and press Done before leaving this page.',
  );

  const deleteMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/probes/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast({ title: 'Collector deleted', variant: 'info' });
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ['probes'] });
    },
    onError: (err: Error) => {
      // DeleteProbe answers 409 when the probe still has devices: the
      // operator has to move them first.
      toast({ title: 'Collector was not deleted', description: err.message, variant: 'error' });
    },
  });

  const rejectMutation = useMutation({
    mutationFn: async ({ id, reason }: { id: number; reason: string }) =>
      apiFetch(`/admin/api/probes/${id}/reject`, {
        method: 'POST',
        body: { reason },
      }),
    onSuccess: () => {
      toast({ title: 'Collector rejected', variant: 'info' });
      setRejectTarget(null);
      setRejectReason('');
      queryClient.invalidateQueries({ queryKey: ['probes'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Reject failed', description: err.message, variant: 'error' });
    },
  });

  const pingCommandMutation = useMutation({
    mutationFn: async (id: number) =>
      apiFetch(`/admin/api/probes/${id}/commands`, {
        method: 'POST',
        // CreateProbeCommand binds `type`; command_type was ignored and the
        // request 400'd with "Unsupported command type".
        body: { type: 'noop' },
      }),
    onSuccess: (_res, id) => {
      toast({ title: 'Heartbeat noop command enqueued', variant: 'info' });
      queryClient.invalidateQueries({ queryKey: ['probe-commands', id] });
    },
    onError: (err: Error) => {
      toast({
        title: 'Could not enqueue the heartbeat command',
        description: err.message,
        variant: 'error',
      });
    },
  });

  const columns = useMemo<ColumnDef<ProbeRecord, unknown>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Collector Probe',
        cell: ({ row }) => (
          <div>
            <div className="font-semibold text-text">{row.original.name}</div>
            <div className="text-[11px] font-mono text-text-dim">
              {row.original.listen_address || 'Awaiting heartbeat'} •{' '}
              {row.original.description || 'No description'}
            </div>
          </div>
        ),
      },
      {
        accessorKey: 'status',
        header: 'State',
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5">
            <span
              className={cn(
                'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                row.original.decommissioned_at
                  ? 'bg-bg-panel text-text-faint'
                  : row.original.approval_status !== 'approved'
                    ? 'bg-sig-warn/15 text-sig-warn-text'
                    : row.original.status === 'online' || row.original.status === 'active'
                      ? 'bg-sig-ok/15 text-sig-ok-text'
                      : 'bg-sig-crit/15 text-sig-crit-text'
              )}
            >
              {row.original.decommissioned_at
                ? 'Decommissioned'
                : row.original.approval_status !== 'approved'
                  ? row.original.approval_status || 'Pending Approval'
                  : row.original.status || 'offline'}
            </span>
          </div>
        ),
      },
      {
        id: 'site',
        header: 'Site',
        meta: { hideUntil: 'sm' },
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {probeSiteName(row.original) || '—'}
          </span>
        ),
      },
      {
        id: 'version',
        header: 'Version',
        meta: { hideUntil: 'lg' },
        cell: ({ row }) => (
          <span
            className={cn(
              'font-mono text-[11px]',
              row.original.agent_version ? 'text-text-dim' : 'text-text-faint',
            )}
            title={row.original.agent_version ? undefined : 'The collector is too old to report its build'}
          >
            {agentVersion(row.original)}
          </span>
        ),
      },
      {
        id: 'data',
        header: 'Data',
        meta: { hideUntil: 'lg' },
        cell: ({ row }) => (
          <ProbeDataCounts
            stats={statsById.get(row.original.id)}
            error={probeStatsError ? probeStatsErrorDetail : null}
          />
        ),
      },
      {
        accessorKey: 'last_seen',
        header: 'Last Heartbeat',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim">
            {formatRelativeTime(row.original.last_seen)}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => {
          /*
           * A DECOMMISSIONED collector offers only Restore.
           *
           * The V1 console did the same (admin-probes.js:161-179): a retired
           * collector has no command channel, no deploy block to show and
           * nothing to edit — the collector is gone from the fleet and only
           * its data is left. Offering Noop, Deploy Info, Edit or Rotate on
           * it invites an operator to poke a collector that cannot answer.
           */
          if (row.original.decommissioned_at) {
            return (
              <div className="flex items-center justify-end gap-1.5">
                <button
                  type="button"
                  disabled={!canOperate}
                  onClick={() => actionMutation.mutate({ id: row.original.id, action: 'recommission' })}
                  className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] font-semibold text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-40"
                  title={canOperate ? 'Restore this collector' : operatorTitle}
                >
                  <RotateCcw className="h-3 w-3" /> Restore
                </button>
              </div>
            );
          }
          return (
            <div className="flex items-center justify-end gap-1.5">
              {row.original.approval_status !== 'approved' && (
                <>
                  <button
                    type="button"
                    disabled={!canOperate}
                    onClick={() => actionMutation.mutate({ id: row.original.id, action: 'approve' })}
                    className="flex items-center gap-1 rounded border border-sig-ok/40 bg-sig-ok/10 px-2 py-1 text-[11px] font-semibold text-sig-ok-text disabled:cursor-not-allowed disabled:opacity-40"
                    title={canOperate ? 'Approve this collector' : operatorTitle}
                  >
                    <Check className="h-3 w-3" /> Approve
                  </button>
                  <button
                    type="button"
                    disabled={!canOperate}
                    onClick={() => {
                      setRejectTarget(row.original);
                      setRejectReason('');
                    }}
                    className="flex items-center gap-1 rounded border border-sig-crit/40 bg-sig-crit/10 px-2 py-1 text-[11px] font-semibold text-sig-crit-text disabled:cursor-not-allowed disabled:opacity-40"
                    title={canOperate ? 'Reject this collector' : operatorTitle}
                  >
                    <X className="h-3 w-3" /> Reject
                  </button>
                </>
              )}
              <button
                type="button"
                disabled={!canOperate}
                onClick={() => pingCommandMutation.mutate(row.original.id)}
                className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-40"
                title={canOperate ? 'Test command channel' : operatorTitle}
              >
                <Terminal className="h-3 w-3 inline mr-1" />
                Noop
              </button>
              <button
                type="button"
                onClick={() => setCommandsTarget(row.original)}
                className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text"
                title="Show the commands queued for this collector"
              >
                <ListChecks className="h-3 w-3 inline mr-1" />
                Queue
              </button>
              <button
                type="button"
                // The drawer has ONE probe slot: opening it for another row
                // while a key is being issued (or is still on screen) would
                // let that key land in, or be replaced by, the wrong drawer.
                disabled={keyBusy}
                onClick={() => setDeployProbe(row.original)}
                className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-40"
                title={keyBusy ? keyBusyTitle : "Show the collector's environment"}
              >
                <Terminal className="h-3 w-3 inline mr-1" />
                Deploy Info
              </button>
              <Button
                variant="icon"
                type="button"
                disabled={!canOperate}
                onClick={() => setEditTarget(row.original)}
                aria-label={`Edit collector ${row.original.name}`}
                title={
                  canOperate
                    ? 'Edit the name, the site, the description and the TFTP server IP'
                    : operatorTitle
                }
              >
                <Edit3 className="h-3.5 w-3.5" />
              </Button>
              <button
                type="button"
                disabled={!isAdmin || keyBusy}
                onClick={() => setRotateTarget(row.original)}
                className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-40"
                title={!isAdmin ? adminTitle : keyBusy ? keyBusyTitle : 'Rotate registration key'}
              >
                <Key className="h-3 w-3 inline mr-1" />
                Rotate Key
              </button>
              {row.original.approval_status === 'approved' ? (
                <Button  variant="icon"
                  type="button"
                  disabled={!canOperate}
                  onClick={() => setDecommissionTarget(row.original)}
                  aria-label={`Decommission collector ${row.original.name}`}
                  title={canOperate ? 'Decommission' : operatorTitle}
                >
                  <PowerOff className="h-3.5 w-3.5" />
                </Button>
              ) : (
                // A probe that never collected (pending or rejected) can be
                // DELETED: decommissioning it would keep a row that never
                // held anything.
                <Button
                  variant="danger-icon"
                  type="button"
                  disabled={!canOperate}
                  onClick={() => setDeleteTarget(row.original)}
                  aria-label={`Delete collector ${row.original.name}`}
                  title={canOperate ? 'Delete this collector' : operatorTitle}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              )}
            </div>
          );
        },
      },
    ],
    [
      actionMutation,
      pingCommandMutation,
      statsById,
      probeStatsError,
      probeStatsErrorDetail,
      isAdmin,
      canOperate,
      operatorTitle,
      adminTitle,
      keyBusy,
      keyBusyTitle,
    ]
  );

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-text">
            Registered Collectors ({filterCounts.all})
          </h2>
          <p className="text-xs text-text-dim">
            Collectors ingest Syslog, SNMP Traps, sFlow/NetFlow, and execute remote SNMP/SSH polling.
          </p>
        </div>
        <button
          type="button"
          disabled={!canOperate || keyBusy}
          onClick={() => setDrawerOpen(true)}
          className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
          title={!canOperate ? operatorTitle : keyBusy ? keyBusyTitle : 'Register a new collector'}
        >
          <Plus className="h-3.5 w-3.5" />
          Register Collector
        </button>
      </div>

      {/*
        The data totals: the orphan-safe running total of every probe's
        telemetry. The all-time figures come from the planner's statistics,
        so they are marked "~" rather than pretending to be exact.
      */}
      {globalStats && typeof globalStats.syslog === 'number' ? (
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          {(
            [
              ['Syslog', globalStats.syslog, globalStats.syslog_last_hour],
              ['Traps', globalStats.traps, globalStats.traps_last_hour],
              ['Flows', globalStats.flows, globalStats.flows_last_hour],
              ['Pings', globalStats.pings, globalStats.pings_last_hour],
            ] as Array<[string, number, number]>
          ).map(([label, total, lastHour]) => (
            <div
              key={label}
              className="rounded-lg border border-border bg-bg-card px-3 py-2"
            >
              <div className="text-[10px] font-semibold uppercase tracking-wider text-text-mute">
                {label}
              </div>
              <div
                className="font-mono text-sm font-semibold text-text"
                title={globalStats.approx ? 'Approximate — from table statistics' : undefined}
              >
                {globalStats.approx ? '~' : ''}
                {formatNumber(total)}
              </div>
              <div className="font-mono text-[10px] text-text-faint">
                +{formatNumber(lastHour)} last hr
              </div>
            </div>
          ))}
        </div>
      ) : globalStatsError ? (
        <p role="alert" className="text-[11px] text-sig-warn-text">
          The data totals could not be loaded.
        </p>
      ) : null}

      {/*
        The PER-COLLECTOR counts failed.
        The reason is in the text, not in a tooltip: the operator has to
        know whether the server refused the request or the network is down.
      */}
      {probeStatsError && (
        <p role="alert" className="text-[11px] text-sig-warn-text">
          The per-collector data counts could not be loaded:{' '}
          {probeStatsErrorDetail instanceof Error
            ? probeStatsErrorDetail.message
            : 'the request failed.'}
        </p>
      )}

      {/* The status filter tabs. */}
      <div
        role="tablist"
        aria-label="Collector status filters"
        className="inline-flex flex-wrap rounded-lg border border-border bg-bg-panel p-1 gap-1"
      >
        {PROBE_FILTERS.map((f) => (
          <button
            key={f.id}
            type="button"
            role="tab"
            aria-selected={filter === f.id}
            onClick={() => setFilter(f.id)}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors',
              filter === f.id
                ? 'bg-bg-card text-accent shadow-xs font-semibold'
                : 'text-text-faint hover:text-text',
            )}
          >
            <span>{f.label}</span>
            <span className="font-mono text-[10px] text-text-mute">{filterCounts[f.id]}</span>
          </button>
        ))}
      </div>

      <ResponsiveDataView
        data={filteredProbes}
        columns={columns}
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyTitle={
          filter === 'all'
            ? 'No remote collectors registered.'
            : `No ${filter} collectors.`
        }
        renderMobileCard={(p) => (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-text">{p.name}</span>
              <span className="rounded bg-bg-panel px-2 py-0.5 text-[10px] uppercase text-text-dim">
                {p.decommissioned_at
                  ? 'Decommissioned'
                  : p.approval_status !== 'approved'
                    ? p.approval_status || 'Pending Approval'
                    : p.status || 'offline'}
              </span>
            </div>
            <div className="text-xs font-mono text-text-dim">
              {p.listen_address || 'No IP'} • Last seen: {formatRelativeTime(p.last_seen)}
            </div>
            <div className="text-[11px] font-mono text-text-faint">
              {probeSiteName(p) || 'No site'} • {agentVersion(p)}
            </div>
            {/* The Data column is hidden below lg; the card carries it. */}
            <ProbeDataCounts
              stats={statsById.get(p.id)}
              error={probeStatsError ? probeStatsErrorDetail : null}
              inline
            />
          </div>
        )}
      />

      <SlideOverDrawer
        open={drawerOpen}
        onOpenChange={setDrawerOpen}
        title="Register New Collector Probe"
        subtitle="Generates a one-time registration token for a new fwmon-collector instance."
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => setDrawerOpen(false)}
              
            >
              Cancel
            </Button>
            <Button  className="px-4"
              type="button"
              disabled={!probeName.trim() || createProbeMutation.isPending}
              onClick={() => createProbeMutation.mutate()}
              
            >
              Create & Generate Key
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          <div>
            <Field label="Collector Name">
              <Input
                type="text"
                value={probeName}
                onChange={(e) => setProbeName(e.target.value)}
                placeholder="us-east-collector-01"

              />
            </Field>
          </div>
          <div>
            <Field label="Site" hint="The site this collector belongs to.">
              <Select
                value={probeSiteId}
                onChange={(e) => setProbeSiteId(e.target.value)}
              >
                <option value="0">No site</option>
                {sites.map((site) => (
                  <option key={site.id} value={site.id}>
                    {site.name}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <div>
            <Field label="Location / Datacenter">
              <Input
                type="text"
                value={probeLocation}
                onChange={(e) => setProbeLocation(e.target.value)}
                placeholder="Ashburn, VA (Equinix DC2)"

              />
            </Field>
          </div>
          <div>
            <Field label="TFTP Server IP" hint={TFTP_HELP}>
              <Input
                mono
                type="text"
                value={probeTftpIp}
                onChange={(e) => setProbeTftpIp(e.target.value)}
                placeholder="192.0.2.10"
              />
            </Field>
          </div>
        </div>
      </SlideOverDrawer>

      <SlideOverDrawer
        open={!!rejectTarget}
        onOpenChange={(open) => {
          if (!open) setRejectTarget(null);
        }}
        title={`Reject collector: ${rejectTarget?.name ?? ''}`}
        subtitle="The rejection reason is stored on the probe and shown to operators."
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => setRejectTarget(null)}
              
            >
              Cancel
            </Button>
            <button
              type="button"
              disabled={!rejectReason.trim() || rejectMutation.isPending}
              onClick={() =>
                rejectTarget &&
                rejectMutation.mutate({ id: rejectTarget.id, reason: rejectReason.trim() })
              }
              className="rounded-md bg-sig-crit px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
            >
              Reject Collector
            </button>
          </div>
        }
      >
        <Field label="Reason">
          <Textarea className="p-2.5"
            rows={3}
            value={rejectReason}
            onChange={(e) => setRejectReason(e.target.value)}
            placeholder="Unknown host / failed change ticket CHG-1234"
           
          />
        </Field>
      </SlideOverDrawer>

      <ProbeEditDrawer
        open={!!editTarget}
        onOpenChange={(open) => {
          if (!open) setEditTarget(null);
        }}
        probe={editTarget}
      />

      {/*
        The key rotation asks first: the old key stops working the moment
        the new one is issued, so the collector is locked out until it is
        given the new one.
      */}
      <ConfirmDialog
        open={!!rotateTarget}
        onOpenChange={(open) => {
          /*
           * The confirmation stays until the request settles.
           *
           * It used to close the moment the operator pressed the button,
           * which left the drawer free to be dismissed while the rotation
           * was still running: the key then arrived in a drawer nobody was
           * looking at. A pending confirmation cannot be dismissed either
           * — the rotation is already under way.
           */
          if (!open && rotateKeyMutation.isPending) return;
          if (!open) setRotateTarget(null);
        }}
        title={`Regenerate the key of ${rotateTarget?.name ?? ''}?`}
        description={REGENERATE_KEY_WARNING}
        confirmLabel="Regenerate key"
        destructive
        pending={rotateKeyMutation.isPending}
        onConfirm={() => {
          if (!rotateTarget) return;
          rotateKeyMutation.mutate(rotateTarget);
        }}
      />

      <ConfirmDialog
        open={!!deleteTarget}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={`Delete collector ${deleteTarget?.name ?? ''}?`}
        description="The collector's row is removed. Its data is kept in the running totals, but the collector can no longer register."
        confirmLabel="Delete collector"
        destructive
        pending={deleteMutation.isPending}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
      />

      <ConfirmDialog
        open={!!decommissionTarget}
        onOpenChange={(open) => {
          if (!open) setDecommissionTarget(null);
        }}
        title={`Decommission collector ${decommissionTarget?.name ?? ''}?`}
        description="Its historical data is kept and still counts toward the totals — the collector is retired and moved to the Decommissioned tab. Reassign its devices to the replacement collector first."
        confirmLabel="Decommission"
        destructive
        pending={actionMutation.isPending}
        onConfirm={() => {
          if (!decommissionTarget) return;
          const target = decommissionTarget;
          setDecommissionTarget(null);
          actionMutation.mutate({ id: target.id, action: 'decommission' });
        }}
      />

      <ProbeDeployDrawer
        open={!!deployProbe}
        onOpenChange={(open) => {
          if (open) return;
          setDeployProbe(null);
          // The create and the rotation answers carry the plaintext key, and
          // a mutation keeps its last answer: drop it with the drawer.
          createProbeMutation.reset();
          rotateKeyMutation.reset();
        }}
        probe={deployProbe}
        // The collector is pointed at the server the console is served
        // from, so that is the URL it has to reach.
        serverUrl={window.location.origin}
        // Issuing a registration key is admin-only.
        canIssueKey={isAdmin}
        // A key request in flight means the drawer must stay mounted: the
        // answer carries the only copy of the key.
        onPendingChange={setDrawerPending}
        // A key issued inside the drawer is on screen only there.
        onFreshKeyChange={setDrawerFreshKey}
      />

      <ProbeCommandsDrawer
        open={!!commandsTarget}
        onOpenChange={(open) => {
          if (!open) setCommandsTarget(null);
        }}
        probe={commandsTarget}
        // DELETE /admin/api/probes/:id/commands/:cmdid is an operator mutation.
        canCancel={canOperate}
        cancelDeniedTitle={operatorTitle}
      />
    </div>
  );
}

function SitesSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: sitesList, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['sites'],
    queryFn: () => apiFetch<SiteRecord[]>('/admin/api/sites'),
  });

  // The operator's own role. The Event Profile is assigned through an
  // admin-only endpoint, so the picker has to be gated.
  const { data: me, isLoading: meLoading } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });
  const isAdmin = me?.role === 'admin';
  // POST / PUT / DELETE /admin/api/sites and the site alert-config writes
  // are in neither RequireRole map, so they need the operator role: a
  // viewer would only earn a 403.
  const canOperate = hasMinRole(me?.role, 'operator');
  const operatorTitle = meLoading ? 'Checking your role…' : 'Operator role required';

  // By name, as the classic console listed them.
  const sites = useMemo(
    () => [...(sitesList ?? [])].sort((a, b) => (a.name || '').localeCompare(b.name || '')),
    [sitesList],
  );

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [siteToDelete, setSiteToDelete] = useState<SiteRecord | null>(null);
  const [alertConfigSite, setAlertConfigSite] = useState<SiteRecord | null>(null);
  const [editingSite, setEditingSite] = useState<Partial<SiteRecord>>({
    name: '',
    address: '',
    description: '',
  });

  const saveSiteMutation = useMutation({
    mutationFn: async () => {
      // Send only editable columns. The edit draft is the API row and carries
      // the nested parent_site object; echoing it would invite a GORM
      // association write (and the id belongs in the path, not the body).
      const payload = {
        name: editingSite.name?.trim() ?? '',
        region: editingSite.region ?? '',
        country: editingSite.country ?? '',
        address: editingSite.address ?? '',
        timezone: editingSite.timezone ?? '',
        description: editingSite.description ?? '',
        parent_site_id: editingSite.parent_site_id ?? null,
      };
      if (editingSite.id) {
        return apiFetch(`/admin/api/sites/${editingSite.id}`, {
          method: 'PUT',
          body: payload,
        });
      }
      return apiFetch('/admin/api/sites', {
        method: 'POST',
        body: payload,
      });
    },
    onSuccess: () => {
      toast({ title: editingSite.id ? 'Site updated' : 'Site created', variant: 'success' });
      setDrawerOpen(false);
      queryClient.invalidateQueries({ queryKey: ['sites'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to save site', description: err.message, variant: 'error' });
    },
  });

  const deleteSiteMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/sites/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast({ title: 'Site deleted', variant: 'info' });
      setSiteToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['sites'] });
    },
    onError: (err: Error) => {
      // DeleteSite returns 409 when the site still has children or devices;
      // without this the trash click looked like it did nothing.
      toast({ title: 'Site was not deleted', description: err.message, variant: 'error' });
    },
  });

  const columns = useMemo<ColumnDef<SiteRecord, unknown>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Site Name',
        cell: ({ row }) => <span className="font-semibold text-text">{row.original.name}</span>,
      },
      {
        id: 'region',
        header: 'Region / TZ',
        cell: ({ row }) => {
          const parts = [row.original.region, row.original.country, row.original.timezone].filter(
            Boolean,
          );
          return (
            <span className="font-mono text-[11px] text-text-dim">
              {parts.length > 0 ? parts.join(' · ') : '—'}
            </span>
          );
        },
      },
      {
        id: 'parent',
        header: 'Parent',
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {row.original.parent_site?.name || '—'}
          </span>
        ),
      },
      {
        accessorKey: 'address',
        header: 'Location',
        cell: ({ row }) => <span className="text-xs text-text-dim">{row.original.address || '—'}</span>,
      },
      {
        accessorKey: 'description',
        header: 'Description',
        cell: ({ row }) => <span className="text-xs text-text-dim">{row.original.description || '—'}</span>,
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1.5">
            {/*
              The per-site alert override. The console had only the GLOBAL
              thresholds, so a noisy site could not be given its own numbers.
            */}
            <Button
              variant="icon"
              type="button"
              disabled={!canOperate}
              onClick={() => setAlertConfigSite(row.original)}
              aria-label={`Alert overrides for site ${row.original.name}`}
              title={canOperate ? 'Alert thresholds & routing for this site' : operatorTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
            </Button>
            <Button
              variant="icon"
              type="button"
              disabled={!canOperate}
              onClick={() => {
                setEditingSite(row.original);
                setDrawerOpen(true);
              }}
              aria-label={`Edit site ${row.original.name}`}
              title={canOperate ? 'Edit this site' : operatorTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Edit3 className="h-3.5 w-3.5" />
            </Button>
            <Button
              variant="danger-icon"
              type="button"
              disabled={!canOperate}
              onClick={() => setSiteToDelete(row.original)}
              aria-label={`Delete site ${row.original.name}`}
              title={canOperate ? 'Delete this site' : operatorTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        ),
      },
    ],
    [canOperate, operatorTitle]
  );

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-text">Sites Hierarchy ({sites.length})</h2>
          <p className="text-xs text-text-dim">
            Group firewalls by physical location or region for scoped alerting, maintenance windows, and NOC filtering.
          </p>
        </div>
        <button
          type="button"
          disabled={!canOperate}
          title={canOperate ? 'Create a site' : operatorTitle}
          onClick={() => {
            setEditingSite({
              name: '',
              region: '',
              country: '',
              address: '',
              timezone: '',
              description: '',
              parent_site_id: null,
            });
            setDrawerOpen(true);
          }}
          className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Plus className="h-3.5 w-3.5" />
          Create Site
        </button>
      </div>

      <ResponsiveDataView
        data={sites}
        columns={columns}
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyTitle="No sites configured."
        emptyDescription={'Use "Create Site" to add one.'}
        renderMobileCard={(s) => (
          <div className="space-y-1">
            <div className="font-semibold text-sm text-text">{s.name}</div>
            <div className="text-xs text-text-dim">{s.address || s.description || 'No location'}</div>
            {(s.region || s.timezone || s.parent_site?.name) && (
              <div className="font-mono text-[11px] text-text-faint">
                {[s.region, s.country, s.timezone, s.parent_site?.name ? `parent: ${s.parent_site.name}` : '']
                  .filter(Boolean)
                  .join(' · ')}
              </div>
            )}
          </div>
        )}
      />

      <SlideOverDrawer
        open={drawerOpen}
        onOpenChange={setDrawerOpen}
        title={editingSite.id ? `Edit Site: ${editingSite.name}` : 'Create Site'}
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => setDrawerOpen(false)}
              
            >
              Cancel
            </Button>
            <Button  className="px-4"
              type="button"
              disabled={!canOperate || !editingSite.name?.trim() || saveSiteMutation.isPending}
              title={canOperate ? undefined : operatorTitle}
              onClick={() => saveSiteMutation.mutate()}
              
            >
              Save Site
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          <div>
            <Field label="Site Name">
              <Input
                type="text"
                value={editingSite.name ?? ''}
                onChange={(e) => setEditingSite((p) => ({ ...p, name: e.target.value }))}
                maxLength={255}
                placeholder="US-East HQ"
               
              />
            </Field>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <Field label="Region">
                <SiteChoiceSelect
                  ariaLabel="Region"
                  placeholder="Select region"
                  groups={SITE_REGION_GROUPS}
                  value={editingSite.region ?? ''}
                  onChange={(region) => setEditingSite((p) => ({ ...p, region }))}
                />
              </Field>
            </div>
            <div>
              <Field label="Country">
                <SiteChoiceSelect
                  ariaLabel="Country"
                  placeholder="Select country"
                  groups={SITE_COUNTRY_GROUPS}
                  value={editingSite.country ?? ''}
                  onChange={(country) => setEditingSite((p) => ({ ...p, country }))}
                />
              </Field>
            </div>
          </div>
          <div>
            <Field label="Timezone">
              <SiteChoiceSelect
                ariaLabel="Timezone"
                placeholder="Select timezone"
                groups={SITE_TIMEZONE_GROUPS}
                value={editingSite.timezone ?? ''}
                onChange={(timezone) => setEditingSite((p) => ({ ...p, timezone }))}
              />
            </Field>
          </div>
          <div>
            <Field label="Parent site">
              <Select
                value={editingSite.parent_site_id ?? ''}
                onChange={(e) =>
                  setEditingSite((p) => ({
                    ...p,
                    parent_site_id: e.target.value ? Number(e.target.value) : null,
                  }))
                }
                aria-label="Parent site"
               
              >
                <option value="">No parent (top level)</option>
                {sites
                  .filter((site) => site.id !== editingSite.id)
                  .map((site) => (
                    <option key={site.id} value={site.id}>
                      {site.name}
                    </option>
                  ))}
              </Select>
            </Field>
          </div>
          <div>
            <Field label="Address">
              <Textarea
                className="p-2.5"
                rows={2}
                value={editingSite.address ?? ''}
                onChange={(e) => setEditingSite((p) => ({ ...p, address: e.target.value }))}
                maxLength={500}
                placeholder="Physical address"
              />
            </Field>
          </div>
          <div>
            <Field label="Description">
              <Textarea className="p-2.5"
                rows={3}
                value={editingSite.description ?? ''}
                onChange={(e) => setEditingSite((p) => ({ ...p, description: e.target.value }))}
                maxLength={1000}
               
              />
            </Field>
          </div>
        </div>
      </SlideOverDrawer>

      {/*
        The per-site alert override. The console had only the GLOBAL
        thresholds, so a noisy site could not be given its own numbers.
      */}
      <AlertConfigDrawer
        open={!!alertConfigSite}
        onOpenChange={(open) => {
          if (!open) setAlertConfigSite(null);
        }}
        scope="site"
        id={alertConfigSite?.id ?? 0}
        name={alertConfigSite?.name ?? ''}
        // The Event Profile is assigned through an ADMIN-ONLY endpoint.
        canAssignEventProfile={isAdmin}
      />

      <ConfirmDialog
        open={!!siteToDelete}
        onOpenChange={(open) => {
          if (!open) setSiteToDelete(null);
        }}
        title={`Delete site ${siteToDelete?.name ?? ''}?`}
        description="Devices and child sites must be moved first. This cannot be undone."
        confirmLabel="Delete site"
        destructive
        pending={deleteSiteMutation.isPending}
        onConfirm={() => siteToDelete && deleteSiteMutation.mutate(siteToDelete.id)}
      />
    </div>
  );
}

/**
 * A select over one of the site form's choice lists.
 *
 * A stored value the list does not hold is offered as its own entry: a
 * select that cannot draw its value shows the first option, and the next
 * save would replace the stored value with it.
 */
function SiteChoiceSelect({
  ariaLabel,
  placeholder,
  groups,
  value,
  onChange,
}: {
  ariaLabel: string;
  placeholder: string;
  groups: SiteChoiceGroup[];
  value: string;
  onChange: (value: string) => void;
}) {
  const unlisted = unlistedSiteChoice(groups, value);
  return (
    <Select aria-label={ariaLabel} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">{placeholder}</option>
      {unlisted ? <option value={unlisted.value}>{unlisted.label}</option> : null}
      {groups.map((group) => (
        <optgroup key={group.label} label={group.label}>
          {group.options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </optgroup>
      ))}
    </Select>
  );
}

/**
 * What a collector has stored: logs, traps, flows and pings (V1's Data
 * cell). An approximate figure (from table statistics) carries a "~". A
 * failed stats request is said as such, never shown as "no data".
 */
function ProbeDataCounts({
  stats,
  error,
  inline = false,
}: {
  stats: ProbeStats | undefined;
  /** The stats request failed (null when it did not). */
  error: unknown;
  /** One line, for the phone-width card. */
  inline?: boolean;
}) {
  if (!stats) {
    if (error) {
      const detail =
        error instanceof Error ? error.message : 'The per-collector data counts could not be read.';
      return (
        <span
          className="font-mono text-[11px] font-semibold text-sig-warn-text"
          aria-label="The per-collector data counts could not be read"
          title={detail}
        >
          {inline ? 'Data counts could not be read' : '!'}
        </span>
      );
    }
    return inline ? null : <span className="font-mono text-[11px] text-text-faint">—</span>;
  }
  const figure = (key: 'syslog' | 'traps' | 'flows' | 'pings', value: number) => (
    <span title={isApprox(stats, key) ? 'Approximate — from table statistics' : undefined}>
      {isApprox(stats, key) ? '~' : ''}
      {formatNumber(value)}
    </span>
  );
  if (inline) {
    return (
      <div className="font-mono text-[11px] text-text-dim">
        {figure('syslog', stats.syslog)} logs · {figure('traps', stats.traps)} traps ·{' '}
        {figure('flows', stats.flows)} flows · {figure('pings', stats.pings)} pings
      </div>
    );
  }
  return (
    <div className="font-mono text-[10px] text-text-dim">
      <div>
        {figure('syslog', stats.syslog)} logs · {figure('pings', stats.pings)} pings
      </div>
      <div>
        {figure('traps', stats.traps)} traps · {figure('flows', stats.flows)} flows
      </div>
    </div>
  );
}
