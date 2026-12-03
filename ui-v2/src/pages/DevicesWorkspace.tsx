import { useEffect, useRef, useState, useMemo } from 'react';
import type React from 'react';
import { useParams, useNavigate, useSearchParams, Link } from 'react-router';
import { keepPreviousData, useQuery, useMutation, useQueries, useQueryClient } from '@tanstack/react-query';
import {
  Server,
  Plus,
  Search,
  Edit3,
  ArrowLeft,
  Activity,
  Shield,
  Cpu,
  Network,
  FileCode2,
  AlertTriangle,
  Play,
  Eye,
  Archive,
  RotateCcw,
  Trash2,
  CheckCircle2,
  Download,
  X,
  Terminal,
  Copy,
  Bell,
} from 'lucide-react';
import { ApiError, apiFetch, type MeResponse } from '@/lib/api';
import {
  latestPurgeJobs,
  newlyFinishedPurges,
  purgeBadge,
  purgeJobActive,
  purgeProgressText,
} from '@/lib/device-purge';
import {
  hasStoredCredential,
  isMaskedSecret,
  opnsenseCredentialValue,
  splitOpnsenseCredential,
  type OpnsenseCredential,
} from '@/lib/device-secrets';
import { cn, formatBytes, formatDateTime, formatRelativeTime } from '@/lib/utils';
import { roleGate, routeGate } from '@/lib/role-gate';
import { deviceInitials } from '@/lib/device-label';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { StatusDot } from '@/components/ui/status-dot';
import { DeviceCapabilitiesPanel } from '@/components/devices/capability-matrix';
import type { DeviceCapabilities } from '@/lib/device-capabilities';
import { SlideOverDrawer, DrawerTab } from '@/components/ui/slide-over-drawer';
import { StepUpAuthDialog } from '@/components/ui/step-up-auth-dialog';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { ConfigDiffDrawer } from '@/components/devices/config-diff-drawer';
import {
  CoreCpuPanel,
  DiskUsagePanel,
  HAPanel,
  LicencePanel,
  LoadAveragePanel,
  PingSlaPanel,
  RecentAlertsPanel,
  SdwanPanel,
  SecurityStatsPanel,
} from '@/components/devices/device-ops-panels';
import { DeviceDiagDrawer } from '@/components/devices/device-diag-drawer';
import { FleetCapabilitiesView } from '@/components/devices/fleet-capabilities';
import {
  AvailabilityPanel,
  InterfaceErrorsPanel,
  InterfaceSamplesTable,
  ProcessSnapshotsPanel,
  SecurityHistoryPanel,
} from '@/components/devices/device-history-panels';
import {
  changedByCell,
  compareHint,
  defaultCompareSelection,
  lastVerifiedAt,
  qualityTone,
  type RevisionMeta,
} from '@/lib/config-diff';
import { numOrNull, type ChartSeries } from '@/lib/chart';
import {
  chartWindowQuery,
  interfaceBandwidth,
  tunnelBandwidth,
  type BandwidthView,
  type ChartZoom,
} from '@/lib/device-charts';
import { BandwidthChart } from '@/components/devices/bandwidth-chart';
import { useToast } from '@/components/ui/toast';
import { PurgeDeviceDialog, type PurgeJob } from '@/components/devices/purge-device-dialog';
import { AlertConfigDrawer } from '@/components/devices/alert-config-drawer';
import { DeviceHeaderStats } from '@/components/devices/device-header-stats';
import { InterfaceTable } from '@/components/devices/interface-table';
import { VpnTunnelTable } from '@/components/devices/vpn-tunnel-table';
import { DeviceLifecycleBanner } from '@/components/devices/device-lifecycle-banner';
import { DeviceOverviewPanels } from '@/components/devices/device-overview-panels';
import {
  NameClashDialog,
  RenameOnRestoreDialog,
} from '@/components/devices/device-name-clash-dialogs';
import {
  DEVICE_VENDORS,
  DEFAULT_VENDOR,
  DEFAULT_WAN_SPEED_MBPS,
  apiSetupHint,
  apiVendor,
  wanSpeedOptions,
} from '@/lib/device-vendors';
import {
  DEFAULT_SNMP_V3_AUTH_PROTOCOL,
  DEFAULT_SNMP_V3_PRIV_PROTOCOL,
  DEFAULT_SNMP_VERSION,
  SNMP_VERSIONS,
  authProtocolOptions,
  describeSnmpV3,
  effectiveSnmpV3,
  isSnmpV3,
  privProtocolOptions,
} from '@/lib/snmp-options';
import {
  defaultRestoreName,
  isNameInUseConflict,
  parseRetiredNameClash,
  type RetiredNameClash,
} from '@/lib/device-name-clash';
import {
  alertIndicator,
  enrichmentTooltip,
  parseEnrichments,
  probeName,
  siteName,
  usageTone,
  type DeviceAlertConfigRow,
  type DeviceEnrichment,
} from '@/lib/device-inventory';
import {
  deviceStatusTone,
  deviceTabBadges,
  findTunnel,
  sshLaunchUrl,
  tunnelChartGroup,
  tunnelDisplayName,
  type DeviceInterface,
  type DeviceSensor,
  type DeviceSystemStatus,
  type DeviceTunnel,
} from '@/lib/device-detail';
import { ColumnDef } from '@tanstack/react-table';
import { Input, Select, Textarea } from '@/components/ui/input';
import { Field } from '@/components/ui/field';
import { Button } from '@/components/ui/button';
import { useChartLoad } from '@/lib/use-chart-load';

export interface DeviceRecord {
  id: number;
  name: string;
  ip_address: string;
  vendor?: string;
  model?: string;
  os_version?: string;
  serial_number?: string;
  status: string;
  site_id?: number | null;
  site_name?: string;
  probe_id?: number | null;
  snmp_version?: string;
  snmp_port?: number;
  snmp_community?: string;
  snmpv3_username?: string;
  snmpv3_auth_type?: string;
  snmpv3_priv_type?: string;
  // The credentials. The server masks them on read as "********" and treats a
  // masked or empty value on write as "leave unchanged", so the console must
  // never send the mask back.
  snmpv3_auth_pass?: string;
  snmpv3_priv_pass?: string;
  ssh_poll_enabled?: boolean;
  ssh_poll_interval?: number;
  ssh_port?: number;
  ssh_username?: string;
  ssh_password?: string;
  api_port?: number;
  api_token?: string;
  /** The WAN link speed in Mbps (0 = auto-detect). */
  wan_speed_mbps?: number;
  api_insecure_tls?: boolean;
  location?: string;
  /** Free text about the device, shown under its name in the inventory. */
  description?: string;
  /**
   * The device's stable identity. A new IPSec tunnel defaults its IKE ID to
   * `fwm-<uuid>`, so an operator who configures the far end by hand has to
   * be able to read it. Assigned by the server; never sent back.
   */
  uuid?: string;
  /**
   * Whether the device appears on the UNAUTHENTICATED public dashboard.
   *
   * The column defaults to TRUE, so a device is published unless an operator
   * says otherwise - and until the console had a control for it, there was no
   * way to say otherwise at all.
   */
  public_visible?: boolean;
  enabled: boolean;
  retired_at?: string | null;
  last_polled?: string | null;
  cpu_usage?: number;
  memory_usage?: number;
  disk_usage?: number;
  active_sessions?: number;
  vpn_up?: number;
  vpn_total?: number;
  /** The collector probe that polls this device (preloaded by the server). */
  probe?: { id?: number; name?: string } | null;
  /** The site this device belongs to (preloaded by the server). */
  site?: { id?: number; name?: string } | null;
}

/** The secret fields the editor can set. */
const SECRET_FIELDS = [
  'snmp_community',
  'snmpv3_auth_pass',
  'snmpv3_priv_pass',
  'ssh_password',
  'api_token',
] as const;

/** The server's mask for a stored secret. */
const SECRET_MASK = '********';

/**
 * The draft a CREATE starts from.
 *
 * The SNMPv3 protocols are set HERE, not only shown by the selects: the
 * selects displayed "SHA" / "AES" while the state held nothing, so the save
 * sent no protocol and the collector fell back to its own defaults. The
 * value the select shows has to be the value the body holds.
 */
function newDeviceDraft(): Partial<DeviceRecord> {
  return {
    name: '',
    ip_address: '',
    vendor: DEFAULT_VENDOR,
    snmp_version: DEFAULT_SNMP_VERSION,
    snmp_port: 161,
    snmp_community: '',
    snmpv3_username: '',
    snmpv3_auth_type: DEFAULT_SNMP_V3_AUTH_PROTOCOL,
    snmpv3_priv_type: DEFAULT_SNMP_V3_PRIV_PROTOCOL,
    ssh_poll_enabled: false,
    ssh_port: 22,
    enabled: true,
  };
}

const CHART_RANGES = ['1h', '6h', '12h', '24h', '7d', '30d', '90d', '365d'] as const;

interface SiteOption {
  id: number;
  name: string;
}

interface ProbeOption {
  id: number;
  name: string;
}

export function DevicesWorkspace() {
  const { '*': splat } = useParams();
  const deviceId = splat && /^\d+$/.test(splat) ? Number(splat) : null;

  if (deviceId) {
    // Keyed so switching devices resets expanded rows and the chart range
    // instead of querying device B for device A's interface/tunnel.
    return <DeviceDetailView key={deviceId} deviceId={deviceId} />;
  }
  return <DeviceInventoryView />;
}

// ============================================================================
// DEVICE INVENTORY VIEW + TABBED SLIDE-OVER DEVICE EDITOR
// ============================================================================
function DeviceInventoryView() {
  const navigate = useNavigate();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [search, setSearch] = useState('');
  const [lifecycleFilter, setLifecycleFilter] = useState<'active' | 'retired' | 'all'>('active');
  // Fleet list or capabilities, kept in the URL so the view can be linked.
  const [searchParams, setSearchParams] = useSearchParams();
  const inventoryView = searchParams.get('view') === 'capabilities' ? 'capabilities' : 'fleet';
  const setInventoryView = (view: 'fleet' | 'capabilities') =>
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current);
        if (view === 'fleet') next.delete('view');
        else next.set('view', view);
        return next;
      },
      { replace: true },
    );
  // The device whose "No data" cell was opened.
  const [diagDevice, setDiagDevice] = useState<{ id: number; name: string } | null>(null);

  // The list endpoint always returns EVERY device, retired ones included
  // (GetAllDevices is deliberately unscoped), so the lifecycle tabs filter
  // here. An `include_retired` parameter used to be sent; nothing on the
  // server read it, and a caller trusting it would have been wrong.
  const {
    data: devicesList,
    isLoading,
    error: devicesError,
    refetch: refetchDevices,
  } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<DeviceRecord[]>('/admin/api/devices'),
    refetchInterval: 15_000,
  });

  const { data: sitesList } = useQuery({
    queryKey: ['sites'],
    queryFn: () => apiFetch<SiteOption[]>('/admin/api/sites'),
  });

  const { data: probesList } = useQuery({
    queryKey: ['probes'],
    queryFn: () => apiFetch<ProbeOption[]>('/admin/api/probes'),
  });

  /**
   * The live columns of the inventory.
   *
   * The device LIST endpoint carries the device's own configuration but not
   * its telemetry. V1 filled the CPU / memory / session columns from the
   * dashboard composite (`GET /admin/api/dashboard` — its `enrichments` map
   * holds one row per device; internal/api/handlers/handlers_dashboard.go,
   * GetDashboardAll), and the console still exposes it.
   */
  const {
    data: dashboardPayload,
    error: dashboardError,
    isLoading: dashboardLoading,
  } = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => apiFetch<unknown>('/admin/api/dashboard'),
    // The composite aggregates every device's telemetry, so it is refreshed
    // once a minute (V1 fetched it once per list render) and a remount within
    // half a minute reuses the cached answer.
    staleTime: 30_000,
    refetchInterval: 60_000,
  });
  const enrichments = useMemo(() => parseEnrichments(dashboardPayload), [dashboardPayload]);
  // A failed REFRESH keeps the last good numbers on screen; only a load that
  // never produced any is an error cell.
  const liveState: LiveColumnState =
    dashboardPayload !== undefined ? 'ready' : dashboardLoading ? 'loading' : dashboardError ? 'failed' : 'ready';

  const filteredDevices = useMemo(() => {
    const raw = devicesList ?? [];
    return raw.filter((d) => {
      if (lifecycleFilter === 'active' && d.retired_at) return false;
      if (lifecycleFilter === 'retired' && !d.retired_at) return false;
      if (!search.trim()) return true;
      const q = search.toLowerCase();
      return (
        d.name.toLowerCase().includes(q) ||
        d.ip_address.toLowerCase().includes(q) ||
        (d.vendor || '').toLowerCase().includes(q) ||
        (d.model || '').toLowerCase().includes(q) ||
        (d.description || '').toLowerCase().includes(q)
      );
    });
  }, [devicesList, lifecycleFilter, search]);

  // The operator's own role. Two device settings are ADMIN-ONLY on the
  // server (public_visible and api_insecure_tls), so the console has to know
  // the role to show the control at all — and to disable it with a reason
  // rather than hide it.
  const { data: me } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });
  const isAdmin = me?.role === 'admin';
  // Creating, editing and testing a device are OPERATOR actions on the
  // server (they are not in the admin-only route list, so the default
  // applies: a mutation needs the operator role). A viewer's click would
  // only earn a 403, so the controls are disabled with the reason.
  const editGate = roleGate(me?.role, 'operator');
  // The row actions, each gated on the role the server checks: retire and
  // restore are operator routes, the purge is admin-only end to end, and
  // `public_visible` is admin-only inside the device update.
  const retireGate = routeGate(me?.role, 'POST', '/admin/api/devices/:id/retire');
  const restoreGate = routeGate(me?.role, 'POST', '/admin/api/devices/:id/restore');
  const purgeGate = routeGate(me?.role, 'POST', '/admin/api/devices/:id/purge');
  const publicGate = roleGate(me?.role, 'admin');

  /**
   * The purge jobs, for the retired rows' badges and actions.
   *
   * One request for the whole fleet (the running-jobs panel shares it). A
   * job that finishes removes its device: the list is reloaded and says so
   * once, as V1 did.
   */
  const { data: purgeJobsList } = useQuery({
    queryKey: ['purge-jobs'],
    queryFn: () => apiFetch<PurgeJob[] | null>('/admin/api/purge-jobs'),
    refetchInterval: 10_000,
    // Admin-only on the server, the read included.
    enabled: isAdmin,
  });
  const purgeJobs = useMemo(() => latestPurgeJobs(purgeJobsList), [purgeJobsList]);
  const seenPurgeJobs = useRef<Map<number, PurgeJob> | null>(null);
  useEffect(() => {
    if (!purgeJobsList) return;
    const finished = newlyFinishedPurges(seenPurgeJobs.current, purgeJobs);
    seenPurgeJobs.current = purgeJobs;
    if (finished.length === 0) return;
    for (const job of finished) {
      toast({
        title: `"${job.device_name || `device ${job.device_id}`}" permanently deleted`,
        variant: 'success',
      });
    }
    void queryClient.invalidateQueries({ queryKey: ['devices'] });
  }, [purgeJobsList, purgeJobs, queryClient, toast]);

  const [retireTarget, setRetireTarget] = useState<DeviceRecord | null>(null);
  const [purgeTarget, setPurgeTarget] = useState<DeviceRecord | null>(null);
  const [cancelPurgeTarget, setCancelPurgeTarget] = useState<DeviceRecord | null>(null);
  const [alertTarget, setAlertTarget] = useState<DeviceRecord | null>(null);
  // The Public box as clicked, until the server has answered: a failure puts
  // it back.
  const [publicPending, setPublicPending] = useState<Record<number, boolean>>({});

  const retireRowMutation = useMutation({
    mutationFn: (device: DeviceRecord) =>
      apiFetch(`/admin/api/devices/${device.id}/retire`, { method: 'POST' }),
    onSuccess: (_data, device) => {
      toast({ title: `${device.name} retired`, description: 'History is kept; it can be restored.', variant: 'success' });
      setRetireTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['devices'] });
      void queryClient.invalidateQueries({ queryKey: ['device-detail', device.id] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not retire the device', description: err.message, variant: 'error' }),
  });

  const cancelPurgeRowMutation = useMutation({
    mutationFn: (device: DeviceRecord) =>
      apiFetch(`/admin/api/devices/${device.id}/purge/cancel`, { method: 'POST' }),
    onSuccess: (_data, device) => {
      toast({ title: 'Purge cancellation requested', variant: 'info' });
      setCancelPurgeTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['purge-jobs'] });
      void queryClient.invalidateQueries({ queryKey: ['device-purge-job', device.id] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not cancel the purge', description: err.message, variant: 'error' }),
  });

  const publicMutation = useMutation({
    mutationFn: (v: { device: DeviceRecord; publish: boolean }) =>
      apiFetch(`/admin/api/devices/${v.device.id}`, {
        method: 'PUT',
        // Only the one field: the update is partial on the server, and
        // anything else in the body would be a second change.
        body: { public_visible: v.publish },
      }),
    onMutate: (v) => setPublicPending((cur) => ({ ...cur, [v.device.id]: v.publish })),
    onSuccess: async (_data, v) => {
      toast({
        title: v.publish
          ? `${v.device.name} is published on the public dashboard`
          : `${v.device.name} is no longer on the public dashboard`,
        variant: 'success',
      });
      await queryClient.invalidateQueries({ queryKey: ['devices'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Failed to update public visibility', description: err.message, variant: 'error' }),
    // Success or failure, the box goes back to what the list says: the new
    // value after the reload, the old one after a refusal.
    onSettled: (_data, _err, v) =>
      setPublicPending((cur) => {
        const next = { ...cur };
        delete next[v.device.id];
        return next;
      }),
  });

  /**
   * The per-device alert indicator.
   *
   * A device with NO alert-config row inherits the global thresholds and
   * carries no indicator; a row with `alerts_enabled: false` is muted, and
   * any other row is a custom override (V1:
   * cmd/api/static/js/admin-main.js:669-694).
   */
  const alertConfigQueries = useQueries({
    queries: filteredDevices
      .filter((d) => !d.retired_at)
      .map((d) => ({
        queryKey: ['device-alert-config', d.id],
        queryFn: () =>
          apiFetch<DeviceAlertConfigRow>(`/admin/api/devices/${d.id}/alert-config`),
        // One small request per listed device, as V1 made. The override
        // drawer invalidates this key on save, so the answer can stay
        // cached for a while instead of being re-asked on every visit.
        staleTime: 5 * 60_000,
        retry: false,
      })),
  });
  // useQueries returns a NEW array on every render. The indicators are
  // reduced to a string so the map (and the table columns that depend on
  // it) only change when an indicator really does.
  const alertIndicatorKey = alertConfigQueries
    .map((q) => alertIndicator(q.data) ?? '')
    .join(',');
  const alertIndicators = useMemo(() => {
    const map = new Map<number, 'muted' | 'custom'>();
    const indicators = alertIndicatorKey.split(',');
    let idx = 0;
    for (const device of filteredDevices) {
      if (device.retired_at) continue;
      const indicator = indicators[idx];
      if (indicator === 'muted' || indicator === 'custom') map.set(device.id, indicator);
      idx += 1;
    }
    return map;
  }, [filteredDevices, alertIndicatorKey]);

  // Tabbed Device Editor Drawer State (replaces the 1,599px #device-modal)
  const [editorOpen, setEditorOpen] = useState(false);
  const [editorTab, setEditorTab] = useState<'general' | 'snmp' | 'credentials' | 'test'>('general');
  const [editingDevice, setEditingDevice] = useState<Partial<DeviceRecord>>(newDeviceDraft());

  // Step-up secret reveal
  const [revealField, setRevealField] = useState<string | null>(null);
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, string>>({});
  // The OPNsense key and secret as typed, or null while untouched (the
  // inputs then show the revealed credential split in two, or nothing).
  const [opnDraft, setOpnDraft] = useState<OpnsenseCredential | null>(null);

  // The credentials to REMOVE.
  //
  // A secret is stored encrypted and read back masked, so the console
  // cannot tell "unchanged" from "empty" — and an empty value means
  // "leave unchanged" on the server, or a round-trip save would destroy
  // the credential. So removing one is an EXPLICIT request, carried in its
  // own field so it can never be confused with a value.
  const [clearSecretTarget, setClearSecretTarget] = useState<string | null>(null);
  // The device as the editor OPENED it. Once the operator deletes a mask the
  // form can no longer tell "held a credential" from "never had one", and an
  // empty value still leaves a held credential in place on save.
  const [openedDevice, setOpenedDevice] = useState<Partial<DeviceRecord>>({});
  const [pendingClearSecrets, setPendingClearSecrets] = useState<string[]>([]);

  const requestClearSecret = (field: string) => setClearSecretTarget(field);

  const confirmClearSecret = () => {
    if (!clearSecretTarget) return;
    const field = clearSecretTarget;
    setPendingClearSecrets((current) => (current.includes(field) ? current : [...current, field]));
    // The field shows what the save will do: no credential. The revealed
    // value is gone with the stored one.
    setEditingDevice((current) => ({ ...current, [field]: '' }));
    setRevealedSecrets((current) => {
      const next = { ...current };
      delete next[field];
      return next;
    });
    setClearSecretTarget(null);
    toast({
      title: 'The credential will be removed when you save',
      description: 'The device keeps its other settings.',
      variant: 'info',
    });
  };

  /**
   * The edit handler for a credential field.
   *
   * - A REVEALED secret is edited in place. The input shows the revealed
   *   value and the save sends it, so an edit that only reached the form
   *   was invisible and then overwritten by the original on save.
   * - Typing a new value WITHDRAWS a pending Clear for that field: the
   *   operator now wants this value, and the save must not delete it.
   */
  const editSecret = (field: string) => (value: string) => {
    setEditingDevice((current) => ({ ...current, [field]: value }));
    setRevealedSecrets((current) => (field in current ? { ...current, [field]: value } : current));
    setPendingClearSecrets((current) => current.filter((f) => f !== field));
  };

  /**
   * Forget every per-device credential intent.
   *
   * A pending Clear belongs to ONE device. It was once kept across the
   * editor's sessions, so a Clear asked for on device A - even one followed
   * by Cancel - was sent with the next save of device B and wiped B's
   * credential. Every open, every successful save and every close starts
   * clean.
   */
  const resetSecretState = () => {
    setRevealedSecrets({});
    setPendingClearSecrets([]);
    setClearSecretTarget(null);
    setOpnDraft(null);
  };

  /** What the OPNsense key and secret inputs show. */
  const opnShown: OpnsenseCredential =
    opnDraft ??
    (revealedSecrets.api_token !== undefined
      ? splitOpnsenseCredential(revealedSecrets.api_token)
      : { key: '', secret: '' });
  /**
   * An edit of either half. The two are stored as ONE "key:secret" value
   * (what the collector splits for HTTP basic auth), so the combined value
   * goes through the same edit path as any credential: a revealed one is
   * edited in place, and typing withdraws a pending Clear.
   */
  const editOpnsense = (part: keyof OpnsenseCredential) => (value: string) => {
    const next = { ...opnShown, [part]: value };
    setOpnDraft(next);
    editSecret('api_token')(opnsenseCredentialValue(next).value);
  };
  const [testResult, setTestResult] = useState<{ success?: boolean; message?: string } | null>(null);

  // The create whose name a RETIRED device holds: the server answered 409
  // and named the retired device, so the console offers the choice.
  const [nameClash, setNameClash] = useState<RetiredNameClash | null>(null);
  // A restore that was refused because an ACTIVE device holds the name: the
  // operator is asked for a new one.
  const [renameRequest, setRenameRequest] = useState<{
    deviceId: number;
    body: Record<string, unknown>;
    name: string;
  } | null>(null);

  const setEditorOpenState = (open: boolean) => {
    if (!open) resetSecretState();
    setEditorOpen(open);
  };

  const openCreateDrawer = () => {
    setEditingDevice(newDeviceDraft());
    setOpenedDevice({});
    resetSecretState();
    setTestResult(null);
    setEditorTab('general');
    setEditorOpen(true);
  };

  const openEditDrawer = (dev: DeviceRecord) => {
    setEditingDevice({ ...dev });
    setOpenedDevice({ ...dev });
    resetSecretState();
    setTestResult(null);
    setEditorTab('general');
    setEditorOpen(true);
  };

  /**
   * The body the server is sent.
   *
   * Two rules the server enforces and the console has to respect:
   *
   * - A secret the operator REVEALED and then edited lives in
   *   `revealedSecrets`, not in `editingDevice`. Without the merge, a
   *   revealed secret was silently dropped on save.
   * - A secret that is still the server's MASK ("********") means "leave it
   *   alone". Sending the mask back is harmless (the server drops it), but
   *   stripping it makes the intent explicit and keeps the mask out of the
   *   request.
   * - `public_visible` and `api_insecure_tls` are ADMIN-ONLY on the server,
   *   and the server gates on the PRESENCE of the key, not on a change
   *   (handlers_devices.go: "if _, has := updates["public_visible"]; has").
   *   The loaded record carries both, so spreading it would make EVERY
   *   device edit by a non-admin fail with a 403 — the control would be
   *   "gated" by breaking the whole save. They are sent only by an admin.
   */
  const buildSaveBody = (): Record<string, unknown> => {
    const body: Record<string, unknown> = { ...editingDevice, ...revealedSecrets };
    for (const field of SECRET_FIELDS) {
      if (body[field] === SECRET_MASK) delete body[field];
    }
    if (pendingClearSecrets.length > 0) {
      // The EXPLICIT clear. It is its own field so it can never be confused
      // with a value, and a save that does not ask for it leaves the stored
      // credential alone.
      body.clear_secrets = pendingClearSecrets;
      // The cleared fields must not also carry a value: the clear wins, but
      // sending both is asking for two things at once.
      for (const field of pendingClearSecrets) delete body[field];
    }
    if (!isAdmin) {
      // An admin-only field in the body is rejected outright, and the whole
      // update with it. A non-admin's edit of an ordinary field must not
      // carry them.
      delete body.public_visible;
      delete body.api_insecure_tls;
    }
    return body;
  };

  /**
   * What stops a save before it is sent.
   *
   * SSH polling with no username, or with no password at all, saves cleanly
   * and then fails silently on the collector — the operator only finds out
   * when no configuration backup ever arrives. V1 checked both in the form
   * (cmd/api/static/js/admin-main.js:3280-3291). A password the device
   * already holds counts, unless this save removes it.
   */
  const sshProblem = (): string | null => {
    if (!editingDevice.ssh_poll_enabled) return null;
    if (!(editingDevice.ssh_username ?? '').trim()) {
      return 'SSH polling is on, so an SSH username is required.';
    }
    const typed = revealedSecrets.ssh_password ?? editingDevice.ssh_password ?? '';
    const typedNew = typed !== '' && typed !== SECRET_MASK;
    const keepsStored =
      hasStoredCredential(openedDevice.ssh_password) &&
      !pendingClearSecrets.includes('ssh_password');
    if (!typedNew && !keepsStored) {
      return 'SSH polling is on, so an SSH password is required.';
    }
    return null;
  };

  const requestSave = () => {
    // A half-typed OPNsense credential would be stored as "key:" or
    // ":secret" and fail on the collector; V1 refused it here.
    const problem =
      sshProblem() ??
      (editingDevice.vendor === 'opnsense' && opnDraft ? opnsenseCredentialValue(opnDraft).problem : null);
    if (problem) {
      setEditorTab('credentials');
      toast({ title: 'The device was not saved', description: problem, variant: 'error' });
      return;
    }
    saveDeviceMutation.mutate(undefined);
  };

  const saveDeviceMutation = useMutation({
    mutationFn: async (variables?: { reuseName?: boolean }) => {
      const body = buildSaveBody();
      if (editingDevice.id) {
        return apiFetch(`/admin/api/devices/${editingDevice.id}`, {
          method: 'PUT',
          body,
        });
      }
      if (variables?.reuseName) {
        // The create-or-reuse branch of the name-clash choice. The server
        // skips its retired-namesake advisory when this flag is set, so a
        // NEW device can take a retired device's name while the retired one
        // keeps its own history
        // (internal/api/handlers/handlers_devices.go — CreateDevice,
        // `reuse_name`).
        body.reuse_name = true;
      }
      return apiFetch('/admin/api/devices', {
        method: 'POST',
        body,
      });
    },
    onSuccess: () => {
      toast({
        title: editingDevice.id ? 'Device updated' : 'Device created',
        variant: 'success',
      });
      setEditorOpenState(false);
      setNameClash(null);
      queryClient.invalidateQueries({ queryKey: ['devices'] });
    },
    onError: (err: Error) => {
      // A create whose name a RETIRED device holds is not a failure the
      // operator can fix by typing again: the server names the retired
      // device, and the console has to offer the choice.
      const clash = parseRetiredNameClash(err);
      if (clash) {
        setNameClash(clash);
        return;
      }
      toast({ title: 'Failed to save device', description: err.message, variant: 'error' });
    },
  });

  /**
   * The restore of a device whose name clashes.
   *
   * It is used by two paths: the "restore the retired device" branch of the
   * create clash, and the device page's own Restore button. Both can be
   * refused with a 409 because an ACTIVE device holds the name, and both
   * then ask for a new name and re-post the restore with it.
   */
  const restoreMutation = useMutation({
    mutationFn: async (variables: {
      deviceId: number;
      body?: Record<string, unknown>;
      name?: string;
    }) => {
      const body = variables.body ? { ...variables.body } : undefined;
      if (body) {
        // The restore re-enables the device; the server strips `enabled`
        // from the body, and V1 stripped it client-side too.
        delete body.enabled;
      }
      return apiFetch(`/admin/api/devices/${variables.deviceId}/restore`, {
        method: 'POST',
        body,
      });
    },
    onSuccess: () => {
      toast({ title: 'Device restored', variant: 'success' });
      setNameClash(null);
      setRenameRequest(null);
      setEditorOpenState(false);
      queryClient.invalidateQueries({ queryKey: ['devices'] });
    },
    onError: (err: Error, variables) => {
      if (isNameInUseConflict(err)) {
        // The name is held by an ACTIVE device: ask for a new one and
        // re-post the restore with it.
        if (renameRequest) {
          // The dialog is already open: the name just tried is taken too,
          // and without a message the dialog would only seem to do nothing.
          toast({
            title: 'That name is in use as well',
            description: 'Pick a name no active device has.',
            variant: 'error',
          });
        }
        setRenameRequest({
          deviceId: variables.deviceId,
          body: variables.body ?? {},
          name: variables.name ?? editingDevice.name ?? '',
        });
        return;
      }
      toast({
        title: 'Could not restore the device',
        description: err.message,
        variant: 'error',
      });
    },
  });

  const testConnectionMutation = useMutation({
    mutationFn: async () => {
      // The list/detail read paths mask snmp_community as "********", so testing
      // an existing device without revealing it dialed the literal mask and
      // always failed. Prefer the revealed value when the operator has it.
      const body = { ...editingDevice, ...revealedSecrets };
      // An SNMPv3 test does not send the community, so a leftover stored
      // community on a v3 device must not block it.
      const v3 = isSnmpV3(editingDevice.snmp_version);
      if (!v3 && body.snmp_community === SECRET_MASK) {
        throw new Error('Reveal the stored SNMP community first — testing with the mask always fails.');
      }
      // A DELETED mask is the same case: the save keeps the stored community
      // (an empty value leaves it in place), but a test needs the value
      // itself, and an empty one is refused as "required".
      if (!v3 && body.snmp_community === '' && hasStoredCredential(openedDevice.snmp_community)) {
        throw new Error('The stored SNMP community is kept, but a test needs its value — reveal it or type it first.');
      }
      if (!body.ip_address) {
        throw new Error('Enter the management IP address before testing the connection.');
      }
      // The test must dial the device the way the SAVE would configure it.
      // The protocol the select shows is the protocol the collector uses,
      // and the server's test treats an EMPTY protocol as "no auth" — so a
      // form that showed SHA while the state held nothing tested noAuthNoPriv
      // and failed while the saved device would have worked.
      const payload: Record<string, unknown> = {
        ip_address: body.ip_address,
        snmp_port: body.snmp_port ?? 161,
        snmp_version: body.snmp_version ?? DEFAULT_SNMP_VERSION,
        vendor: body.vendor ?? DEFAULT_VENDOR,
        probe_id: body.probe_id ?? null,
      };
      if (isSnmpV3(body.snmp_version)) {
        payload.snmpv3_username = body.snmpv3_username ?? '';
        // The v3 passwords are MASKED on read, exactly like the community
        // string. Dialing the mask would fail for the wrong reason, so the
        // test refuses until the operator reveals the value (or types a new
        // one) — the same rule the community string follows.
        for (const [field, stored] of [
          ['snmpv3_auth_pass', openedDevice.snmpv3_auth_pass],
          ['snmpv3_priv_pass', openedDevice.snmpv3_priv_pass],
        ] as const) {
          const value = body[field];
          const removed = pendingClearSecrets.includes(field);
          if (
            !removed &&
            (value === SECRET_MASK || ((value ?? '') === '' && hasStoredCredential(stored)))
          ) {
            throw new Error(
              `Reveal the stored ${field === 'snmpv3_auth_pass' ? 'auth' : 'privacy'} password first — testing with the mask always fails.`,
            );
          }
          payload[field] = removed ? '' : (value ?? '');
        }
        // The test has to dial the device the way the COLLECTOR will poll
        // it. The collector takes the security level from the passwords and
        // reads an empty protocol as SHA-1 / AES-128; the server's test
        // reads an empty protocol as "no auth". So the test is sent the
        // protocols the collector would resolve — never an empty one next
        // to a password, which tested noAuthNoPriv and failed while the
        // saved device worked.
        const resolved = effectiveSnmpV3({
          authType: body.snmpv3_auth_type,
          privType: body.snmpv3_priv_type,
          hasAuthPass: payload.snmpv3_auth_pass !== '',
          hasPrivPass: payload.snmpv3_priv_pass !== '',
        });
        if (resolved.problem) throw new Error(resolved.problem);
        payload.snmpv3_auth_type = resolved.authType;
        payload.snmpv3_priv_type = resolved.privType;
      } else {
        payload.snmp_community = body.snmp_community ?? '';
      }
      return apiFetch<{ success: boolean; message: string }>('/admin/api/devices/test', {
        method: 'POST',
        body: payload,
      });
    },
    onSuccess: (res) => {
      setTestResult(res);
      if (res?.success) {
        toast({ title: 'SNMP connection verified', description: res.message, variant: 'success' });
      } else {
        toast({ title: 'Connection test failed', description: res?.message, variant: 'error' });
      }
    },
    onError: (err: Error) => {
      setTestResult({ success: false, message: err.message });
    },
  });

  /**
   * Whether the device will HOLD a credential after the save: a typed or
   * revealed value, or a stored one that this save does not remove.
   */
  const willHoldSecret = (field: 'snmpv3_auth_pass' | 'snmpv3_priv_pass'): boolean => {
    if (pendingClearSecrets.includes(field)) return false;
    const value = revealedSecrets[field] ?? editingDevice[field] ?? '';
    if (value !== '') return true;
    return hasStoredCredential(openedDevice[field]);
  };
  // The SNMPv3 settings the collector will derive from the form.
  const snmpV3 = effectiveSnmpV3({
    authType: editingDevice.snmpv3_auth_type,
    privType: editingDevice.snmpv3_priv_type,
    hasAuthPass: willHoldSecret('snmpv3_auth_pass'),
    hasPrivPass: willHoldSecret('snmpv3_priv_pass'),
  });

  const columns = useMemo<ColumnDef<DeviceRecord, unknown>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Firewall / Device',
        cell: ({ row }) => (
          <div>
            <div className="flex items-center gap-2">
              {/*
                The pulsing status dot. V1's device list had one
                (cmd/api/static/js/admin-main.js:533) and V2 had a flat dot
                that never moved.
                */}
              <StatusDot
                state={
                  row.original.retired_at
                    ? 'muted'
                    : row.original.status === 'online'
                      ? 'online'
                      : 'offline'
                }
                label={row.original.retired_at ? 'retired' : row.original.status || 'unknown'}
              />
              {/*
                A real link: Ctrl/middle-click opens the device in a new tab
                and "copy link" works. The click stops here so the row's own
                navigation does not also run.
              */}
              <Link
                to={`/devices/${row.original.id}`}
                onClick={(e) => e.stopPropagation()}
                className="font-semibold text-text underline-offset-2 hover:text-accent-text hover:underline"
              >
                {row.original.name}
              </Link>
              {/*
                The alert indicator. A device whose alerts are DISABLED has
                to be spotable from the list, or a silent device looks like a
                healthy one (V1: cmd/api/static/js/admin-main.js:669-694).
              */}
              {alertIndicators.get(row.original.id) === 'muted' ? (
                <span
                  className="h-2 w-2 rounded-full bg-bg-panel ring-1 ring-border"
                  role="img"
                  title="Alerts are disabled for this device"
                  aria-label="Alerts disabled"
                />
              ) : alertIndicators.get(row.original.id) === 'custom' ? (
                <span
                  className="h-2 w-2 rounded-full bg-accent"
                  role="img"
                  title="This device has its own alert thresholds"
                  aria-label="Custom alert thresholds"
                />
              ) : null}
              {row.original.retired_at && (
                <span
                  className="rounded bg-bg-panel px-1.5 py-0.5 text-[10px] uppercase text-text-faint"
                  title={`Retired ${formatDateTime(row.original.retired_at)} — polling stopped, data preserved`}
                >
                  Retired
                </span>
              )}
              {row.original.retired_at ? <PurgeRowBadge job={purgeJobs.get(row.original.id)} /> : null}
            </div>
            <div className="text-[11px] font-mono text-text-dim pl-4">
              {row.original.ip_address} {row.original.vendor ? `• ${row.original.vendor}` : ''}
            </div>
            {row.original.description ? (
              <div className="max-w-xs truncate pl-4 text-[11px] text-text-faint" title={row.original.description}>
                {row.original.description}
              </div>
            ) : null}
          </div>
        ),
      },
      {
        id: 'probe',
        header: 'Probe',
        cell: ({ row }) => {
          const probe = probeName(row.original);
          return (
            <span className="text-xs text-text-dim">
              {probe ?? <span className="text-text-faint">—</span>}
            </span>
          );
        },
      },
      {
        id: 'site',
        header: 'Site',
        cell: ({ row }) => {
          const site = siteName(row.original);
          return (
            <span className="text-xs text-text-dim">
              {site ?? <span className="text-text-faint">—</span>}
            </span>
          );
        },
      },
      {
        id: 'cpu',
        header: 'CPU',
        cell: ({ row }) => (
          <UsageCell
            enrichment={enrichments[String(row.original.id)]}
            kind="cpu"
            state={row.original.retired_at ? 'retired' : liveState}
            onDiag={() => setDiagDevice(row.original)}
          />
        ),
      },
      {
        id: 'memory',
        header: 'Memory',
        cell: ({ row }) => (
          <UsageCell
            enrichment={enrichments[String(row.original.id)]}
            kind="memory"
            state={row.original.retired_at ? 'retired' : liveState}
            onDiag={() => setDiagDevice(row.original)}
          />
        ),
      },
      {
        id: 'sessions',
        header: 'Sessions',
        cell: ({ row }) => (
          <SessionCell
            enrichment={enrichments[String(row.original.id)]}
            state={row.original.retired_at ? 'retired' : liveState}
            onDiag={() => setDiagDevice(row.original)}
          />
        ),
      },
      {
        accessorKey: 'last_polled',
        header: 'Last Polled',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim">
            {formatRelativeTime(row.original.last_polled)}
          </span>
        ),
      },
      {
        accessorKey: 'public_visible',
        header: 'Public',
        cell: ({ row }) => {
          // The public dashboard is UNAUTHENTICATED, and the column defaults
          // to TRUE. A device that is published has to be visible as such in
          // the list, or "where did that device go from the public board?"
          // has no answer.
          if (row.original.retired_at) {
            return <span className="text-[10px] uppercase text-text-faint">Retired</span>;
          }
          const pending = publicPending[row.original.id];
          const published = pending ?? row.original.public_visible !== false;
          return (
            <PublicToggle
              name={row.original.name}
              published={published}
              busy={pending !== undefined}
              allowed={publicGate.allowed}
              reason={publicGate.reason}
              onToggle={(publish) => publicMutation.mutate({ device: row.original, publish })}
            />
          );
        },
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1.5" onClick={(e) => e.stopPropagation()}>
            <Link
              to={`/devices/${row.original.id}`}
              aria-label={`Inspect ${row.original.name}`}
              className="rounded border border-border bg-bg-panel px-2.5 py-1 text-xs font-medium text-text hover:bg-bg-hover"
            >
              Inspect
            </Link>
            {row.original.retired_at ? (
              <RetiredRowActions
                device={row.original}
                job={purgeJobs.get(row.original.id)}
                restoreGate={restoreGate}
                purgeGate={purgeGate}
                restorePending={restoreMutation.isPending}
                onRestore={() =>
                  restoreMutation.mutate({ deviceId: row.original.id, name: row.original.name })
                }
                onPurge={() => setPurgeTarget(row.original)}
                onCancelPurge={() => setCancelPurgeTarget(row.original)}
              />
            ) : (
              <>
                <SshLaunchLink device={row.original} iconOnly />
                {/* The device's alert overrides (read for anyone; the drawer
                    gates its own save). */}
                <button
                  type="button"
                  onClick={() => setAlertTarget(row.original)}
                  aria-label={`Alert settings for ${row.original.name}`}
                  title="Alert settings"
                  className="rounded border border-border bg-bg-panel p-1.5 text-text-dim hover:text-text"
                >
                  <Bell className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => openEditDrawer(row.original)}
                  disabled={!editGate.allowed}
                  aria-label="Edit device"
                  className="rounded border border-border bg-bg-panel p-1.5 text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-50"
                  title={editGate.reason ?? 'Edit device'}
                >
                  <Edit3 className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setRetireTarget(row.original)}
                  disabled={!retireGate.allowed}
                  aria-label={`Retire ${row.original.name}`}
                  title={retireGate.reason ?? 'Retire device (keeps history)'}
                  className="rounded border border-sig-warn/40 bg-sig-warn/10 p-1.5 text-sig-warn-text hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Archive className="h-3.5 w-3.5" />
                </button>
              </>
            )}
          </div>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [
      navigate,
      enrichments,
      alertIndicators,
      liveState,
      editGate.allowed,
      editGate.reason,
      purgeJobs,
      publicPending,
      publicGate.allowed,
      publicGate.reason,
      retireGate.allowed,
      retireGate.reason,
      restoreGate.allowed,
      restoreGate.reason,
      purgeGate.allowed,
      purgeGate.reason,
      restoreMutation.isPending,
    ]
  );

  const drawerTabs: DrawerTab[] = [
    { id: 'general', label: 'General & Site' },
    { id: 'snmp', label: 'SNMP Polling' },
    { id: 'credentials', label: 'SSH & API Keys' },
    { id: 'test', label: 'Test Connection' },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
            <Server className="h-3.5 w-3.5" />
            Infrastructure / Firewalls & Devices
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            Firewall & Network Device Fleet ({filteredDevices.length})
          </h1>
          <p className="text-xs text-text-dim mt-0.5">
            Click any device row to open the inline 7-tab telemetry, interface, VPN, and configuration diff workspace.
          </p>
        </div>

        <button
          type="button"
          onClick={openCreateDrawer}
          disabled={!editGate.allowed}
          title={editGate.reason}
          className="flex items-center gap-1.5 rounded-md bg-accent px-3.5 py-2 text-xs font-semibold text-on-accent hover:opacity-90 self-start disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Plus className="h-4 w-4" />
          Add Firewall / Device
        </button>
      </div>

      {/*
        The fleet list, or which devices can report each log-derived feature.
        The capability endpoints are admin-only on the server.
      */}
      <div
        role="tablist"
        aria-label="Device views"
        className="flex items-center gap-1 self-start rounded-lg border border-border bg-bg-panel p-1"
      >
        {(
          [
            ['fleet', 'Fleet'],
            ['capabilities', 'Capabilities'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={inventoryView === id}
            onClick={() => setInventoryView(id)}
            className={cn(
              'rounded-md px-3 py-1 text-xs font-medium transition-colors',
              inventoryView === id
                ? 'border border-border bg-bg-card text-text shadow-xs'
                : 'text-text-dim hover:text-text',
            )}
          >
            {label}
          </button>
        ))}
      </div>

      {inventoryView === 'capabilities' ? (
        <FleetCapabilitiesView isAdmin={isAdmin} sessionKnown={me !== undefined} />
      ) : (
        <>
        {/* Filter & Search Bar */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="h-3.5 w-3.5 text-text-faint absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by hostname, IP, vendor, or model..."
              className="w-full rounded-md border border-border bg-bg-card pl-8 pr-3 py-1.5 text-xs text-text focus:border-accent focus:outline-hidden"
            />
          </div>

          <div className="flex items-center gap-1 rounded-lg bg-bg-panel p-1 border border-border self-start">
            {(['active', 'retired', 'all'] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setLifecycleFilter(mode)}
                className={cn(
                  'rounded-md px-3 py-1 text-xs font-medium capitalize transition-colors',
                  lifecycleFilter === mode
                    ? 'bg-bg-card text-text shadow-xs border border-border'
                    : 'text-text-dim hover:text-text'
                )}
              >
                {mode}
              </button>
            ))}
          </div>
        </div>

        <PurgeJobsPanel isAdmin={isAdmin} />

        <ResponsiveDataView
          data={filteredDevices}
          columns={columns}
          isLoading={isLoading}
          // A failed load is an error with a Retry, not an empty fleet. Only a
          // load with nothing to show: the list refreshes every 15 s, and one
          // failed refresh must not replace the list the operator is reading.
          isError={Boolean(devicesError) && !devicesList}
          error={devicesError}
          onRetry={() => void refetchDevices()}
          onRowClick={(dev) => navigate(`/devices/${dev.id}`)}
          emptyTitle={
            search.trim()
              ? 'No matching firewall devices.'
              : lifecycleFilter === 'retired'
                ? 'No retired devices.'
                : lifecycleFilter === 'active' && (devicesList ?? []).some((d) => d.retired_at)
                  ? 'No active devices — see the Retired tab.'
                  : 'No firewall devices yet.'
          }
          renderMobileCard={(dev) => {
            const enrichment = enrichments[String(dev.id)];
            const state: LiveColumnState = dev.retired_at ? 'retired' : liveState;
            const indicator = alertIndicators.get(dev.id);
            const probe = probeName(dev);
            const site = siteName(dev);
            return (
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <StatusDot
                      state={dev.retired_at ? 'muted' : dev.status === 'online' ? 'online' : 'offline'}
                      label={dev.retired_at ? 'retired' : dev.status || 'unknown'}
                    />
                    <span className="truncate font-semibold text-sm text-text">{dev.name}</span>
                    {indicator ? (
                      <span className="shrink-0 rounded bg-bg-panel px-1.5 py-0.5 text-[10px] uppercase text-text-faint">
                        {indicator === 'muted' ? 'Alerts off' : 'Custom alerts'}
                      </span>
                    ) : null}
                    {/* The purge state the table row shows beside the name. */}
                    {dev.retired_at ? <PurgeRowBadge job={purgeJobs.get(dev.id)} /> : null}
                  </div>
                  <span className="shrink-0 font-mono text-xs text-text-dim">{dev.ip_address}</span>
                </div>
                <div className="text-xs text-text-dim">
                  {/*
                    No Edit button here: the card already carries the row's
                    actions column (Inspect, Edit device), so a second Edit made
                    two controls for one action on every phone-width card.
                  */}
                  <span>
                    {dev.vendor || 'generic'}
                    {dev.retired_at
                      ? ` • retired ${formatDateTime(dev.retired_at)}`
                      : dev.status
                        ? ` • ${dev.status}`
                        : ''}
                  </span>
                </div>
                {dev.description ? (
                  <div className="text-[11px] text-text-faint">{dev.description}</div>
                ) : null}
                {/*
                  The columns the table has and the card did not: which probe
                  and site the device belongs to, its live CPU / memory /
                  sessions, when it was last polled and whether it is published.
                */}
                <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px]">
                  <MobileFact label="Probe">{probe ?? '—'}</MobileFact>
                  <MobileFact label="Site">{site ?? '—'}</MobileFact>
                  <MobileFact label="CPU">
                    <UsageCell
                      enrichment={enrichment}
                      kind="cpu"
                      state={state}
                      onDiag={() => setDiagDevice(dev)}
                    />
                  </MobileFact>
                  <MobileFact label="Memory">
                    <UsageCell
                      enrichment={enrichment}
                      kind="memory"
                      state={state}
                      onDiag={() => setDiagDevice(dev)}
                    />
                  </MobileFact>
                  <MobileFact label="Sessions">
                    <SessionCell
                      enrichment={enrichment}
                      state={state}
                      onDiag={() => setDiagDevice(dev)}
                    />
                  </MobileFact>
                  <MobileFact label="Last polled">{formatRelativeTime(dev.last_polled)}</MobileFact>
                  {!dev.retired_at ? (
                    // The same one-click switch as the table's Public column,
                    // not a read-only label: a phone operator can change it too.
                    <MobileFact label="Public dashboard">
                      <PublicToggle
                        name={dev.name}
                        published={publicPending[dev.id] ?? dev.public_visible !== false}
                        busy={publicPending[dev.id] !== undefined}
                        allowed={publicGate.allowed}
                        reason={publicGate.reason}
                        onToggle={(publish) => publicMutation.mutate({ device: dev, publish })}
                      />
                    </MobileFact>
                  ) : null}
                </dl>
              </div>
            );
          }}
        />
        </>
      )}

      <DeviceDiagDrawer device={diagDevice} onClose={() => setDiagDevice(null)} />

      {/* Tabbed Slide-Over Drawer (replaces the 1,599px #device-modal) */}
      <SlideOverDrawer
        open={editorOpen}
        onOpenChange={setEditorOpenState}
        title={editingDevice.id ? `Edit Device: ${editingDevice.name}` : 'Add Firewall / Device'}
        subtitle="Tabbed device configuration with encrypted credential management."
        size="xl"
        tabs={drawerTabs}
        activeTab={editorTab}
        onTabChange={(id) => setEditorTab(id as typeof editorTab)}
        footer={
          <div className="flex items-center justify-between w-full">
            <button
              type="button"
              onClick={() => testConnectionMutation.mutate()}
              disabled={testConnectionMutation.isPending || !editGate.allowed}
              title={editGate.reason}
              className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5 text-accent" />
              {testConnectionMutation.isPending ? 'Testing…' : 'Test SNMP'}
            </button>
            <div className="flex items-center gap-2">
              <Button  variant="secondary"
                type="button"
                onClick={() => setEditorOpenState(false)}
                
              >
                Cancel
              </Button>
              <Button  className="px-4"
                type="button"
                disabled={
                  !editingDevice.name ||
                  !editingDevice.ip_address ||
                  saveDeviceMutation.isPending ||
                  !editGate.allowed
                }
                onClick={requestSave}
                title={editGate.reason}
              >
                {saveDeviceMutation.isPending ? 'Saving…' : 'Save Device'}
              </Button>
            </div>
          </div>
        }
      >
        {editorTab === 'general' && (
          <div className="space-y-4">
            {/*
              The device's identity, read-only and only on an existing
              device (the server assigns it). An operator who sets up the far
              end of a tunnel by hand needs it: a new IPSec tunnel defaults
              its IKE ID to fwm-<uuid>.
            */}
            {editingDevice.id && editingDevice.uuid ? (
              <DeviceUuid
                uuid={editingDevice.uuid}
                hint="Read-only. New IPSec tunnels default their IKE ID to fwm-<this UUID>."
              />
            ) : null}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <Field label="Device Name / Hostname">
                  <Input
                    type="text"
                    value={editingDevice.name ?? ''}
                    onChange={(e) => setEditingDevice((p) => ({ ...p, name: e.target.value }))}
                    placeholder="fw-dc1-edge01"
                   
                  />
                </Field>
              </div>
              <div>
                <Field label="Management IP Address">
                  <Input mono
                    type="text"
                    value={editingDevice.ip_address ?? ''}
                    onChange={(e) => setEditingDevice((p) => ({ ...prevIp(p, e.target.value) }))}
                    placeholder="10.0.1.1"
                   
                  />
                </Field>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div>
                <Field label="Vendor Profile">
                  <Select
                    value={editingDevice.vendor ?? DEFAULT_VENDOR}
                    onChange={(e) => setEditingDevice((p) => ({ ...p, vendor: e.target.value }))}
                   
                  >
                    {/*
                      The vendors the SERVER accepts, and no others: the API
                      validates the vendor against an allow-list and answers
                      400 for anything outside it (internal/api/handlers/
                      handlers.go — validVendors / isValidVendor, ~:399-418).
                      The list lives in one place, pinned to the Go map by
                      ui-v2/src/lib/device-vendors.test.ts.
                    */}
                    {DEVICE_VENDORS.map((v) => (
                      <option key={v.value} value={v.value}>
                        {v.label}
                      </option>
                    ))}
                  </Select>
                </Field>
              </div>
              <div>
                <Field label="Site Assignment">
                  <Select
                    value={editingDevice.site_id ?? ''}
                    onChange={(e) =>
                      setEditingDevice((p) => ({
                        ...p,
                        site_id: e.target.value ? Number(e.target.value) : null,
                      }))
                    }
                   
                  >
                    <option value="">Unassigned (Global)</option>
                    {(sitesList ?? []).map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name}
                      </option>
                    ))}
                  </Select>
                </Field>
              </div>
              <div>
                <Field label="Collector Probe">
                  <Select
                    value={editingDevice.probe_id ?? ''}
                    onChange={(e) =>
                      setEditingDevice((p) => ({
                        ...p,
                        probe_id: e.target.value ? Number(e.target.value) : null,
                      }))
                    }
                   
                  >
                    {/*
                      NOT "Direct (Primary Server)". The primary server has
                      not polled devices since v0.11.74
                      (cmd/poller/main.go:1323-1327): a device with no probe
                      has NO collector assigned and is not monitored
                      (:1360-1368). V1's option was plain "None"
                      (cmd/api/static/js/admin-main.js:755), and the label
                      here says what the choice really means.
                    */}
                    <option value="">None — not monitored (assign a collector)</option>
                    {(probesList ?? []).map((pr) => (
                      <option key={pr.id} value={pr.id}>
                        {pr.name}
                      </option>
                    ))}
                  </Select>
                </Field>
              </div>
            </div>

            {/*
              The warning for a device that is saved without a collector.
              It is not monitored, and the operator has to be told that
              before the save, not after the first empty dashboard.
            */}
            {!editingDevice.probe_id ? (
              <div
                role="alert"
                className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 p-3 text-[11px] text-sig-warn-text"
              >
                <span className="font-semibold">This device will not be monitored.</span> No
                collector probe is assigned, and the primary server does not poll devices on its
                own — assign a probe to collect SNMP telemetry for it.
              </div>
            ) : null}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <Field label="Location">
                  <Input
                    type="text"
                    value={editingDevice.location ?? ''}
                    onChange={(e) => setEditingDevice((p) => ({ ...p, location: e.target.value }))}
                    placeholder="e.g. DC1 Rack 12"
                   
                  />
                </Field>
              </div>
            </div>

            <Field label="Description" hint="Shown under the device name in the inventory.">
              <Textarea
                rows={2}
                // The server refuses more than 1000 characters
                // (handlers_devices.go — stringLimits).
                maxLength={1000}
                value={editingDevice.description ?? ''}
                onChange={(e) => setEditingDevice((p) => ({ ...p, description: e.target.value }))}
                placeholder="What this device is for, who owns it…"
              />
            </Field>

            {/*
              The WAN link speed the public dashboard sizes utilisation
              against (V1's select; 0 = auto-detect).
            */}
            <Field label="WAN Speed" hint="The link speed utilisation is measured against.">
              <Select
                value={String(editingDevice.wan_speed_mbps ?? DEFAULT_WAN_SPEED_MBPS)}
                onChange={(e) =>
                  setEditingDevice((p) => ({ ...p, wan_speed_mbps: Number(e.target.value) }))
                }
              >
                {wanSpeedOptions(editingDevice.wan_speed_mbps).map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </Select>
            </Field>

            {/*
              The public-dashboard visibility. The column DEFAULTS TO TRUE, so
              a device is published to the unauthenticated public dashboard
              unless an operator says otherwise - and until the console had a
              control for it, there was no way to say otherwise at all.
              Admin only on the server.
            */}
            <label
              className={cn(
                'flex items-start gap-2 text-xs',
                isAdmin ? 'text-text' : 'text-text-faint',
              )}
            >
              <input
                type="checkbox"
                checked={editingDevice.public_visible !== false}
                disabled={!isAdmin}
                onChange={(e) =>
                  setEditingDevice((p) => ({ ...p, public_visible: e.target.checked }))
                }
                className="mt-0.5 h-4 w-4 rounded accent-accent"
              />
              <span>
                Show on the public dashboard
                <span className="block text-[10px] text-text-faint">
                  The public dashboard is UNAUTHENTICATED. The device is published
                  unless this is cleared.
                  {!isAdmin ? ' Admin only.' : ''}
                </span>
              </span>
            </label>

            <label className="flex items-center gap-2 text-xs text-text pt-2">
              <input
                type="checkbox"
                checked={editingDevice.enabled !== false}
                onChange={(e) => setEditingDevice((p) => ({ ...p, enabled: e.target.checked }))}
                className="h-4 w-4 rounded accent-accent"
              />
              Enable active SNMP & telemetry polling for this device
            </label>
          </div>
        )}

        {editorTab === 'snmp' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <Field label="SNMP Version">
                  <Select
                    value={editingDevice.snmp_version ?? DEFAULT_SNMP_VERSION}
                    onChange={(e) => setEditingDevice((p) => ({ ...p, snmp_version: e.target.value }))}
                   
                  >
                    {/*
                      The three versions the server accepts: '1', '2c' and
                      '3' (internal/api/handlers/handlers_devices.go —
                      prepareDeviceUpdates, ~:325-330). The list lives in
                      ui-v2/src/lib/snmp-options.ts, pinned to the Go code.
                    */}
                    {SNMP_VERSIONS.map((v) => (
                      <option key={v.value} value={v.value}>
                        {v.label}
                      </option>
                    ))}
                  </Select>
                </Field>
              </div>
              <div>
                <Field label="SNMP UDP Port">
                  <Input mono
                    type="number"
                    value={editingDevice.snmp_port ?? 161}
                    onChange={(e) => setEditingDevice((p) => ({ ...p, snmp_port: Number(e.target.value) }))}
                   
                  />
                </Field>
              </div>
            </div>

            {!isSnmpV3(editingDevice.snmp_version) ? (
              <DeviceSecretField
                label="SNMP v2c Community String"
                field="snmp_community"
                editingDevice={editingDevice}
                openedDevice={openedDevice}
                revealedSecrets={revealedSecrets}
                pendingClear={pendingClearSecrets.includes('snmp_community')}
                onChange={editSecret('snmp_community')}
                onReveal={setRevealField}
                onClear={requestClearSecret}
                canClear={isAdmin}
                canReveal={isAdmin}
              />
            ) : (
              <div className="space-y-3">
                <div>
                  <Field label="SNMPv3 Username">
                    <Input mono
                      type="text"
                      value={editingDevice.snmpv3_username ?? ''}
                      onChange={(e) =>
                        setEditingDevice((p) => ({ ...p, snmpv3_username: e.target.value }))
                      }
                     
                    />
                  </Field>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <DeviceSecretField
                    label="Auth Password"
                    field="snmpv3_auth_pass"
                    editingDevice={editingDevice}
                    openedDevice={openedDevice}
                    revealedSecrets={revealedSecrets}
                    pendingClear={pendingClearSecrets.includes('snmpv3_auth_pass')}
                    onChange={editSecret('snmpv3_auth_pass')}
                    onReveal={setRevealField}
                    onClear={requestClearSecret}
                    canClear={isAdmin}
                    canReveal={isAdmin}
                    hint="Leave empty to poll without authentication."
                  />
                  <DeviceSecretField
                    label="Priv Password"
                    field="snmpv3_priv_pass"
                    editingDevice={editingDevice}
                    openedDevice={openedDevice}
                    revealedSecrets={revealedSecrets}
                    pendingClear={pendingClearSecrets.includes('snmpv3_priv_pass')}
                    onChange={editSecret('snmpv3_priv_pass')}
                    onReveal={setRevealField}
                    onClear={requestClearSecret}
                    canClear={isAdmin}
                    canReveal={isAdmin}
                    hint="Leave empty to poll without privacy. Needs an auth password."
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <Field label="Auth Protocol">
                      <Select
                        value={editingDevice.snmpv3_auth_type ?? DEFAULT_SNMP_V3_AUTH_PROTOCOL}
                        onChange={(e) =>
                          setEditingDevice((p) => ({ ...p, snmpv3_auth_type: e.target.value }))
                        }
                       
                      >
                        {/*
                          The protocols the collector accepts: MD5, SHA,
                          SHA224, SHA256, SHA384 and SHA512; the empty option
                          is the collector's default, SHA-1
                          (internal/config/config.go — SNMPConfig.V3AuthProto,
                          ~:995-1013). The list lives in
                          ui-v2/src/lib/snmp-options.ts, pinned to the Go
                          code, and a stored protocol the list does not offer
                          is kept rather than rewritten.
                        */}
                        {authProtocolOptions(editingDevice.snmpv3_auth_type).map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  </div>
                  <div>
                    <Field label="Priv Protocol">
                      <Select
                        value={editingDevice.snmpv3_priv_type ?? DEFAULT_SNMP_V3_PRIV_PROTOCOL}
                        onChange={(e) =>
                          setEditingDevice((p) => ({ ...p, snmpv3_priv_type: e.target.value }))
                        }
                       
                      >
                        {/*
                          DES, AES, AES192 and AES256
                          (internal/config/config.go — SNMPConfig.V3PrivProto,
                          ~:1015-1027). The empty option is the collector's
                          default, AES-128 — see lib/snmp-options.ts.
                        */}
                        {privProtocolOptions(editingDevice.snmpv3_priv_type).map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  </div>
                </div>
                {/*
                  What the collector will really do with these settings. The
                  security level follows the PASSWORDS, not the protocol
                  names, so "no authentication" is chosen by leaving the
                  passwords empty — and Test Connection is sent the same
                  resolved settings, so the test and the saved device agree.
                */}
                <div
                  className={cn(
                    'rounded-lg border p-3 text-[11px]',
                    snmpV3.problem
                      ? 'border-sig-warn/40 bg-sig-warn/10 text-sig-warn-text'
                      : 'border-border bg-bg-panel/40 text-text-dim',
                  )}
                  data-testid="snmpv3-effective"
                >
                  <p>{snmpV3.problem ?? describeSnmpV3(snmpV3)}</p>
                  <p className="mt-1 text-text-faint">
                    The security level follows the passwords: no auth password means no
                    authentication, an auth password alone means authNoPriv, and both passwords
                    mean authPriv.
                  </p>
                </div>
              </div>
            )}
          </div>
        )}

        {editorTab === 'credentials' && (
          <div className="space-y-4">
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={Boolean(editingDevice.ssh_poll_enabled)}
                onChange={(e) => setEditingDevice((p) => ({ ...p, ssh_poll_enabled: e.target.checked }))}
                className="h-4 w-4 rounded accent-accent"
              />
              Enable SSH / REST API Configuration Backup & IPSec Provisioning
            </label>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <Field label="SSH Username">
                  <Input mono
                    type="text"
                    value={editingDevice.ssh_username ?? ''}
                    onChange={(e) => setEditingDevice((p) => ({ ...p, ssh_username: e.target.value }))}
                   
                  />
                </Field>
              </div>
              <div>
                <Field label="SSH Port">
                  <Input mono
                    type="number"
                    value={editingDevice.ssh_port ?? 22}
                    onChange={(e) => setEditingDevice((p) => ({ ...p, ssh_port: Number(e.target.value) }))}
                   
                  />
                </Field>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <DeviceSecretField
                label="SSH Password"
                field="ssh_password"
                editingDevice={editingDevice}
                openedDevice={openedDevice}
                revealedSecrets={revealedSecrets}
                pendingClear={pendingClearSecrets.includes('ssh_password')}
                onChange={editSecret('ssh_password')}
                onReveal={setRevealField}
                onClear={requestClearSecret}
                canClear={isAdmin}
                canReveal={isAdmin}
                hint="Used for the configuration backup and the IPSec provisioning path."
              />
              <div>
                <Field label="SSH Poll Interval (seconds)">
                  <Input mono
                    type="number"
                    min={0}
                    value={editingDevice.ssh_poll_interval ?? 900}
                    onChange={(e) =>
                      setEditingDevice((p) => ({ ...p, ssh_poll_interval: Number(e.target.value) }))
                    }
                   
                  />
                </Field>
                <p className="mt-1 text-[10px] text-text-faint">
                  0 disables the interval. The server default is 900.
                </p>
              </div>
            </div>

            {!apiVendor(editingDevice.vendor) &&
            !hasStoredCredential(openedDevice.api_token) ? (
              // Only FortiGate and OPNsense have a REST API driver; for
              // any other vendor a token would be stored and never used.
              <p className="border-t border-border pt-4 text-[11px] text-text-faint">
                Config automation over a REST API is available for FortiGate and OPNsense devices.
              </p>
            ) : (
            <div className="border-t border-border pt-4 space-y-4">
              <div>
                <h3 className="text-xs font-semibold text-text">Config Automation (REST API)</h3>
                <p className="text-[11px] text-text-faint">
                  {apiSetupHint(editingDevice.vendor)}
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <Field label="API Port">
                    <Input mono
                      type="number"
                      value={editingDevice.api_port ?? 443}
                      onChange={(e) => setEditingDevice((p) => ({ ...p, api_port: Number(e.target.value) }))}
                     
                    />
                  </Field>
                </div>
                {editingDevice.vendor === 'opnsense' ? null : (
                  <DeviceSecretField
                    label="API Token"
                    field="api_token"
                    editingDevice={editingDevice}
                    openedDevice={openedDevice}
                    revealedSecrets={revealedSecrets}
                    pendingClear={pendingClearSecrets.includes('api_token')}
                    onChange={editSecret('api_token')}
                    onReveal={setRevealField}
                    onClear={requestClearSecret}
                    canClear={isAdmin}
                    canReveal={isAdmin}
                  />
                )}
              </div>

              {editingDevice.vendor === 'opnsense' ? (
                <OpnsenseCredentialFields
                  shown={opnShown}
                  stored={
                    revealedSecrets.api_token !== undefined ||
                    (hasStoredCredential(openedDevice.api_token) &&
                      !pendingClearSecrets.includes('api_token'))
                  }
                  revealed={revealedSecrets.api_token !== undefined}
                  canEdit={Boolean(editingDevice.id)}
                  pendingClear={pendingClearSecrets.includes('api_token')}
                  problem={opnDraft ? opnsenseCredentialValue(opnDraft).problem : null}
                  onKey={editOpnsense('key')}
                  onSecret={editOpnsense('secret')}
                  onReveal={() => setRevealField('api_token')}
                  onClear={() => requestClearSecret('api_token')}
                  canReveal={isAdmin}
                  canClear={isAdmin}
                />
              ) : null}

              <label
                className={cn(
                  'flex items-start gap-2 text-xs',
                  isAdmin ? 'text-text' : 'text-text-faint',
                )}
              >
                <input
                  type="checkbox"
                  checked={Boolean(editingDevice.api_insecure_tls)}
                  disabled={!isAdmin}
                  onChange={(e) =>
                    setEditingDevice((p) => ({ ...p, api_insecure_tls: e.target.checked }))
                  }
                  className="mt-0.5 h-4 w-4 rounded accent-accent"
                />
                <span>
                  Allow a self-signed TLS certificate
                  {!isAdmin ? (
                    <span className="block text-[10px] text-text-faint">
                      Admin only.
                    </span>
                  ) : null}
                </span>
              </label>
            </div>
            )}
          </div>
        )}

        {editorTab === 'test' && (
          <div className="space-y-4">
            <p className="text-xs text-text-dim">
              Verify SNMP reachability and system OID response before saving changes.
            </p>
            <button
              type="button"
              onClick={() => testConnectionMutation.mutate()}
              disabled={testConnectionMutation.isPending || !editGate.allowed}
              title={editGate.reason}
              className="flex items-center gap-2 rounded-md bg-accent px-4 py-2 text-xs font-semibold text-on-accent hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {testConnectionMutation.isPending ? 'Dialing device…' : 'Run Live SNMP Check'}
            </button>
            {testResult && (
              <div
                className={cn(
                  'rounded-lg border p-3 text-xs flex items-start gap-2',
                  testResult.success
                    ? 'border-sig-ok/40 bg-sig-ok/10 text-sig-ok-text'
                    : 'border-sig-crit/40 bg-sig-crit/10 text-sig-crit-text'
                )}
              >
                {testResult.success ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
                ) : (
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                )}
                <div>{testResult.message}</div>
              </div>
            )}
          </div>
        )}
      </SlideOverDrawer>

      {/* Step-Up Auth for Secret Reveal */}
      <StepUpAuthDialog
        open={Boolean(revealField)}
        onOpenChange={(open) => {
          if (!open) setRevealField(null);
        }}
        title="Reveal Stored Device Credential"
        description="Decrypting a stored device credential requires admin password verification and is recorded in the audit log."
        confirmLabel="Decrypt & Reveal"
        // The server re-verifies the CALLER'S OWN password AND, when the
        // account has 2FA, the authenticator code
        // (internal/api/handlers/handlers_devices.go — RevealDeviceSecret →
        // reauthCaller → reauthTOTP). Without this prop the dialog never
        // showed the code field, so every reveal by a 2FA admin was refused
        // with a 403.
        totpEnabled={me?.totp_enabled}
        onConfirm={async ({ password, totp_code }) => {
          if (!editingDevice.id || !revealField) return;
          const res = await apiFetch<{ secret: string }>(
            `/admin/api/devices/${editingDevice.id}/reveal-secret`,
            {
              method: 'POST',
              body: { field: revealField, password, totp_code },
            }
          );
          if (res?.secret) {
            setRevealedSecrets((prev) => ({ ...prev, [revealField]: res.secret }));
            // The OPNsense pair shows the revealed credential, not a draft.
            if (revealField === 'api_token') setOpnDraft(null);
            // Revealing a credential means keeping it: the field now shows
            // it, so a pending Clear for it must not remove it on save.
            setPendingClearSecrets((current) => current.filter((f) => f !== revealField));
          }
          setRevealField(null);
        }}
      />

      <ConfirmDialog
        open={clearSecretTarget !== null}
        onOpenChange={(open) => {
          if (!open) setClearSecretTarget(null);
        }}
        title="Remove the stored credential?"
        description="The credential is deleted from the device. Any collector or integration using it stops working until a new one is entered."
        confirmLabel="Remove it"
        destructive
        onConfirm={confirmClearSecret}
      />

      {/*
        The name clash. A create whose name a RETIRED device holds is
        refused with a 409 that names the retired device, and the operator
        chooses: restore it (same id, history reattaches) or create a NEW
        device that reuses the name (`reuse_name: true`, so the retired one
        keeps its own history). Cancel leaves the form open.
      */}
      <NameClashDialog
        open={nameClash !== null}
        onOpenChange={(open) => {
          if (!open) setNameClash(null);
        }}
        clash={nameClash}
        deviceName={editingDevice.name ?? ''}
        pending={restoreMutation.isPending || saveDeviceMutation.isPending}
        onRestore={() => {
          if (!nameClash) return;
          restoreMutation.mutate({
            deviceId: nameClash.retiredDeviceId,
            body: buildSaveBody(),
            name: editingDevice.name ?? '',
          });
        }}
        onCreateNew={() => {
          saveDeviceMutation.mutate({ reuseName: true });
        }}
      />

      {/*
        The rename a restore has to be given when an ACTIVE device holds the
        name.
      */}
      <RenameOnRestoreDialog
        open={renameRequest !== null}
        onOpenChange={(open) => {
          if (!open) setRenameRequest(null);
        }}
        defaultName={defaultRestoreName(renameRequest?.name)}
        pending={restoreMutation.isPending}
        onConfirm={(newName) => {
          if (!renameRequest) return;
          restoreMutation.mutate({
            deviceId: renameRequest.deviceId,
            body: { ...renameRequest.body, name: newName },
            name: newName,
          });
        }}
      />

      {/* The row actions' confirmations and dialogs. */}
      <ConfirmDialog
        open={retireTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRetireTarget(null);
        }}
        title={`Retire ${retireTarget?.name ?? 'this device'}?`}
        description="Polling stops within a few minutes. All history is kept, and the device can be restored later."
        confirmLabel="Retire"
        destructive
        pending={retireRowMutation.isPending}
        onConfirm={() => retireTarget && retireRowMutation.mutate(retireTarget)}
      />
      <CancelPurgeConfirm
        open={cancelPurgeTarget !== null}
        onOpenChange={(open) => {
          if (!open) setCancelPurgeTarget(null);
        }}
        pending={cancelPurgeRowMutation.isPending}
        onConfirm={() => cancelPurgeTarget && cancelPurgeRowMutation.mutate(cancelPurgeTarget)}
      />
      {purgeTarget ? (
        <PurgeDeviceDialog
          open
          onOpenChange={(open) => {
            if (!open) setPurgeTarget(null);
          }}
          deviceId={purgeTarget.id}
          deviceName={purgeTarget.name}
          totpEnabled={me?.totp_enabled}
        />
      ) : null}
      {alertTarget ? (
        <AlertConfigDrawer
          open
          onOpenChange={(open) => {
            if (!open) setAlertTarget(null);
          }}
          scope="device"
          id={alertTarget.id}
          name={alertTarget.name}
          // The Event Profile is assigned through an ADMIN-ONLY endpoint.
          canAssignEventProfile={isAdmin}
        />
      ) : null}
    </div>
  );
}

/** The purge state on a retired device's row (none for no job or a finished one). */
function PurgeRowBadge({ job }: { job: PurgeJob | undefined }) {
  const badge = purgeBadge(job);
  if (!badge) return null;
  return (
    <span
      className={cn(
        'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
        badge.tone === 'crit' ? 'bg-sig-crit/15 text-sig-crit-text' : 'bg-bg-panel text-text-dim',
      )}
      title={badge.title}
    >
      {badge.label}
      <span className="sr-only"> — {badge.title}</span>
    </span>
  );
}

/**
 * A retired row's actions, as V1 had them on the list: while a purge runs,
 * only "Cancel purge"; otherwise Restore and Delete permanently.
 */
function RetiredRowActions({
  device,
  job,
  restoreGate,
  purgeGate,
  restorePending,
  onRestore,
  onPurge,
  onCancelPurge,
}: {
  device: DeviceRecord;
  job: PurgeJob | undefined;
  restoreGate: { allowed: boolean; reason?: string };
  purgeGate: { allowed: boolean; reason?: string };
  restorePending: boolean;
  onRestore: () => void;
  onPurge: () => void;
  onCancelPurge: () => void;
}) {
  if (job && purgeJobActive(job.status)) {
    return job.status === 'cancelling' ? (
      <span className="text-[10px] uppercase text-text-faint">Cancelling…</span>
    ) : (
      <button
        type="button"
        onClick={onCancelPurge}
        disabled={!purgeGate.allowed}
        title={purgeGate.reason ?? `Stop the running purge — ${purgeProgressText(job)}`}
        aria-label={`Cancel the purge of ${device.name}`}
        className="rounded border border-sig-crit/40 bg-sig-crit/10 px-2 py-1 text-[11px] font-medium text-sig-crit-text disabled:cursor-not-allowed disabled:opacity-50"
      >
        Cancel purge
      </button>
    );
  }
  return (
    <>
      <button
        type="button"
        onClick={onRestore}
        disabled={!restoreGate.allowed || restorePending}
        title={restoreGate.reason ?? 'Restore this device and resume polling'}
        aria-label={`Restore ${device.name}`}
        className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] font-medium text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
      >
        <RotateCcw className="h-3 w-3" />
        Restore
      </button>
      <button
        type="button"
        onClick={onPurge}
        disabled={!purgeGate.allowed}
        title={purgeGate.reason ?? 'Delete permanently'}
        aria-label={`Delete ${device.name} permanently`}
        className="rounded border border-sig-crit/40 bg-sig-crit/10 p-1.5 text-sig-crit-text disabled:cursor-not-allowed disabled:opacity-50"
      >
        <Trash2 className="h-3.5 w-3.5" />
      </button>
    </>
  );
}

/**
 * The one-click Public switch of a device row (V1's checkbox). The public
 * dashboard is unauthenticated, so the state stays loud; changing it is
 * admin-only on the server, and a refused change puts the switch back.
 */
function PublicToggle({
  name,
  published,
  busy,
  allowed,
  reason,
  onToggle,
}: {
  name: string;
  published: boolean;
  busy: boolean;
  allowed: boolean;
  reason?: string;
  onToggle: (publish: boolean) => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={published}
      aria-label={`Show ${name} on the public dashboard`}
      disabled={!allowed || busy}
      onClick={(event) => {
        // The row itself opens the device; this click is only the switch.
        event.stopPropagation();
        onToggle(!published);
      }}
      title={
        reason ??
        (published
          ? 'Published on the unauthenticated public dashboard — click to make it private'
          : 'Not published on the public dashboard — click to publish it')
      }
      className={cn(
        'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase disabled:cursor-not-allowed',
        published ? 'bg-sig-warn/15 text-sig-warn-text' : 'bg-bg-panel text-text-faint',
        busy && 'opacity-60',
        !allowed && 'opacity-80',
      )}
    >
      {published ? 'Public' : 'Private'}
    </button>
  );
}

/**
 * The purge jobs across the fleet.
 *
 * A purge runs in the BACKGROUND, so the job outlives the dialog that
 * started it. Without a list the operator had no way to see that a purge was
 * running, how far it had got, or that one had failed.
 */
function PurgeJobsPanel({ isAdmin }: { isAdmin: boolean }) {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const { data: jobs } = useQuery({
    queryKey: ['purge-jobs'],
    queryFn: () => apiFetch<PurgeJob[]>('/admin/api/purge-jobs'),
    refetchInterval: 10_000,
    // The purge endpoints are admin-only END TO END, the read-only job list
    // included. Firing them as an operator would be a 403 on every page
    // load, which is noise in the console and a false alarm.
    enabled: isAdmin,
  });

  const cancelMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/devices/${id}/purge/cancel`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Purge cancellation requested', variant: 'info' });
      setCancelTarget(null);
      queryClient.invalidateQueries({ queryKey: ['purge-jobs'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not cancel the purge', description: err.message, variant: 'error' }),
  });

  const [cancelTarget, setCancelTarget] = useState<PurgeJob | null>(null);
  // `cancelling` is still a running job: the worker has been told to stop
  // and has not stopped yet, so it stays in the list until it does.
  const rows = (jobs ?? []).filter((job) => isPurgeActive(job.status));
  if (rows.length === 0) return null;

  return (
    <div className="rounded-xl border border-sig-warn/40 bg-sig-warn/5 p-4">
      <h3 className="text-xs font-semibold text-sig-warn-text">
        {rows.length} purge job{rows.length === 1 ? '' : 's'} running
      </h3>
      <ul className="mt-2 space-y-1.5">
        {rows.map((job) => (
          <li key={job.id} className="flex flex-wrap items-center gap-2 text-[11px] text-text-dim">
            <span className="font-mono text-text">
              {job.device_name || `device ${job.device_id}`}
            </span>
            <span>
              {(job.rows_deleted ?? 0).toLocaleString()} row(s) · {job.tables_done}/{job.tables_total}{' '}
              table(s)
              {job.current_table ? ` · ${job.current_table}` : ''}
            </span>
            {job.status === 'cancelling' ? (
              <span className="text-[10px] uppercase text-text-faint">cancelling…</span>
            ) : (
              <button
                type="button"
                onClick={() => setCancelTarget(job)}
                disabled={cancelMutation.isPending}
                aria-label={`Cancel the purge of ${job.device_name || `device ${job.device_id}`}`}
                className="rounded border border-sig-crit/40 bg-sig-crit/10 px-2 py-0.5 text-[10px] font-medium text-sig-crit-text disabled:opacity-50"
              >
                Cancel
              </button>
            )}
          </li>
        ))}
      </ul>
      <CancelPurgeConfirm
        open={cancelTarget !== null}
        onOpenChange={(open) => {
          if (!open) setCancelTarget(null);
        }}
        pending={cancelMutation.isPending}
        onConfirm={() => cancelTarget && cancelMutation.mutate(cancelTarget.device_id)}
      />
    </div>
  );
}

/**
 * The purge job for one device, with a cancel.
 *
 * A purge runs in the BACKGROUND: the POST only enqueues it, and the worker
 * deletes the rows table by table. Without this the operator had no way to
 * see that a purge was running, how far it had got, or to stop it.
 */
function PurgeJobPanel({ deviceId, isAdmin }: { deviceId: number; isAdmin: boolean }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: job } = useQuery({
    queryKey: ['device-purge-job', deviceId],
    queryFn: () => apiFetch<PurgeJob>(`/admin/api/devices/${deviceId}/purge`),
    retry: false,
    // Admin-only, like the rest of the purge surface.
    enabled: isAdmin,
    // Only while it is actually running; a finished job does not need a poll.
    refetchInterval: (query) => {
      const status = (query.state.data as PurgeJob | undefined)?.status;
      // `cancelling` included: a job that was told to stop is polled until
      // it has, or the panel would freeze on "cancelling" for good.
      return isPurgeActive(status) ? 3000 : false;
    },
  });
  const [cancelOpen, setCancelOpen] = useState(false);

  const cancelMutation = useMutation({
    mutationFn: async () => apiFetch(`/admin/api/devices/${deviceId}/purge/cancel`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Purge cancellation requested', variant: 'info' });
      setCancelOpen(false);
      queryClient.invalidateQueries({ queryKey: ['device-purge-job', deviceId] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not cancel the purge', description: err.message, variant: 'error' }),
  });

  // No job (the server answers 404 when the device was never queued), or a
  // body that is not a job: nothing to show, rather than a panel that throws
  // and takes the whole device page down with it.
  if (!job || job.id == null) return null;

  const running = isPurgeActive(job.status);
  return (
    <div className="rounded-xl border border-border bg-bg-card p-4 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold text-text">Purge job #{job.id}</h3>
        <span
          className={cn(
            'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
            running
              ? 'bg-sig-warn/15 text-sig-warn-text'
              : job.status === 'done'
                ? 'bg-sig-ok/15 text-sig-ok-text'
                : 'bg-sig-crit/15 text-sig-crit-text',
          )}
        >
          {job.status}
        </span>
      </div>
      <div className="text-[11px] text-text-dim">
        {(job.rows_deleted ?? 0).toLocaleString()} row(s) deleted · {job.tables_done}/
        {job.tables_total} table(s)
        {job.current_table ? ` · on ${job.current_table}` : ''}
      </div>
      <div className="text-[10px] text-text-faint">
        Requested by {job.requested_by || 'unknown'}
      </div>
      {job.error ? <div className="text-[11px] text-sig-crit-text">{job.error}</div> : null}
      {/*
        What a stopped purge leaves behind. The rows it deleted are gone, so
        "cancelled" does not mean "nothing happened" — and running the purge
        again picks up where it stopped.
      */}
      {job.status === 'failed' || job.status === 'cancelled' ? (
        <p className="text-[11px] text-text-dim">
          Rows already removed are gone. Run the permanent purge again to resume it.
        </p>
      ) : null}
      {job.status === 'cancelling' ? (
        <p className="text-[11px] text-text-dim">Cancelling — the worker stops after its current batch.</p>
      ) : running ? (
        <button
          type="button"
          onClick={() => setCancelOpen(true)}
          disabled={cancelMutation.isPending}
          className="rounded-md border border-sig-crit/40 bg-sig-crit/10 px-2.5 py-1 text-[11px] font-medium text-sig-crit-text disabled:opacity-50"
        >
          Cancel the purge
        </button>
      ) : null}
      <CancelPurgeConfirm
        open={cancelOpen}
        onOpenChange={setCancelOpen}
        pending={cancelMutation.isPending}
        onConfirm={() => cancelMutation.mutate()}
      />
    </div>
  );
}

/**
 * The one-click SSH launch.
 *
 * An `ssh://user@host:port` link, which the operating system hands to the
 * operator's own SSH client (V1: cmd/api/static/js/admin-common.js —
 * sshLaunchButton). It is a plain link: the console opens no session and
 * sends no credential.
 */
function SshLaunchLink({
  device,
  iconOnly = false,
}: {
  device: Pick<DeviceRecord, 'ip_address' | 'ssh_username' | 'ssh_port'> | null | undefined;
  /** The compact form for a table row. */
  iconOnly?: boolean;
}) {
  const launch = sshLaunchUrl(device);
  if (!launch) return null;
  return (
    <a
      href={launch.url}
      title={launch.label}
      aria-label={launch.label}
      className={cn(
        'inline-flex items-center gap-1.5 rounded border border-border bg-bg-panel text-text-dim hover:text-text',
        iconOnly ? 'p-1.5' : 'rounded-md px-3 py-1.5 text-xs font-medium',
      )}
    >
      <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
      {iconOnly ? null : 'SSH'}
    </a>
  );
}

/** One label / value pair of a phone-width inventory card. */
function MobileFact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-2">
      <dt className="text-text-faint">{label}</dt>
      <dd className="min-w-0 truncate text-right text-text-dim">{children}</dd>
    </div>
  );
}

/**
 * The device UUID, with a copy button.
 *
 * The UUID is the device's stable identity; a new IPSec tunnel defaults its
 * IKE ID to `fwm-<uuid>`, so it has to be readable and copyable.
 */
function DeviceUuid({ uuid, hint, compact = false }: { uuid: string; hint?: string; compact?: boolean }) {
  const { toast } = useToast();
  const copy = () => {
    if (!navigator.clipboard) {
      toast({
        title: 'Copy unavailable',
        description: 'The clipboard API needs a secure context.',
        variant: 'error',
      });
      return;
    }
    void navigator.clipboard
      .writeText(uuid)
      .then(() => toast({ title: 'Device UUID copied', variant: 'success' }))
      .catch(() => toast({ title: 'Copy failed', variant: 'error' }));
  };
  return (
    <div className={cn(!compact && 'rounded-lg border border-border bg-bg-panel/40 p-3')}>
      <div className="flex flex-wrap items-center gap-2 text-[11px]">
        <span className="text-text-faint">Device UUID</span>
        <code className="break-all font-mono text-text">{uuid}</code>
        <button
          type="button"
          onClick={copy}
          aria-label="Copy the device UUID"
          title="Copy the device UUID"
          className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text"
        >
          <Copy className="h-3 w-3" aria-hidden="true" />
        </button>
      </div>
      {hint ? <p className="mt-1 text-[10px] text-text-faint">{hint}</p> : null}
    </div>
  );
}

/**
 * Whether a purge job is still at work.
 *
 * `cancelling` counts: the cancel endpoint only ASKS the worker to stop, and
 * the job is running until the worker has
 * (internal/models/models.go — the purge job states).
 */
const isPurgeActive = purgeJobActive;

/** The confirmation before a running purge is cancelled. */
function CancelPurgeConfirm({
  open,
  onOpenChange,
  pending,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  pending: boolean;
  onConfirm: () => void;
}) {
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title="Cancel this purge?"
      description="Rows already removed are gone. The device stays retired, and the purge can be run again later to finish."
      confirmLabel="Cancel purge"
      cancelLabel="Keep running"
      destructive
      pending={pending}
      onConfirm={onConfirm}
    />
  );
}

/** The backup-quality badge of a revision: masked and suspect stand out. */
function QualityBadge({ quality }: { quality?: string | null }) {
  const tone = qualityTone(quality);
  return (
    <span
      className={cn(
        'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
        tone === 'ok' && 'bg-sig-ok/15 text-sig-ok-text',
        tone === 'crit' && 'bg-sig-crit/15 text-sig-crit-text',
        tone === 'muted' && 'bg-bg-panel text-text-faint',
      )}
      title={
        tone === 'crit'
          ? 'This backup is masked or suspect: secrets may be hidden or the capture incomplete'
          : undefined
      }
    >
      {quality || 'full'}
    </span>
  );
}

/** Who changed the configuration, with the method and the out-of-band warning. */
function ChangedBy({ revision }: { revision: RevisionMeta }) {
  const cell = changedByCell(revision);
  if (cell.outOfBand) {
    return (
      <span
        className="inline-flex items-center gap-1 whitespace-nowrap text-[11px] font-medium text-sig-warn-text"
        title="No authenticated admin session matched this change"
      >
        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
        out-of-band
      </span>
    );
  }
  return (
    <span className="whitespace-nowrap text-[11px] text-text-dim">
      {cell.text}
      {cell.method ? <span className="text-text-faint"> ({cell.method})</span> : null}
    </span>
  );
}

function prevIp(p: Partial<DeviceRecord>, ip: string): Partial<DeviceRecord> {
  return { ...p, ip_address: ip };
}

/**
 * The CPU / memory column of the inventory.
 *
 * The numbers come from the dashboard composite's enrichment, and a device
 * with NO telemetry says so — "No data" with the record count in the
 * tooltip, so "the collector never reported" is distinguishable from "the
 * device reports 0%" (V1: cmd/api/static/js/admin-main.js:696-732).
 */
/**
 * What a live column can say besides a number: the composite is still
 * loading, it failed, or the device is retired (the composite lists active
 * devices only, so a retired one has no row — which is not "no data").
 */
type LiveColumnState = 'ready' | 'loading' | 'failed' | 'retired';

function LiveColumnPlaceholder({ state }: { state: LiveColumnState }) {
  if (state === 'failed') {
    return (
      <span className="text-xs text-sig-crit-text" title="The live telemetry could not be loaded">
        Error
      </span>
    );
  }
  return (
    <span
      className="text-xs text-text-faint"
      title={state === 'retired' ? 'A retired device is not polled' : 'Loading…'}
    >
      {state === 'retired' ? '—' : '…'}
    </span>
  );
}

/**
 * "No data", as a button that opens the device's record counts: the cell
 * alone cannot say whether the collector never reported or stopped.
 */
function NoDataButton({
  enrichment,
  onDiag,
}: {
  enrichment: DeviceEnrichment | undefined;
  onDiag?: () => void;
}) {
  if (!onDiag) {
    return (
      <span className="text-xs text-text-faint" title={enrichmentTooltip(enrichment)}>
        No data
      </span>
    );
  }
  return (
    <button
      type="button"
      onClick={(e) => {
        // The row itself opens the device page.
        e.stopPropagation();
        onDiag();
      }}
      title={`${enrichmentTooltip(enrichment)} Click for the record counts.`}
      className="text-xs text-text-faint underline decoration-dotted underline-offset-2 hover:text-text"
    >
      No data
    </button>
  );
}

function UsageCell({
  enrichment,
  kind,
  state,
  onDiag,
}: {
  enrichment: DeviceEnrichment | undefined;
  kind: 'cpu' | 'memory';
  state: LiveColumnState;
  onDiag?: () => void;
}) {
  if (state !== 'ready') return <LiveColumnPlaceholder state={state} />;
  if (!enrichment?.has_status) {
    return <NoDataButton enrichment={enrichment} onDiag={onDiag} />;
  }
  const pct = Number(kind === 'cpu' ? enrichment.cpu_usage : enrichment.memory_usage) || 0;
  const tone = usageTone(pct);
  return (
    <span
      className={cn(
        'font-mono text-xs',
        tone === 'crit' && 'text-sig-crit-text',
        tone === 'warn' && 'text-sig-warn-text',
        tone === 'ok' && 'text-sig-ok-text',
      )}
      title={enrichmentTooltip(enrichment)}
    >
      {pct.toFixed(1)}%
    </span>
  );
}

/** The session count column of the inventory. */
function SessionCell({
  enrichment,
  state,
  onDiag,
}: {
  enrichment: DeviceEnrichment | undefined;
  state: LiveColumnState;
  onDiag?: () => void;
}) {
  if (state !== 'ready') return <LiveColumnPlaceholder state={state} />;
  if (!enrichment?.has_status) {
    return <NoDataButton enrichment={enrichment} onDiag={onDiag} />;
  }
  return (
    <span className="font-mono text-xs text-text" title={enrichmentTooltip(enrichment)}>
      {(enrichment.session_count ?? 0).toLocaleString()}
    </span>
  );
}

/**
 * One credential field: a masked input, a reveal button, and the rule that a
 * stored secret is never sent back.
 *
 * The server masks a stored secret as "********" and treats a masked or empty
 * value on write as "leave it unchanged", so the field shows the mask and the
 * operator types over it to replace it.
 */
function DeviceSecretField({
  label,
  field,
  editingDevice,
  openedDevice,
  revealedSecrets,
  onChange,
  onReveal,
  onClear,
  canReveal,
  canClear,
  hint,
  placeholder,
  pendingClear = false,
}: {
  label: string;
  field: string;
  editingDevice: Partial<DeviceRecord>;
  /** The device as the editor opened it - did it HOLD this credential? */
  openedDevice: Partial<DeviceRecord>;
  revealedSecrets: Record<string, string>;
  onChange: (value: string) => void;
  onReveal: (field: string) => void;
  /** Ask for the stored credential to be removed. */
  onClear: (field: string) => void;
  /** False for an operator: revealing a stored credential is admin-only. */
  canReveal: boolean;
  /** False for an operator: removing a credential is admin-only. */
  canClear: boolean;
  hint?: string;
  placeholder?: string;
  /** A Clear was confirmed: the save will remove the stored credential. */
  pendingClear?: boolean;
}) {
  const revealed = revealedSecrets[field];
  const stored = (editingDevice as Record<string, unknown>)[field];
  const masked = isMaskedSecret(stored, revealed !== undefined);
  // A field the operator EMPTIED on a device that held this credential still
  // holds it: an empty value means "leave unchanged" on save. So it reads
  // "Unchanged" and keeps its Clear control - the path every operator who
  // cannot Reveal takes when they delete the mask. A pending Clear is the
  // exception: that save does remove it.
  const keptAsIs =
    !pendingClear &&
    stored === '' &&
    revealed === undefined &&
    hasStoredCredential((openedDevice as Record<string, unknown>)[field]);
  // The server masks every credential it HOLDS and leaves an empty string
  // for a field it does not, so a non-empty value means there is one.
  //
  // Reading the mask as "empty" is what made the Clear control
  // unreachable for the case it exists for: a credential the device ALREADY
  // holds. It only appeared after the operator typed a new value.
  //
  // A REVEALED value is a stored credential too. After Clear then Reveal,
  // the form's own value is '' (the Clear emptied it) while the field shows
  // the revealed credential - and the Clear control vanished until the
  // editor was reopened.
  const hasStored = revealed !== undefined || hasStoredCredential(stored) || keptAsIs;
  return (
    <div>
      <Field
        label={label}
        action={
          editingDevice.id ? (
            <div className="flex items-center gap-1.5">
              {/*
                The buttons are BESIDE the labelled control, not inside it.
                A <label> that contains a button is a control inside a
                control: the label's activation behaviour (click the text,
                focus the field) also fires for the button.
              */}
              {hasStored ? (
                <button
                  type="button"
                  onClick={() => onClear(field)}
                  disabled={!canClear}
                  title={
                    canClear
                      ? 'Remove the stored credential'
                      : 'Admin only — removing a credential is an admin action'
                  }
                  className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-2 text-xs text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <X className="h-3.5 w-3.5" /> Clear
                </button>
              ) : null}
              <button
                type="button"
                onClick={() => onReveal(field)}
                disabled={!canReveal}
                title={
                  canReveal
                    ? 'Reveal the stored value (requires admin password verification)'
                  : 'Admin only — revealing a stored credential is an admin action'
                }
                className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-2 text-xs text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Eye className="h-3.5 w-3.5" /> Reveal
              </button>
            </div>
          ) : null
        }
      >
        <input
          // Revealed means "a value came back from the reveal", even one the
          // operator has since emptied: testing it for truthiness flipped an
          // emptied revealed field back to a password box with no placeholder.
          type={revealed !== undefined ? 'text' : 'password'}
          value={revealed ?? (typeof stored === 'string' ? stored : '')}
          onChange={(e) => onChange(e.target.value)}
          // An empty field leaves the stored credential as it is, so an
          // emptied revealed field says so, like a masked one.
          placeholder={
            pendingClear
              ? 'Removed when you save'
              : placeholder ?? (masked || revealed === '' || keptAsIs ? 'Unchanged' : '')
          }
          autoComplete="new-password"
          className="w-full rounded-md border border-border bg-bg-panel px-3 py-2 text-xs font-mono text-text"
        />
      </Field>
      {pendingClear ? (
        <p className="mt-1 text-[10px] text-sig-warn-text">
          The stored credential will be removed when you save. Type a value to keep one instead.
        </p>
      ) : null}
      {hint ? <p className="mt-1 text-[10px] text-text-faint">{hint}</p> : null}
    </div>
  );
}

/**
 * OPNsense's API credential: a key and a secret, as V1 asked for them.
 *
 * The device stores the pair as ONE `api_token` ("key:secret", split by the
 * collector on the first colon for HTTP basic auth). Two inputs mean the
 * operator pastes each value where OPNsense shows it instead of joining
 * them by hand; the page combines them and refuses one without the other.
 * Reveal shows the stored pair split in two; Clear removes it. The mask is
 * never put in either input.
 */
function OpnsenseCredentialFields({
  shown,
  stored,
  revealed,
  canEdit,
  pendingClear,
  problem,
  onKey,
  onSecret,
  onReveal,
  onClear,
  canReveal,
  canClear,
}: {
  shown: OpnsenseCredential;
  /** The device holds a credential (or one was revealed). */
  stored: boolean;
  revealed: boolean;
  /** An existing device: Reveal and Clear apply to what it stores. */
  canEdit: boolean;
  pendingClear: boolean;
  problem: string | null;
  onKey: (value: string) => void;
  onSecret: (value: string) => void;
  onReveal: () => void;
  onClear: () => void;
  canReveal: boolean;
  canClear: boolean;
}) {
  const placeholder = pendingClear ? 'Removed when you save' : stored ? 'Unchanged' : '';
  const inputClass =
    'w-full rounded-md border border-border bg-bg-panel px-3 py-2 text-xs font-mono text-text';
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-medium text-text-dim">OPNsense API key and secret</span>
        {canEdit ? (
          <div className="flex items-center gap-1.5">
            {stored ? (
              <button
                type="button"
                onClick={onClear}
                disabled={!canClear}
                title={canClear ? 'Remove the stored key and secret' : 'Admin only — removing a credential is an admin action'}
                className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1.5 text-xs text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-50"
              >
                <X className="h-3.5 w-3.5" /> Clear
              </button>
            ) : null}
            <button
              type="button"
              onClick={onReveal}
              disabled={!canReveal}
              title={
                canReveal
                  ? 'Reveal the stored key and secret (requires admin password verification)'
                  : 'Admin only — revealing a stored credential is an admin action'
              }
              className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1.5 text-xs text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Eye className="h-3.5 w-3.5" /> Reveal
            </button>
          </div>
        ) : null}
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <Field label="API Key">
          <input
            type={revealed ? 'text' : 'password'}
            value={shown.key}
            onChange={(e) => onKey(e.target.value)}
            placeholder={placeholder}
            autoComplete="one-time-code"
            aria-invalid={problem ? true : undefined}
            className={inputClass}
          />
        </Field>
        <Field label="API Secret">
          <input
            type={revealed ? 'text' : 'password'}
            value={shown.secret}
            onChange={(e) => onSecret(e.target.value)}
            placeholder={placeholder}
            autoComplete="new-password"
            aria-invalid={problem ? true : undefined}
            className={inputClass}
          />
        </Field>
      </div>
      {problem ? (
        <p role="alert" className="text-[11px] text-sig-crit-text">
          {problem}
        </p>
      ) : (
        <p className="text-[10px] text-text-faint">
          Enter both to change the credential, or leave both blank to keep the stored one.
        </p>
      )}
      {pendingClear ? (
        <p className="text-[10px] text-sig-warn-text">
          The stored key and secret will be removed when you save. Type both to keep a credential instead.
        </p>
      ) : null}
    </div>
  );
}

// ============================================================================
// INLINE 7-TAB DEVICE DETAIL VIEW (/admin/v2/devices/:id)
// ============================================================================
type DetailTab =
  | 'interfaces'
  | 'vpn'
  | 'resources'
  | 'security'
  | 'diagnostics'
  | 'config'
  | 'lifecycle';

/** A chart's range preset and zoom window. */
interface ShownWindow {
  range: string;
  zoom: ChartZoom | null;
}

/**
 * Remembers the window whose data a chart has on screen and returns the
 * Cancel handler that puts the controls back to it. A cancelled first load
 * has nothing on screen and puts nothing back.
 */
function useShownWindow(
  query: { isSuccess: boolean; isPlaceholderData: boolean },
  range: string,
  zoom: ChartZoom | null,
  apply: (shown: ShownWindow) => void,
): () => void {
  const shown = useRef<ShownWindow | null>(null);
  const applyRef = useRef(apply);
  applyRef.current = apply;
  const { isSuccess, isPlaceholderData } = query;
  useEffect(() => {
    if (isSuccess && !isPlaceholderData) shown.current = { range, zoom };
  }, [isSuccess, isPlaceholderData, range, zoom]);
  return useMemo(
    () => () => {
      const last = shown.current;
      if (last) applyRef.current(last);
    },
    [],
  );
}

function DeviceDetailView({ deviceId }: { deviceId: number }) {
  const navigate = useNavigate();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<DetailTab>('interfaces');
  const [purgeDialogOpen, setPurgeDialogOpen] = useState(false);
  const [alertConfigOpen, setAlertConfigOpen] = useState(false);
  // The rename a restore has to be given when an active device holds the
  // name.
  const [restoreRenameOpen, setRestoreRenameOpen] = useState(false);

  const {
    data: detail,
    isLoading,
    error: detailError,
    refetch: refetchDetail,
  } = useQuery({
    queryKey: ['device-detail', deviceId],
    queryFn: () => apiFetch<Record<string, any>>(`/admin/api/devices/${deviceId}/detail`),
    // A device that is gone stays gone: no point asking every 15 s.
    refetchInterval: (query) =>
      query.state.error instanceof ApiError && query.state.error.status === 404 ? false : 15_000,
  });

  // The operator's own account. The purge needs the TOTP code when the
  // account has 2FA, so the dialog has to know whether to ask for it.
  const { data: me } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });
  const isAdmin = me?.role === 'admin';
  // Retiring and restoring a device are OPERATOR actions on the server; the
  // purge, the config revisions' content and the capability matrix are
  // ADMIN-only (cmd/api/main.go — adminOnlyRoutes).
  const operatorGate = roleGate(me?.role, 'operator');
  const adminGate = roleGate(me?.role, 'admin');
  const [retireConfirmOpen, setRetireConfirmOpen] = useState(false);
  const [cancelPurgeOpen, setCancelPurgeOpen] = useState(false);

  /**
   * The purge job running for THIS device.
   *
   * The retired banner needs it to offer the escape from a purge that is
   * already running. The query key is the one PurgeJobPanel uses, so the
   * two share one request and one cache entry.
   */
  const { data: purgeJob } = useQuery({
    queryKey: ['device-purge-job', deviceId],
    queryFn: () => apiFetch<PurgeJob>(`/admin/api/devices/${deviceId}/purge`),
    retry: false,
    enabled: isAdmin,
    refetchInterval: (query) => {
      const status = (query.state.data as PurgeJob | undefined)?.status;
      return isPurgeActive(status) ? 3000 : false;
    },
  });
  // A purge that finishes while the page is open: the device row is gone, so
  // say so once and stop showing its stale telemetry (V1 reloaded the page
  // into its "permanently deleted" state).
  const lastPurgeStatus = useRef<string | null>(null);
  useEffect(() => {
    const status = purgeJob?.status ?? null;
    const before = lastPurgeStatus.current;
    lastPurgeStatus.current = status;
    if (status === 'done' && before !== null && before !== 'done') {
      toast({ title: 'Device permanently deleted', variant: 'success' });
      void queryClient.invalidateQueries({ queryKey: ['devices'] });
      void queryClient.invalidateQueries({ queryKey: ['purge-jobs'] });
    }
  }, [purgeJob?.status, queryClient, toast]);
  const purgedAway = purgeJob?.status === 'done';
  // The 15 s refresh of a device that no longer exists answers 404. The
  // query keeps the last detail it had, so without this the deleted device
  // would stay on screen looking alive.
  const notFound = detailError instanceof ApiError && detailError.status === 404;
  const gone = purgedAway || notFound;

  const cancelPurgeMutation = useMutation({
    mutationFn: async () =>
      apiFetch(`/admin/api/devices/${deviceId}/purge/cancel`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Purge cancellation requested', variant: 'info' });
      setCancelPurgeOpen(false);
      queryClient.invalidateQueries({ queryKey: ['device-purge-job', deviceId] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not cancel the purge', description: err.message, variant: 'error' }),
  });

  // GetDeviceConfigHistory wraps the rows: {revisions, total_all, ...}. Typing
  // this as an array made `.map` throw and (before the ErrorBoundary) blanked
  // the whole console when the Config tab opened.
  const {
    data: configHistory,
    isLoading: configLoading,
    error: configError,
    refetch: refetchConfigHistory,
  } = useQuery({
    queryKey: ['device-config-history', deviceId],
    queryFn: () =>
      apiFetch<{
        revisions?: RevisionMeta[] | null;
        total_all?: number;
      }>(`/admin/api/devices/${deviceId}/config-history`),
    enabled: activeTab === 'config',
    // V1 re-rendered the list on its 60 s device poll, so a backup taken
    // while the tab is open appears without a reload.
    refetchInterval: 60_000,
  });
  const configRevs = useMemo(() => configHistory?.revisions ?? [], [configHistory]);
  const [revisionToView, setRevisionToView] = useState<number | null>(null);
  const {
    data: revisionData,
    isLoading: revisionLoading,
    error: revisionError,
  } = useQuery({
    queryKey: ['device-config-revision', deviceId, revisionToView],
    queryFn: () =>
      apiFetch<{
        revision?: { id: number; timestamp: string; checksum: string; config_text: string; length: number };
      }>(`/admin/api/devices/${deviceId}/config-history/${revisionToView}/view`),
    enabled: revisionToView != null,
  });
  const viewedRevision = revisionData?.revision;
  const [diffFrom, setDiffFrom] = useState<number | null>(null);
  const [diffTo, setDiffTo] = useState<number | null>(null);
  const [diffOpen, setDiffOpen] = useState(false);
  // The compare an operator opens the tab for: the newest revision against
  // the one before it. Applied once, when the list first arrives and nothing
  // is picked yet, so a refresh never moves a selection the operator made.
  useEffect(() => {
    if (diffFrom !== null || diffTo !== null) return;
    const selection = defaultCompareSelection(configRevs);
    if (!selection) return;
    setDiffFrom(selection.from);
    setDiffTo(selection.to);
  }, [configRevs, diffFrom, diffTo]);
  const [revisionToDelete, setRevisionToDelete] = useState<number | null>(null);
  const deleteRevisionMutation = useMutation({
    mutationFn: async (revId: number) =>
      apiFetch(`/admin/api/devices/${deviceId}/config-history/${revId}`, { method: 'DELETE' }),
    onSuccess: (_data, revId) => {
      toast({ title: `Revision #${revId} deleted`, variant: 'info' });
      setRevisionToDelete(null);
      if (revisionToView === revId) setRevisionToView(null);
      queryClient.invalidateQueries({ queryKey: ['device-config-history', deviceId] });
    },
    onError: (err: Error) =>
      toast({ title: 'Delete failed', description: err.message, variant: 'error' }),
  });

  const selectedFrom = configRevs.find((r) => r.id === diffFrom) ?? null;
  const selectedTo = configRevs.find((r) => r.id === diffTo) ?? null;
  // The list is newest first (the server orders by first_seen_at DESC).
  const newestRevisionId = configRevs[0]?.id ?? null;

  const configRevisionColumns: ColumnDef<RevisionMeta, any>[] = useMemo(
    () => [
      {
        id: 'diffFrom',
        header: () => <span className="text-center block font-semibold">From</span>,
        enableSorting: false,
        cell: ({ row }) => (
          <div className="text-center">
            <input
              type="radio"
              name="cfg-diff-from"
              aria-label={`Use revision ${row.original.id} as the diff base`}
              checked={diffFrom === row.original.id}
              onChange={() => setDiffFrom(row.original.id)}
            />
          </div>
        ),
      },
      {
        id: 'diffTo',
        header: () => <span className="text-center block font-semibold">To</span>,
        enableSorting: false,
        cell: ({ row }) => (
          <div className="text-center">
            <input
              type="radio"
              name="cfg-diff-to"
              aria-label={`Compare revision ${row.original.id}`}
              checked={diffTo === row.original.id}
              onChange={() => setDiffTo(row.original.id)}
            />
          </div>
        ),
      },
      {
        accessorKey: 'id',
        header: 'Revision / first seen',
        cell: ({ row }) => {
          const firstSeen = row.original.first_seen_at || row.original.timestamp;
          return (
            <div>
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-text">#{row.original.id}</span>
                {row.original.id === newestRevisionId ? (
                  <span className="rounded bg-sig-ok/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sig-ok-text">
                    Current
                  </span>
                ) : null}
              </div>
              <div className="whitespace-nowrap text-[11px] text-text-faint">
                {formatDateTime(firstSeen)}
              </div>
            </div>
          );
        },
      },
      {
        id: 'last_verified',
        header: 'Last verified',
        accessorFn: (row) => lastVerifiedAt(row),
        cell: ({ row }) => {
          const lastVerified = lastVerifiedAt(row.original);
          return (
            <span
              className="whitespace-nowrap text-[11px] text-text-dim"
              title={formatDateTime(lastVerified)}
            >
              {formatRelativeTime(lastVerified)}
            </span>
          );
        },
      },
      {
        id: 'verify_count',
        header: 'Verified',
        accessorFn: (row) => row.verify_count || 1,
        cell: ({ row }) => (
          // One row is one configuration STATE; the count is how many polls
          // and syslog events confirmed the device still holds it.
          <span
            className="rounded bg-bg-panel px-1.5 py-0.5 font-mono text-[11px] text-text-dim"
            title="Number of polls and syslog events that confirmed this state"
          >
            {row.original.verify_count || 1}×
          </span>
        ),
      },
      {
        id: 'trigger',
        header: 'Trigger',
        accessorFn: (row) => row.trigger_source || 'poll',
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">{row.original.trigger_source || 'poll'}</span>
        ),
      },
      {
        id: 'quality',
        header: 'Quality',
        accessorFn: (row) => row.backup_quality || 'full',
        cell: ({ row }) => <QualityBadge quality={row.original.backup_quality} />,
      },
      {
        id: 'changed_by',
        header: 'Changed by',
        accessorFn: (row) => changedByCell(row).text,
        cell: ({ row }) => <ChangedBy revision={row.original} />,
      },
      {
        id: 'size',
        header: 'Size',
        accessorFn: (row) => row.length ?? 0,
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono text-[11px] text-text-dim">
            {row.original.length ? formatBytes(row.original.length) : '—'}
          </span>
        ),
      },
      {
        accessorKey: 'checksum',
        header: 'Checksum',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-faint">
            {row.original.checksum?.slice(0, 12)}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        enableSorting: false,
        cell: ({ row }) => {
          const rev = row.original;
          // Reading, downloading and deleting a revision are ADMIN-only: a
          // revision embeds device credentials (cmd/api/main.go —
          // adminOnlyRoutes, config-history/:revId and /view).
          return (
            <div className="inline-flex items-center gap-1 justify-end">
              <Button
                variant="icon"
                type="button"
                onClick={() => setRevisionToView(rev.id)}
                disabled={!adminGate.allowed}
                aria-label={`View revision ${rev.id}`}
                title={adminGate.reason ?? 'View this revision'}
              >
                <Eye className="h-3.5 w-3.5" />
              </Button>
              {adminGate.allowed ? (
                <a
                  href={`/admin/api/devices/${deviceId}/config-history/${rev.id}`}
                  title="Download this revision"
                  aria-label={`Download revision ${rev.id}`}
                  className="inline-flex rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text"
                >
                  <Download className="h-3.5 w-3.5" />
                </a>
              ) : (
                <Button
                  variant="icon"
                  type="button"
                  disabled
                  aria-label={`Download revision ${rev.id}`}
                  title={adminGate.reason}
                >
                  <Download className="h-3.5 w-3.5" />
                </Button>
              )}
              <Button
                variant="danger-icon"
                type="button"
                onClick={() => setRevisionToDelete(rev.id)}
                disabled={!adminGate.allowed}
                aria-label={`Delete revision ${rev.id}`}
                title={adminGate.reason ?? 'Delete this revision'}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          );
        },
      },
    ],
    [diffFrom, diffTo, deviceId, newestRevisionId, adminGate.allowed, adminGate.reason],
  );

  const { data: capabilities, isLoading: capabilitiesLoading } = useQuery({
    queryKey: ['device-capabilities', deviceId],
    queryFn: () => apiFetch<DeviceCapabilities>(`/admin/api/devices/${deviceId}/capabilities`),
    // ADMIN-only on the server; asked as anyone else it is a 403 on every
    // visit to the tab.
    enabled: activeTab === 'security' && isAdmin,
  });

  const retireMutation = useMutation({
    mutationFn: async (action: 'retire' | 'restore') =>
      apiFetch(`/admin/api/devices/${deviceId}/${action}`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Device lifecycle updated', variant: 'success' });
      setRetireConfirmOpen(false);
      queryClient.invalidateQueries({ queryKey: ['device-detail', deviceId] });
      queryClient.invalidateQueries({ queryKey: ['devices'] });
    },
    onError: (err: Error) => {
      toast({
        title: 'Could not update the device lifecycle',
        description: err.message,
        variant: 'error',
      });
    },
  });

  /**
   * The restore of THIS device.
   *
   * A restore whose name an ACTIVE device holds meanwhile is refused with a
   * 409 "device name already in use"
   * (internal/api/handlers/handlers_devices.go — RestoreDevice). The
   * operator is then asked for a new name and the restore is re-posted with
   * it, so the restore and the rename land in one statement
   * (V1: cmd/api/static/js/admin-device-detail.js:237-256).
   */
  const restoreDeviceMutation = useMutation({
    mutationFn: async (variables: { name?: string }) =>
      apiFetch(`/admin/api/devices/${deviceId}/restore`, {
        method: 'POST',
        body: variables.name ? { name: variables.name } : undefined,
      }),
    onSuccess: (_data, variables) => {
      toast({
        title: variables.name ? `Device restored as ${variables.name}` : 'Device restored',
        variant: 'success',
      });
      setRestoreRenameOpen(false);
      queryClient.invalidateQueries({ queryKey: ['device-detail', deviceId] });
      queryClient.invalidateQueries({ queryKey: ['devices'] });
    },
    onError: (err: Error, variables) => {
      if (isNameInUseConflict(err)) {
        if (variables.name) {
          // The rename dialog is already open and its name is taken too.
          toast({
            title: 'That name is in use as well',
            description: 'Pick a name no active device has.',
            variant: 'error',
          });
        }
        setRestoreRenameOpen(true);
        return;
      }
      toast({
        title: 'Could not restore the device',
        description: err.message,
        variant: 'error',
      });
    },
  });

  const device: DeviceRecord | undefined = detail?.device;
  const vpns: DeviceTunnel[] = detail?.vpn_status ?? detail?.vpn_statuses ?? detail?.vpns ?? [];
  const sensors: DeviceSensor[] = detail?.hardware_sensors ?? [];
  const systemStatus: DeviceSystemStatus | null = detail?.system_status ?? null;
  const processorStats: any[] = detail?.processor_stats ?? [];
  const disks: any[] = detail?.disk_usage ?? [];
  const loadAverage: any = detail?.load_average ?? null;
  const recentAlerts: any[] = detail?.recent_alerts ?? [];
  const pingStats: any[] = detail?.ping_stats ?? [];
  const haStatus: any[] = detail?.ha_status ?? [];
  const securityStats: any = detail?.security_stats ?? null;
  const sdwanHealth: any[] = detail?.sdwan_health ?? [];
  const licenceInfo: any[] = detail?.license_info ?? [];
  const interfaces: DeviceInterface[] = detail?.interfaces ?? [];
  const detailInterfaces: DeviceInterface[] | undefined = detail?.interfaces;
  const interfaceNames = useMemo(
    () =>
      (detailInterfaces ?? [])
        .map((i) => i.name)
        .filter((name): name is string => Boolean(name)),
    [detailInterfaces],
  );

  const [chartRange, setChartRangeState] = useState<string>('24h');
  const [expandedIface, setExpandedIfaceState] = useState<number | null>(null);
  const [expandedTunnel, setExpandedTunnelState] = useState<string | null>(null);
  /**
   * The zoom windows.
   *
   * A drag on a chart RE-QUERIES the server for exactly that window, so the
   * sub-range is served at a finer bucket size. The three telemetry charts
   * share one window; the interface chart and the tunnel chart each have
   * their own. Picking a range preset, or opening another row, drops the
   * zoom: it belonged to the chart that was on screen.
   */
  const [statusZoom, setStatusZoom] = useState<ChartZoom | null>(null);
  const [ifaceZoom, setIfaceZoom] = useState<ChartZoom | null>(null);
  const [tunnelZoom, setTunnelZoom] = useState<ChartZoom | null>(null);
  const [ifaceView, setIfaceView] = useState<BandwidthView>('rate');
  const [tunnelView, setTunnelView] = useState<BandwidthView>('rate');

  const setChartRange = (range: string) => {
    setChartRangeState(range);
    setStatusZoom(null);
    setIfaceZoom(null);
    setTunnelZoom(null);
  };
  const setExpandedIface = (ifIndex: number | null) => {
    setExpandedIfaceState(ifIndex);
    setIfaceZoom(null);
  };
  const setExpandedTunnel = (key: string | null) => {
    setExpandedTunnelState(key);
    setTunnelZoom(null);
  };

  const statusKey = [
    'device-status-history',
    deviceId,
    chartRange,
    statusZoom?.from ?? 0,
    statusZoom?.to ?? 0,
  ] as const;
  const statusQuery = useQuery({
    queryKey: statusKey,
    queryFn: ({ signal }) =>
      apiFetch<{ buckets?: any[] | null }>(
        `/admin/api/devices/${deviceId}/status-history?${chartWindowQuery(chartRange, statusZoom)}`,
        { signal },
      ),
    // NOT gated on the Resources tab: the gauges and the three telemetry
    // charts are part of the device page's header, and they are fetched as
    // soon as the page opens.
    enabled: Boolean(deviceId),
    // A new range or zoom keeps the chart that is on screen, dimmed under
    // the loading overlay, instead of replacing it with a placeholder.
    placeholderData: keepPreviousData,
  });
  const {
    data: statusHistory,
    isFetching: statusFetching,
    isPlaceholderData: statusStale,
    error: statusError,
    refetch: refetchStatus,
  } = statusQuery;
  // Cancel (and Escape) on the overlay, and the notice of a load that did
  // not land, for the three telemetry charts.
  // Cancel on a chart puts the pills (and that chart's zoom) back to the
  // window whose data is on screen, as V1 did: the pill must not name a
  // range the chart is not showing.
  const restoreStatusWindow = useShownWindow(statusQuery, chartRange, statusZoom, (shown) => {
    setChartRangeState(shown.range);
    setStatusZoom(shown.zoom);
  });
  const statusLoad = useChartLoad({
    query: statusQuery,
    queryKey: statusKey,
    what: 'telemetry history',
    enabled: Boolean(deviceId),
    onCancelled: restoreStatusWindow,
  });
  const statusLoading = statusFetching && (statusStale || !statusHistory);
  const buckets = useMemo(() => statusHistory?.buckets ?? [], [statusHistory]);

  const chartSeries = useMemo(() => {
    const pct = (key: string) => buckets.map((b: any) => numOrNull(b[key]));
    return {
      timestamps: buckets.map((b: any) => Number(b.bucket_ms) || 0),
      overview: [
        { label: 'CPU', color: 'var(--fwmon-series-1)', values: pct('cpu_usage') },
        { label: 'Memory', color: 'var(--fwmon-series-5)', values: pct('memory_usage') },
        { label: 'Disk', color: 'var(--fwmon-series-4)', values: pct('disk_usage') },
      ] as ChartSeries[],
      // network_*_kbps is kilobits/s; the chart works in bits/s.
      network: [
        {
          label: 'In',
          color: 'var(--fwmon-series-1)',
          values: buckets.map((b: any) => {
            const v = numOrNull(b.network_in_kbps);
            return v == null ? null : v * 1000;
          }),
        },
        {
          label: 'Out',
          color: 'var(--fwmon-series-3)',
          values: buckets.map((b: any) => {
            const v = numOrNull(b.network_out_kbps);
            return v == null ? null : v * 1000;
          }),
        },
      ] as ChartSeries[],
      cpu: [
        { label: 'User', color: 'var(--fwmon-series-1)', values: pct('cpu_user') },
        { label: 'System', color: 'var(--fwmon-series-2)', values: pct('cpu_system') },
        { label: 'Nice', color: 'var(--fwmon-series-3)', values: pct('cpu_nice') },
        { label: 'IOWait', color: 'var(--fwmon-series-5)', values: pct('cpu_iowait') },
        { label: 'IRQ', color: 'var(--fwmon-series-6)', values: pct('cpu_irq') },
        { label: 'SoftIRQ', color: 'var(--fwmon-series-8)', values: pct('cpu_softirq') },
        { label: 'Idle', color: 'var(--fwmon-text-faint)', values: pct('cpu_idle') },
      ] as ChartSeries[],
    };
  }, [buckets]);

  const ifaceKey = [
    'iface-chart',
    deviceId,
    expandedIface,
    chartRange,
    ifaceZoom?.from ?? 0,
    ifaceZoom?.to ?? 0,
  ] as const;
  const ifaceQuery = useQuery({
    queryKey: ifaceKey,
    queryFn: async ({ signal }) => {
      const base = `/admin/api/devices/${deviceId}/interfaces/${expandedIface}`;
      const window = chartWindowQuery(chartRange, ifaceZoom);
      // Each source may fail on its own (a device with no sFlow exporter has
      // no sFlow chart), so one failure is not the chart's failure. BOTH
      // failing is: the chart then says the request failed instead of "not
      // enough history".
      const [sflowResult, snmpResult] = await Promise.allSettled([
        apiFetch<any[] | null>(`${base}/sflow-chart?${window}`, { signal }),
        apiFetch<any[] | null>(`${base}/chart?${window}`, { signal }),
      ]);
      if (sflowResult.status === 'rejected' && snmpResult.status === 'rejected') {
        throw snmpResult.reason instanceof Error
          ? snmpResult.reason
          : new Error('The interface chart could not be loaded.');
      }
      const sflow = sflowResult.status === 'fulfilled' ? (sflowResult.value ?? []) : [];
      const snmp = snmpResult.status === 'fulfilled' ? (snmpResult.value ?? []) : [];
      // Same freshness rule as the classic console: sFlow wins only when it is
      // at least as current as SNMP, so a stopped exporter cannot hide live
      // SNMP-measured traffic.
      const lastMs = (rows: any[]) =>
        rows && rows.length ? Number(rows[rows.length - 1]?.bucket_ms) || 0 : 0;
      const sflowOk = (sflow?.length ?? 0) >= 2;
      const snmpOk = (snmp?.length ?? 0) >= 2;
      if (sflowOk && (!snmpOk || lastMs(sflow) >= lastMs(snmp))) {
        return { rows: sflow, source: 'sFlow' };
      }
      if (snmpOk) return { rows: snmp, source: 'SNMP' };
      return { rows: [], source: '' };
    },
    enabled: Boolean(deviceId) && activeTab === 'interfaces' && expandedIface != null,
    placeholderData: (previous, previousQuery) =>
      // Keep the chart while the SAME interface re-queries (a new range or
      // zoom); another interface starts empty rather than showing the
      // previous interface's traffic under the new name.
      previousQuery?.queryKey[2] === expandedIface ? previous : undefined,
  });
  const {
    data: ifaceChart,
    isFetching: ifaceFetching,
    isPlaceholderData: ifaceStale,
    error: ifaceError,
    refetch: refetchIface,
  } = ifaceQuery;
  const restoreIfaceWindow = useShownWindow(ifaceQuery, chartRange, ifaceZoom, (shown) => {
    setChartRangeState(shown.range);
    setIfaceZoom(shown.zoom);
  });
  const ifaceLoad = useChartLoad({
    query: ifaceQuery,
    queryKey: ifaceKey,
    what: 'interface chart',
    onCancelled: restoreIfaceWindow,
    enabled: Boolean(deviceId) && activeTab === 'interfaces' && expandedIface != null,
  });

  // Interface rows are cumulative counters; per-interval deltas (not a single
  // median span) are what the classic console plots.
  const ifaceData = useMemo(() => interfaceBandwidth(ifaceChart?.rows ?? []), [ifaceChart]);

  // A logical tunnel is several vpn_status rows (provisioned name, dialup
  // counters, …). The group endpoint is the one that aggregates them, and
  // the group rides in the query string because names may contain '/'.
  const expandedTunnelRow = findTunnel(vpns, expandedTunnel);
  const tunnelGroup = tunnelChartGroup(expandedTunnelRow);
  const tunnelKey = [
    'vpn-chart',
    deviceId,
    tunnelGroup,
    chartRange,
    tunnelZoom?.from ?? 0,
    tunnelZoom?.to ?? 0,
  ] as const;
  const tunnelQuery = useQuery({
    queryKey: tunnelKey,
    queryFn: ({ signal }) =>
      apiFetch<any[] | null>(
        `/admin/api/devices/${deviceId}/vpn-group-chart?group=${encodeURIComponent(tunnelGroup)}&${chartWindowQuery(chartRange, tunnelZoom)}`,
        { signal },
      ),
    // A row with no group, no phase 1 and no name has nothing the server
    // could chart (it answers 400 for an empty group).
    enabled: Boolean(deviceId) && activeTab === 'vpn' && expandedTunnel != null && tunnelGroup !== '',
    placeholderData: (previous, previousQuery) =>
      previousQuery?.queryKey[2] === tunnelGroup ? previous : undefined,
  });
  const {
    data: tunnelChart,
    isFetching: tunnelFetching,
    isPlaceholderData: tunnelStale,
    error: tunnelError,
    refetch: refetchTunnel,
  } = tunnelQuery;
  const restoreTunnelWindow = useShownWindow(tunnelQuery, chartRange, tunnelZoom, (shown) => {
    setChartRangeState(shown.range);
    setTunnelZoom(shown.zoom);
  });
  const tunnelLoad = useChartLoad({
    query: tunnelQuery,
    queryKey: tunnelKey,
    what: 'tunnel chart',
    onCancelled: restoreTunnelWindow,
    enabled:
      Boolean(deviceId) && activeTab === 'vpn' && expandedTunnel != null && tunnelGroup !== '',
  });

  const tunnelData = useMemo(
    () => tunnelBandwidth(Array.isArray(tunnelChart) ? tunnelChart : []),
    [tunnelChart],
  );

  const chartRangePills = (
    <div className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1">
      {CHART_RANGES.map((range) => (
        <button
          key={range}
          type="button"
          onClick={() => setChartRange(range)}
          className={cn(
            'rounded px-2 py-1 font-mono text-xs font-medium transition-colors',
            chartRange === range ? 'bg-accent text-on-accent' : 'text-text-dim hover:text-text',
          )}
        >
          {range}
        </button>
      ))}
    </div>
  );

  // The health badges of the tab strip: an expired licence, an
  // unsynchronised cluster, a dead SD-WAN member and the recent alerts are
  // signalled ON the strip, so they are seen without opening the tab.
  const tabBadges = deviceTabBadges({
    tunnels: vpns,
    processors: processorStats,
    licences: licenceInfo,
    ha: haStatus,
    sdwan: sdwanHealth,
    alerts: recentAlerts,
  });

  // The browser tab names the device, so several device pages can be told
  // apart in the tab bar. Restored when the page is left.
  const deviceTitle = (detail?.device?.name as string | undefined) ?? '';
  useEffect(() => {
    if (!deviceTitle) return;
    const previous = document.title;
    document.title = `${deviceTitle} — Devices`;
    return () => {
      document.title = previous;
    };
  }, [deviceTitle]);

  const tabs: { id: DetailTab; label: string; icon: typeof Activity }[] = [
    { id: 'interfaces', label: `Interfaces (${interfaces.length})`, icon: Network },
    { id: 'vpn', label: `VPN Tunnels (${vpns.length})`, icon: Shield },
    { id: 'resources', label: 'CPU, Filesystems & Load', icon: Cpu },
    { id: 'security', label: 'Security, HA & SD-WAN', icon: Shield },
    { id: 'diagnostics', label: 'Diagnostics & Ping', icon: Activity },
    { id: 'config', label: 'Config History & Diff', icon: FileCode2 },
    { id: 'lifecycle', label: 'Alerts & Lifecycle', icon: AlertTriangle },
  ];

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 border-b border-border pb-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => navigate('/devices')}
            className="rounded-md border border-border bg-bg-panel p-2 text-text-dim hover:text-text"
            aria-label="Back to devices"
          >
            <ArrowLeft className="h-4 w-4" />
          </button>
          {/* The device's initials, as V1's header had them (decorative). */}
          <div
            aria-hidden="true"
            className="hidden h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-accent/40 bg-accent/15 font-mono text-sm font-bold text-accent-text sm:flex"
          >
            {deviceInitials(device?.name)}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-semibold text-text">
                {device?.name || `Device #${deviceId}`}
              </h1>
              {/*
                Only the device that exists has a status: while the page is
                loading, or when the load failed, there is nothing to badge.
                A retired device is not polled, so its stored status is
                frozen — the badge says "retired", not a stale "online".
              */}
              {device ? (
                (() => {
                  const tone = deviceStatusTone(device.status, Boolean(device.retired_at));
                  return (
                    <span
                      className={cn(
                        'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                        tone === 'ok' && 'bg-sig-ok/15 text-sig-ok-text',
                        tone === 'crit' && 'bg-sig-crit/15 text-sig-crit-text',
                        tone === 'warn' && 'bg-sig-warn/15 text-sig-warn-text',
                        tone === 'muted' && 'bg-bg-panel text-text-dim',
                      )}
                    >
                      {device.retired_at ? 'retired' : device.status || 'unknown'}
                    </span>
                  );
                })()
              ) : null}
            </div>
            {device ? (
              <>
                <div className="text-xs font-mono text-text-dim mt-0.5">
                  {device.ip_address}
                  {device.snmp_port ? `:${device.snmp_port}` : ''} • {device.vendor || 'Firewall'}{' '}
                  {device.model || ''} {device.os_version ? `(${device.os_version})` : ''}
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-text-faint">
                  {probeName(device) ? <span>Probe: {probeName(device)}</span> : null}
                  {siteName(device) ? <span>Site: {siteName(device)}</span> : null}
                  {device.last_polled ? (
                    <span title={formatDateTime(device.last_polled)}>
                      Last polled: {formatRelativeTime(device.last_polled)}
                    </span>
                  ) : null}
                </div>
                {device.description ? (
                  <p className="mt-0.5 max-w-2xl text-[11px] text-text-dim">{device.description}</p>
                ) : null}
                {device.uuid ? (
                  <div className="mt-1">
                    <DeviceUuid uuid={device.uuid} compact />
                  </div>
                ) : null}
              </>
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 self-start">
          {/*
            One click to an SSH session in the operator's own client
            (V1: cmd/api/static/js/admin-device-detail.js:299-304).
          */}
          <SshLaunchLink device={device} />
          {/*
            The pivot to the device's full alert history. The Alerts page
            reads `device_id` out of the URL (V1: cmd/api/static/js/
            admin-device-detail.js:1562-1565), so the link carries the filter
            and the page applies it.
          */}
          <Link
            to={`/alerts?device_id=${deviceId}`}
            className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text-dim hover:text-text"
          >
            View all alerts for this device
          </Link>
        </div>
      </div>

      {gone ? (
        <div
          role="status"
          className="rounded-xl border border-border bg-bg-card p-6 text-center"
        >
          <h2 className="text-sm font-semibold text-text">
            {purgedAway ? 'This device was permanently deleted' : 'This device no longer exists'}
          </h2>
          <p className="mt-1 text-xs text-text-dim">
            {purgedAway
              ? `The purge removed the device and all of its history${purgeJob ? ` (${purgeProgressText(purgeJob)})` : ''}.`
              : 'It was permanently deleted, or the link points to a device that never existed.'}
          </p>
          <div className="mt-3 flex justify-center">
            <Button variant="secondary" onClick={() => navigate('/devices')}>
              Back to the device list
            </Button>
          </div>
        </div>
      ) : isLoading ? (
        <div className="rounded-xl border border-border bg-bg-card p-8 text-center text-sm text-text-dim">
          Loading device telemetry…
        </div>
      ) : detailError && !detail ? (
        // A failed load is an ERROR, not an empty device: the console must
        // not render a device with no telemetry when the server refused.
        // Only a load with NOTHING to show lands here — the page refreshes
        // every 15 s, and one failed refresh must not replace a page the
        // operator is reading.
        <div
          role="alert"
          className="rounded-xl border border-sig-crit/40 bg-sig-crit/10 p-6 text-center"
        >
          <h2 className="text-sm font-semibold text-sig-crit-text">
            This device could not be loaded
          </h2>
          <p className="mt-1 text-xs text-text-dim">
            {detailError instanceof Error ? detailError.message : 'The request failed.'}
          </p>
          <div className="mt-3 flex justify-center gap-2">
            <Button variant="secondary" onClick={() => void refetchDetail()}>
              Retry
            </Button>
            <Button variant="ghost" onClick={() => navigate('/devices')}>
              Back to the device list
            </Button>
          </div>
        </div>
      ) : (
        <>
          {/*
            The retired banner. It sits at the TOP of a retired device's
            page and carries the restore, the purge and the escape from a
            running purge.
          */}
          <DeviceLifecycleBanner
            retiredAt={device?.retired_at ?? null}
            purgeJob={purgeJob ?? null}
            isAdmin={isAdmin}
            restorePending={restoreDeviceMutation.isPending}
            onRestore={() => restoreDeviceMutation.mutate({})}
            onPurge={() => setPurgeDialogOpen(true)}
            onCancelPurge={() => setCancelPurgeOpen(true)}
            canRestore={operatorGate.allowed}
            restoreReason={operatorGate.reason}
          />

          {/*
            The device's own numbers, above the tabs: sessions, uptime, the
            session rates, IPv6 sessions, SSL-VPN, the signature versions and
            the firmware — each one only when the device reports it.
          */}
          <DeviceHeaderStats status={systemStatus} />

          {/* The gauges and the three telemetry charts. */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-text">Telemetry</h2>
              <p className="text-[10px] text-text-faint">
                Drag across a chart to zoom in; double-click a zoomed chart to reset.
              </p>
            </div>
            {chartRangePills}
          </div>
          <DeviceOverviewPanels
            status={systemStatus}
            sensors={sensors}
            charts={chartSeries}
            isLoading={statusLoading}
            // A failed REFRESH keeps the charts that are on screen; only a
            // request with nothing to show replaces them with the error.
            error={
              statusError && !statusHistory
                ? statusError instanceof Error
                  ? statusError.message
                  : 'request failed'
                : null
            }
            onRetry={() => void refetchStatus()}
            onCancelLoad={statusLoad.chartProps.onCancelLoad}
            notice={statusLoad.chartProps.notice}
            failedEmptyMessage={statusLoad.chartProps.emptyMessage}
            zoom={statusZoom}
            onZoom={setStatusZoom}
            onResetZoom={() => setStatusZoom(null)}
          />

          {/* 7-Tab Bar */}
          <div className="flex flex-wrap items-center gap-1 rounded-lg bg-bg-panel p-1 border border-border self-start">
            {tabs.map((t) => {
              const Icon = t.icon;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setActiveTab(t.id)}
                  aria-current={activeTab === t.id ? 'page' : undefined}
                  className={cn(
                    'flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors',
                    activeTab === t.id
                      ? 'bg-bg-card text-text shadow-xs border border-border'
                      : 'text-text-dim hover:text-text'
                  )}
                >
                  <Icon className="h-3.5 w-3.5 text-accent" />
                  {t.label}
                  {(() => {
                    const badge = tabBadges[t.id as keyof typeof tabBadges];
                    if (!badge) return null;
                    return (
                      <span
                        title={badge.title}
                        className={cn(
                          'rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold',
                          badge.tone === 'ok' && 'bg-sig-ok/15 text-sig-ok-text',
                          badge.tone === 'crit' && 'bg-sig-crit/15 text-sig-crit-text',
                          badge.tone === 'neutral' && 'bg-bg-panel text-text-dim',
                        )}
                      >
                        {badge.text}
                        <span className="sr-only"> — {badge.title}</span>
                      </span>
                    );
                  })()}
                </button>
              );
            })}
          </div>

          {activeTab === 'interfaces' && (
            <div className="rounded-xl border border-border bg-bg-card p-4">
              <h2 className="text-sm font-semibold text-text mb-3">
                Physical & Logical Interfaces ({interfaces.length})
              </h2>
              <InterfaceTable
                deviceId={deviceId}
                interfaces={interfaces}
                expandedIndex={expandedIface}
                onToggleExpand={(ifIndex) =>
                  setExpandedIface(expandedIface === ifIndex ? null : ifIndex)
                }
                canEditPublic={isAdmin}
              />

              {expandedIface != null && (
                <div className="mt-4">
                  <BandwidthChart
                    title={`${
                      interfaces.find((i) => i.index === expandedIface)?.name ||
                      `Interface ${expandedIface}`
                    } traffic`}
                    badge={ifaceChart?.source || undefined}
                    controls={chartRangePills}
                    data={ifaceData}
                    view={ifaceView}
                    onViewChange={setIfaceView}
                    zoom={ifaceZoom}
                    onZoom={setIfaceZoom}
                    onResetZoom={() => setIfaceZoom(null)}
                    isLoading={ifaceFetching && (ifaceStale || !ifaceChart)}
                    error={ifaceError instanceof Error ? ifaceError.message : null}
                    onRetry={() => void refetchIface()}
                    onCancelLoad={ifaceLoad.chartProps.onCancelLoad}
                    notice={ifaceLoad.chartProps.notice}
                    emptyMessage="Not enough history for this interface in this range."
                  />
                  <div className="mt-4">
                    <InterfaceSamplesTable
                      deviceId={deviceId}
                      ifIndex={expandedIface}
                      name={
                        interfaces.find((i) => i.index === expandedIface)?.name ||
                        `Interface ${expandedIface}`
                      }
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          {activeTab === 'vpn' && (
            <div className="rounded-xl border border-border bg-bg-card p-4">
              <h2 className="text-sm font-semibold text-text mb-3">
                IPSec & SSL-VPN Tunnels ({vpns.length})
              </h2>
              <VpnTunnelTable
                tunnels={vpns}
                vendor={device?.vendor}
                expandedName={expandedTunnel}
                onToggleExpand={(key) =>
                  setExpandedTunnel(expandedTunnel === key ? null : key)
                }
              />

              {expandedTunnel != null && expandedTunnelRow ? (
                <div className="mt-4">
                  {tunnelGroup === '' ? (
                    // A row with no name, no phase 1 and no group cannot be
                    // charted: the server sums a tunnel's traffic by its
                    // group, and this row has none.
                    <p className="rounded-lg border border-border bg-bg-card p-4 text-xs text-text-dim">
                      This tunnel reports no name, so there is no traffic history to chart for it.
                    </p>
                  ) : (
                    <BandwidthChart
                      title={`${tunnelDisplayName(expandedTunnelRow)} traffic`}
                      controls={chartRangePills}
                      data={tunnelData}
                      view={tunnelView}
                      onViewChange={setTunnelView}
                      zoom={tunnelZoom}
                      onZoom={setTunnelZoom}
                      onResetZoom={() => setTunnelZoom(null)}
                      isLoading={tunnelFetching && (tunnelStale || !tunnelChart)}
                      error={tunnelError instanceof Error ? tunnelError.message : null}
                      onRetry={() => void refetchTunnel()}
                      onCancelLoad={tunnelLoad.chartProps.onCancelLoad}
                      notice={tunnelLoad.chartProps.notice}
                      emptyMessage="Not enough history for this tunnel in this range."
                    />
                  )}
                </div>
              ) : null}
            </div>
          )}

          {activeTab === 'resources' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-text">
                  Per-core CPU, filesystems & load
                </h2>
              </div>
              {/*
                The gauges and the three telemetry charts moved ABOVE the tabs:
                V1 drew them on the device page itself
                (web/admin/device-detail.html:111-184), and V2 hid them in
                this tab and only fetched the history when it opened.
              */}
              {/* Each panel says, when empty, what it is waiting for. */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <CoreCpuPanel processors={processorStats} />
                <DiskUsagePanel disks={disks} hideWhenEmpty={Boolean(loadAverage)} />
                {loadAverage && (
                  <div className="lg:col-span-2">
                    <LoadAveragePanel load={loadAverage} />
                  </div>
                )}
              </div>
              <ProcessSnapshotsPanel deviceId={deviceId} />
            </div>
          )}

          {activeTab === 'security' && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                <SecurityStatsPanel stats={securityStats} />
                <SecurityHistoryPanel deviceId={deviceId} />
              </div>
              <LicencePanel licences={licenceInfo} />

              {/*
                The per-device alert override. The console had only the
                GLOBAL thresholds, so a noisy device could not be given its
                own numbers — every device in the fleet raised on the same
                ones.
              */}
              <div className="rounded-xl border border-border bg-bg-card p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-xs font-semibold text-text">
                      Alert thresholds & routing
                    </h3>
                    <p className="text-[11px] text-text-faint">
                      Override the global thresholds for this device only.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setAlertConfigOpen(true)}
                    className="rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-xs font-medium text-text-dim hover:text-text"
                  >
                    Alert overrides
                  </button>
                </div>
              </div>
              <div className="rounded-xl border border-border bg-bg-card p-4">
                <h2 className="text-sm font-semibold text-text">
                  Vendor telemetry capability matrix
                </h2>
                <p className="mt-0.5 text-[11px] text-text-faint">
                  Static vendor profile joined with the fields this device was observed sending.
                </p>
                <div className="mt-3">
                  {isAdmin ? (
                    <DeviceCapabilitiesPanel
                      capabilities={capabilities}
                      isLoading={capabilitiesLoading}
                    />
                  ) : (
                    <p className="text-xs text-text-dim">
                      The capability matrix is shown to administrators only.
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}

          {activeTab === 'diagnostics' && (
            <div className="space-y-4">
              <div className="rounded-xl border border-border bg-bg-card p-4 space-y-2">
                <h2 className="text-sm font-semibold text-text">
                  Polling & Reachability Diagnostics
                </h2>
                <p className="text-xs text-text-dim">
                  Last polled: {formatRelativeTime(device?.last_polled)}
                </p>
              </div>
              <AvailabilityPanel
                deviceId={deviceId}
                deviceName={device?.name ?? `device ${deviceId}`}
              />
              <InterfaceErrorsPanel deviceId={deviceId} interfaceNames={interfaceNames} />
              <HAPanel rows={haStatus} />
              <SdwanPanel rows={sdwanHealth} />
              <PingSlaPanel rows={pingStats} />
            </div>
          )}

          {activeTab === 'config' && (
            <div className="rounded-xl border border-border bg-bg-card p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-text">
                    Configuration Revisions ({configRevs.length})
                  </h2>
                  <p className="text-[11px] text-text-faint">
                    Pick two revisions to compare. Volatile values (IV churn, save timestamps) are
                    normalised before diffing.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {/*
                    What Compare will do, before it is clicked: which two
                    revisions, and whether they share a normalized hash (the
                    diff will then say "no real changes").
                  */}
                  <span className="text-[11px] text-text-dim" aria-live="polite">
                    {compareHint(selectedFrom, selectedTo)}
                  </span>
                  <button
                    type="button"
                    disabled={
                      !selectedFrom ||
                      !selectedTo ||
                      selectedFrom.id === selectedTo.id ||
                      !adminGate.allowed
                    }
                    // The diff is ADMIN-only: a revision embeds credentials.
                    title={adminGate.reason}
                    onClick={() => setDiffOpen(true)}
                    className="rounded-md bg-accent px-3.5 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    Compare revisions
                  </button>
                </div>
              </div>

              <ResponsiveDataView
                data={configRevs}
                columns={configRevisionColumns}
                getRowId={(rev) => String(rev.id)}
                isLoading={configLoading}
                isError={Boolean(configError) && !configHistory}
                error={configError}
                onRetry={() => void refetchConfigHistory()}
                emptyTitle="No configuration backups archived yet."
                emptyDescription="Backups are created when polling detects device configuration changes."
                renderMobileCard={(rev) => (
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-xs font-semibold text-text">#{rev.id}</span>
                          {rev.id === newestRevisionId ? (
                            <span className="rounded bg-sig-ok/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sig-ok-text">
                              Current
                            </span>
                          ) : null}
                        </div>
                        <div className="text-[11px] text-text-faint">
                          {formatDateTime(rev.first_seen_at || rev.timestamp)}
                        </div>
                      </div>
                      <div className="flex items-center gap-3">
                        <label className="inline-flex items-center gap-1 text-xs text-text cursor-pointer">
                          <input
                            type="radio"
                            name="cfg-diff-from-mobile"
                            aria-label={`Use revision ${rev.id} as the diff base`}
                            checked={diffFrom === rev.id}
                            onChange={() => setDiffFrom(rev.id)}
                          />
                          <span className="text-[11px] text-text-dim">From</span>
                        </label>
                        <label className="inline-flex items-center gap-1 text-xs text-text cursor-pointer">
                          <input
                            type="radio"
                            name="cfg-diff-to-mobile"
                            aria-label={`Compare revision ${rev.id}`}
                            checked={diffTo === rev.id}
                            onChange={() => setDiffTo(rev.id)}
                          />
                          <span className="text-[11px] text-text-dim">To</span>
                        </label>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-[11px] text-text-dim">
                      <span className="inline-flex items-center gap-1.5">
                        {rev.trigger_source || 'poll'}
                        <QualityBadge quality={rev.backup_quality} />
                      </span>
                      <ChangedBy revision={rev} />
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-[11px] text-text-faint">
                      <span>
                        Last verified {formatRelativeTime(lastVerifiedAt(rev))} ·
                        verified {rev.verify_count || 1}×
                      </span>
                      {rev.length ? <span>{formatBytes(rev.length)}</span> : null}
                    </div>
                    {rev.checksum && (
                      <div className="font-mono text-[10px] text-text-faint">
                        Checksum: {rev.checksum.slice(0, 12)}
                      </div>
                    )}
                  </div>
                )}
              />

              <ConfigDiffDrawer
                key={`${diffFrom ?? 0}:${diffTo ?? 0}`}
                open={diffOpen}
                onOpenChange={setDiffOpen}
                deviceId={Number(deviceId)}
                from={selectedFrom}
                to={selectedTo}
              />

              <SlideOverDrawer
                open={revisionToView != null}
                onOpenChange={(open) => {
                  if (!open) setRevisionToView(null);
                }}
                title={`Configuration revision #${revisionToView ?? ''}`}
                subtitle={
                  viewedRevision
                    ? `${formatDateTime(viewedRevision.timestamp)} · ${viewedRevision.length} bytes`
                    : undefined
                }
                size="2xl"
                footer={
                  <div className="flex w-full items-center justify-between gap-2">
                    <a
                      href={`/admin/api/devices/${deviceId}/config-history/${revisionToView ?? ''}`}
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text-dim hover:text-text"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download
                    </a>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          const text = viewedRevision?.config_text;
                          if (!text) return;
                          if (!navigator.clipboard) {
                            toast({
                              title: 'Copy unavailable',
                              description: 'The clipboard API needs a secure context.',
                              variant: 'error',
                            });
                            return;
                          }
                          void navigator.clipboard
                            .writeText(text)
                            .then(() => toast({ title: 'Config copied', variant: 'success' }))
                            .catch(() => toast({ title: 'Copy failed', variant: 'error' }));
                        }}
                        className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text"
                      >
                        Copy config
                      </button>
                      <button
                        type="button"
                        onClick={() => setRevisionToView(null)}
                        className="rounded-md bg-accent px-4 py-1.5 text-xs font-semibold text-on-accent"
                      >
                        Close
                      </button>
                    </div>
                  </div>
                }
              >
                {revisionLoading ? (
                  <p className="p-6 text-center text-xs text-text-dim">Loading revision…</p>
                ) : revisionError ? (
                  <div className="m-4 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text" role="alert">
                    Could not load the revision:{' '}
                    {revisionError instanceof Error ? revisionError.message : 'request failed'}
                  </div>
                ) : viewedRevision?.config_text ? (
                  <div className="space-y-2">
                    <div className="font-mono text-[11px] text-text-faint">
                      checksum {viewedRevision.checksum?.slice(0, 16)}
                    </div>
                    <pre className="max-h-[70vh] overflow-auto rounded-lg border border-border bg-bg-panel p-3 font-mono text-[11px] text-text whitespace-pre">
                      {viewedRevision.config_text}
                    </pre>
                  </div>
                ) : (
                  <p className="p-6 text-center text-xs text-text-faint">
                    This revision has no stored config text.
                  </p>
                )}
              </SlideOverDrawer>

              <ConfirmDialog
                open={revisionToDelete != null}
                onOpenChange={(open) => {
                  if (!open) setRevisionToDelete(null);
                }}
                title={`Delete revision #${revisionToDelete ?? ''}?`}
                description="The stored config snapshot is removed permanently; other revisions are untouched."
                confirmLabel="Delete revision"
                destructive
                pending={deleteRevisionMutation.isPending}
                onConfirm={() =>
                  revisionToDelete != null && deleteRevisionMutation.mutate(revisionToDelete)
                }
              />
            </div>
          )}

          {activeTab === 'lifecycle' && (
            <div className="space-y-4">
              <RecentAlertsPanel alerts={recentAlerts} deviceId={deviceId} />
              <PurgeJobPanel deviceId={deviceId} isAdmin={isAdmin} />
              <div className="rounded-xl border border-border bg-bg-card p-5 space-y-4">
              <h2 className="text-sm font-semibold text-text">Device Lifecycle & Permanent Purge</h2>
              <p className="text-xs text-text-dim">
                Retiring a device stops polling while preserving historical telemetry. Permanently purging a retired device deletes all historical rows across every partition.
              </p>
              <div className="flex flex-wrap items-center gap-3">
                {device?.retired_at ? (
                  <>
                    <button
                      type="button"
                      onClick={() => restoreDeviceMutation.mutate({})}
                      // Restoring is an operator action; and while a purge
                      // runs the server refuses it (409: cancel it first).
                      disabled={
                        restoreDeviceMutation.isPending ||
                        !operatorGate.allowed ||
                        isPurgeActive(purgeJob?.status)
                      }
                      title={
                        operatorGate.reason ??
                        (isPurgeActive(purgeJob?.status)
                          ? 'A purge is running — cancel it first'
                          : undefined)
                      }
                      className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <RotateCcw className="h-3.5 w-3.5" /> Restore Active Polling
                    </button>
                    <button
                      type="button"
                      onClick={() => setPurgeDialogOpen(true)}
                      // The purge routes are admin-only. Offered to an
                      // operator, the dialog collected a name, a password and
                      // a code for a request that could only answer 403.
                      disabled={!isAdmin || isPurgeActive(purgeJob?.status)}
                      title={
                        !isAdmin
                          ? 'Admin only — a permanent purge is an admin action'
                          : isPurgeActive(purgeJob?.status)
                            ? 'A purge is already running for this device'
                            : undefined
                      }
                      className="flex items-center gap-1.5 rounded-md bg-sig-crit px-3 py-1.5 text-xs font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Permanently Purge Device Data
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    onClick={() => setRetireConfirmOpen(true)}
                    disabled={!operatorGate.allowed || !device}
                    title={operatorGate.reason}
                    className="flex items-center gap-1.5 rounded-md border border-sig-warn/40 bg-sig-warn/10 px-3 py-1.5 text-xs font-semibold text-sig-warn-text disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <Archive className="h-3.5 w-3.5" /> Retire Device (Preserve History)
                  </button>
                )}
              </div>
              </div>
            </div>
          )}
        </>
      )}

      <ConfirmDialog
        open={retireConfirmOpen}
        onOpenChange={setRetireConfirmOpen}
        title={`Retire ${device?.name ?? 'this device'}?`}
        description="Polling stops within a few minutes. All history is kept, and the device can be restored later."
        confirmLabel="Retire"
        destructive
        pending={retireMutation.isPending}
        onConfirm={() => retireMutation.mutate('retire')}
      />

      <CancelPurgeConfirm
        open={cancelPurgeOpen}
        onOpenChange={setCancelPurgeOpen}
        pending={cancelPurgeMutation.isPending}
        onConfirm={() => cancelPurgeMutation.mutate()}
      />

      {/*
        The purge dialog. The previous one sent only the password and the TOTP
        code, so the server rejected EVERY purge with a 400 on `confirm_name`
        — the feature was present and unusable. This one collects all three
        the server asks for and shows the estimate before the operator commits.
      */}
      <AlertConfigDrawer
        open={alertConfigOpen}
        onOpenChange={setAlertConfigOpen}
        scope="device"
        id={deviceId}
        name={detail?.device?.name ?? `device ${deviceId}`}
        // The Event Profile is assigned through an ADMIN-ONLY endpoint.
        canAssignEventProfile={isAdmin}
      />

      <PurgeDeviceDialog
        open={purgeDialogOpen}
        onOpenChange={setPurgeDialogOpen}
        deviceId={deviceId}
        deviceName={detail?.device?.name ?? `device ${deviceId}`}
        totpEnabled={me?.totp_enabled}
        // The page stays open on the device, as V1 did: the banner follows
        // the job, and the page says so when the device is gone.
        onExistingJob={() => setActiveTab('lifecycle')}
      />

      {/*
        The rename a restore has to be given when an ACTIVE device holds the
        name.
      */}
      <RenameOnRestoreDialog
        open={restoreRenameOpen}
        onOpenChange={(open) => setRestoreRenameOpen(open)}
        defaultName={defaultRestoreName(device?.name)}
        pending={restoreDeviceMutation.isPending}
        onConfirm={(newName) => restoreDeviceMutation.mutate({ name: newName })}
      />
    </div>
  );
}
