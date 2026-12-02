import { useState, useMemo } from 'react';
import { useParams, useNavigate, Link } from 'react-router';
import { useQuery, useMutation, useQueries, useQueryClient } from '@tanstack/react-query';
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
} from 'lucide-react';
import { apiFetch, type MeResponse } from '@/lib/api';
import { hasStoredCredential, isMaskedSecret } from '@/lib/device-secrets';
import { cn, formatDateTime, formatRelativeTime } from '@/lib/utils';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { StatusDot } from '@/components/ui/status-dot';
import { DeviceCapabilitiesPanel } from '@/components/devices/capability-matrix';
import type { DeviceCapabilities } from '@/lib/device-capabilities';
import { SlideOverDrawer, DrawerTab } from '@/components/ui/slide-over-drawer';
import { StepUpAuthDialog } from '@/components/ui/step-up-auth-dialog';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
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
import type { RevisionMeta } from '@/lib/config-diff';
import {
  bucketSeconds,
  counterDeltasToBps,
  numOrNull,
  toBitsPerSecond,
  type ChartSeries,
} from '@/lib/chart';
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
import { DEVICE_VENDORS, DEFAULT_VENDOR } from '@/lib/device-vendors';
import {
  DEFAULT_SNMP_V3_AUTH_PROTOCOL,
  DEFAULT_SNMP_V3_PRIV_PROTOCOL,
  DEFAULT_SNMP_VERSION,
  SNMP_VERSIONS,
  authProtocolOptions,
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
import type {
  DeviceInterface,
  DeviceSensor,
  DeviceSystemStatus,
  DeviceTunnel,
} from '@/lib/device-detail';
import { ColumnDef } from '@tanstack/react-table';
import { Input, Select } from '@/components/ui/input';
import { Field } from '@/components/ui/field';
import { Button } from '@/components/ui/button';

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
  api_insecure_tls?: boolean;
  location?: string;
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

  // The list endpoint always returns EVERY device, retired ones included
  // (GetAllDevices is deliberately unscoped), so the lifecycle tabs filter
  // here. An `include_retired` parameter used to be sent; nothing on the
  // server read it, and a caller trusting it would have been wrong.
  const { data: devicesList, isLoading } = useQuery({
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
        (d.model || '').toLowerCase().includes(q)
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
      if (body.snmp_community === '********') {
        throw new Error('Reveal the stored SNMP community first — testing with the mask always fails.');
      }
      // A DELETED mask is the same case: the save keeps the stored community
      // (an empty value leaves it in place), but a test needs the value
      // itself, and an empty one is refused as "required".
      const v3 = isSnmpV3(editingDevice.snmp_version);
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
        payload.snmpv3_auth_type = body.snmpv3_auth_type ?? DEFAULT_SNMP_V3_AUTH_PROTOCOL;
        payload.snmpv3_priv_type = body.snmpv3_priv_type ?? DEFAULT_SNMP_V3_PRIV_PROTOCOL;
        // The v3 passwords are MASKED on read, exactly like the community
        // string. Dialing the mask would fail for the wrong reason, so the
        // test refuses until the operator reveals the value (or types a new
        // one) — the same rule the community string follows.
        for (const [field, stored] of [
          ['snmpv3_auth_pass', openedDevice.snmpv3_auth_pass],
          ['snmpv3_priv_pass', openedDevice.snmpv3_priv_pass],
        ] as const) {
          const value = body[field];
          if (value === SECRET_MASK || (value === '' && hasStoredCredential(stored))) {
            throw new Error(
              `Reveal the stored ${field === 'snmpv3_auth_pass' ? 'auth' : 'privacy'} password first — testing with the mask always fails.`,
            );
          }
          payload[field] = value ?? '';
        }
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
              <span className="font-semibold text-text">{row.original.name}</span>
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
                <span className="rounded bg-bg-panel px-1.5 py-0.5 text-[10px] uppercase text-text-faint">
                  Retired
                </span>
              )}
            </div>
            <div className="text-[11px] font-mono text-text-dim pl-4">
              {row.original.ip_address} {row.original.vendor ? `• ${row.original.vendor}` : ''}
            </div>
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
          const published = row.original.public_visible !== false;
          return (
            <span
              className={cn(
                'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                published ? 'bg-sig-warn/15 text-sig-warn-text' : 'bg-bg-panel text-text-faint',
              )}
              title={
                published
                  ? 'Published on the unauthenticated public dashboard'
                  : 'Not published on the public dashboard'
              }
            >
              {published ? 'Public' : 'Private'}
            </span>
          );
        },
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1.5" onClick={(e) => e.stopPropagation()}>
            <button
              type="button"
              onClick={() => navigate(`/devices/${row.original.id}`)}
              className="rounded border border-border bg-bg-panel px-2.5 py-1 text-xs font-medium text-text hover:bg-bg-hover"
            >
              Inspect
            </button>
            <button
              type="button"
              onClick={() => openEditDrawer(row.original)}
              className="rounded border border-border bg-bg-panel p-1.5 text-text-dim hover:text-text"
              title="Edit device"
            >
              <Edit3 className="h-3.5 w-3.5" />
            </button>
          </div>
        ),
      },
    ],
    [navigate, enrichments, alertIndicators, liveState]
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
          className="flex items-center gap-1.5 rounded-md bg-accent px-3.5 py-2 text-xs font-semibold text-on-accent hover:opacity-90 self-start"
        >
          <Plus className="h-4 w-4" />
          Add Firewall / Device
        </button>
      </div>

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
        onRowClick={(dev) => navigate(`/devices/${dev.id}`)}
        emptyTitle="No matching firewall devices."
        renderMobileCard={(dev) => (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span
                  className={cn(
                    'h-2.5 w-2.5 rounded-full',
                    dev.status === 'online' ? 'bg-sig-ok' : 'bg-sig-crit'
                  )}
                />
                <span className="font-semibold text-sm text-text">{dev.name}</span>
              </div>
              <span className="font-mono text-xs text-text-dim">{dev.ip_address}</span>
            </div>
            <div className="text-xs text-text-dim">
              {/*
                No Edit button here: the card already carries the row's
                actions column (Inspect, Edit device), so a second Edit made
                two controls for one action on every phone-width card.
              */}
              <span>
                {dev.vendor || 'generic'}
                {dev.retired_at ? ' • retired' : dev.status ? ` • ${dev.status}` : ''}
              </span>
            </div>
          </div>
        )}
      />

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
              disabled={testConnectionMutation.isPending}
              className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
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
                disabled={!editingDevice.name || !editingDevice.ip_address || saveDeviceMutation.isPending}
                onClick={() => saveDeviceMutation.mutate()}
                
              >
                {saveDeviceMutation.isPending ? 'Saving…' : 'Save Device'}
              </Button>
            </div>
          </div>
        }
      >
        {editorTab === 'general' && (
          <div className="space-y-4">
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
                    hint="Required for SNMPv3 with an auth protocol."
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
                    hint="Required for SNMPv3 with a privacy protocol."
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
                          SHA224, SHA256, SHA384, SHA512 and None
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
                          DES, AES, AES192, AES256 and None
                          (internal/config/config.go — SNMPConfig.V3PrivProto,
                          ~:1015-1027).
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

            <div className="border-t border-border pt-4 space-y-4">
              <div>
                <h3 className="text-xs font-semibold text-text">REST API</h3>
                <p className="text-[11px] text-text-faint">
                  The API token is what the IPSec provisioning and configuration
                  backup paths authenticate with. Without it a device can be
                  monitored but never configured.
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
                  hint={
                    editingDevice.vendor === 'opnsense'
                      ? 'OPNsense stores a key and a secret in this ONE field, separated by a colon. Enter them as "key:secret".'
                      : undefined
                  }
                />
              </div>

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
              disabled={testConnectionMutation.isPending}
              className="flex items-center gap-2 rounded-md bg-accent px-4 py-2 text-xs font-semibold text-on-accent hover:opacity-90"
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
    </div>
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
      queryClient.invalidateQueries({ queryKey: ['purge-jobs'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not cancel the purge', description: err.message, variant: 'error' }),
  });

  const rows = (jobs ?? []).filter((job) => job.status === 'pending' || job.status === 'running');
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
              {job.rows_deleted.toLocaleString()} row(s) · {job.tables_done}/{job.tables_total}{' '}
              table(s)
              {job.current_table ? ` · ${job.current_table}` : ''}
            </span>
            <button
              type="button"
              onClick={() => cancelMutation.mutate(job.device_id)}
              disabled={cancelMutation.isPending}
              className="rounded border border-sig-crit/40 bg-sig-crit/10 px-2 py-0.5 text-[10px] font-medium text-sig-crit-text disabled:opacity-50"
            >
              Cancel
            </button>
          </li>
        ))}
      </ul>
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
      return status === 'pending' || status === 'running' ? 3000 : false;
    },
  });

  const cancelMutation = useMutation({
    mutationFn: async () => apiFetch(`/admin/api/devices/${deviceId}/purge/cancel`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Purge cancellation requested', variant: 'info' });
      queryClient.invalidateQueries({ queryKey: ['device-purge-job', deviceId] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not cancel the purge', description: err.message, variant: 'error' }),
  });

  if (!job) return null;

  const running = job.status === 'pending' || job.status === 'running';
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
        {job.rows_deleted.toLocaleString()} row(s) deleted · {job.tables_done}/
        {job.tables_total} table(s)
        {job.current_table ? ` · on ${job.current_table}` : ''}
      </div>
      <div className="text-[10px] text-text-faint">
        Requested by {job.requested_by || 'unknown'}
      </div>
      {job.error ? <div className="text-[11px] text-sig-crit-text">{job.error}</div> : null}
      {running ? (
        <button
          type="button"
          onClick={() => cancelMutation.mutate()}
          disabled={cancelMutation.isPending}
          className="rounded-md border border-sig-crit/40 bg-sig-crit/10 px-2.5 py-1 text-[11px] font-medium text-sig-crit-text disabled:opacity-50"
        >
          Cancel the purge
        </button>
      ) : null}
    </div>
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

function UsageCell({
  enrichment,
  kind,
  state,
}: {
  enrichment: DeviceEnrichment | undefined;
  kind: 'cpu' | 'memory';
  state: LiveColumnState;
}) {
  if (state !== 'ready') return <LiveColumnPlaceholder state={state} />;
  if (!enrichment?.has_status) {
    return (
      <span className="text-xs text-text-faint" title={enrichmentTooltip(enrichment)}>
        No data
      </span>
    );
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
}: {
  enrichment: DeviceEnrichment | undefined;
  state: LiveColumnState;
}) {
  if (state !== 'ready') return <LiveColumnPlaceholder state={state} />;
  if (!enrichment?.has_status) {
    return (
      <span className="text-xs text-text-faint" title={enrichmentTooltip(enrichment)}>
        No data
      </span>
    );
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
    refetchInterval: 15_000,
  });

  // The operator's own account. The purge needs the TOTP code when the
  // account has 2FA, so the dialog has to know whether to ask for it.
  const { data: me } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });
  const isAdmin = me?.role === 'admin';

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
      return status === 'pending' || status === 'running' ? 3000 : false;
    },
  });
  const cancelPurgeMutation = useMutation({
    mutationFn: async () =>
      apiFetch(`/admin/api/devices/${deviceId}/purge/cancel`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Purge cancellation requested', variant: 'info' });
      queryClient.invalidateQueries({ queryKey: ['device-purge-job', deviceId] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not cancel the purge', description: err.message, variant: 'error' }),
  });

  // GetDeviceConfigHistory wraps the rows: {revisions, total_all, ...}. Typing
  // this as an array made `.map` throw and (before the ErrorBoundary) blanked
  // the whole console when the Config tab opened.
  const { data: configHistory, isLoading: configLoading } = useQuery({
    queryKey: ['device-config-history', deviceId],
    queryFn: () =>
      apiFetch<{
        revisions?: RevisionMeta[];
        total_all?: number;
      }>(`/admin/api/devices/${deviceId}/config-history`),
    enabled: activeTab === 'config',
  });
  const configRevs = configHistory?.revisions ?? [];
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
        header: 'Revision',
        cell: ({ row }) => (
          <div>
            <div className="font-mono text-text">#{row.original.id}</div>
            <div className="text-[11px] text-text-faint">
              {formatRelativeTime(row.original.timestamp)}
            </div>
          </div>
        ),
      },
      {
        id: 'trigger',
        header: 'Trigger / Quality',
        accessorFn: (row) => `${row.trigger_source || ''} ${row.backup_quality || ''}`,
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {row.original.trigger_source || '—'}
            {row.original.backup_quality ? ` · ${row.original.backup_quality}` : ''}
          </span>
        ),
      },
      {
        id: 'changed_by',
        header: 'Changed by',
        accessorFn: (row) => row.changed_by || (row.attribution_checked ? 'out-of-band' : '—'),
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {row.original.changed_by || (row.original.attribution_checked ? 'out-of-band' : '—')}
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
          return (
            <div className="inline-flex items-center gap-1 justify-end">
              <Button
                variant="icon"
                type="button"
                onClick={() => setRevisionToView(rev.id)}
                aria-label={`View revision ${rev.id}`}
                title="View this revision"
              >
                <Eye className="h-3.5 w-3.5" />
              </Button>
              <a
                href={`/admin/api/devices/${deviceId}/config-history/${rev.id}`}
                title="Download this revision"
                className="inline-flex rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text"
              >
                <Download className="h-3.5 w-3.5" />
              </a>
              <Button
                variant="danger-icon"
                type="button"
                onClick={() => setRevisionToDelete(rev.id)}
                aria-label={`Delete revision ${rev.id}`}
                title="Delete this revision"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          );
        },
      },
    ],
    [diffFrom, diffTo, deviceId],
  );

  const { data: capabilities, isLoading: capabilitiesLoading } = useQuery({
    queryKey: ['device-capabilities', deviceId],
    queryFn: () => apiFetch<DeviceCapabilities>(`/admin/api/devices/${deviceId}/capabilities`),
    enabled: activeTab === 'security',
  });

  const retireMutation = useMutation({
    mutationFn: async (action: 'retire' | 'restore') =>
      apiFetch(`/admin/api/devices/${deviceId}/${action}`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Device lifecycle updated', variant: 'success' });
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

  const [chartRange, setChartRange] = useState<string>('24h');
  const [expandedIface, setExpandedIface] = useState<number | null>(null);
  const [expandedTunnel, setExpandedTunnel] = useState<string | null>(null);

  const {
    data: statusHistory,
    isLoading: statusLoading,
    error: statusError,
  } = useQuery({
    queryKey: ['device-status-history', deviceId, chartRange],
    queryFn: () =>
      apiFetch<{ buckets?: any[] }>(
        `/admin/api/devices/${deviceId}/status-history?range=${chartRange}`,
      ),
    // NOT gated on the Resources tab: the gauges and the three telemetry
    // charts are part of the device page's header, and they are fetched as
    // soon as the page opens.
    enabled: Boolean(deviceId),
  });
  const buckets = statusHistory?.buckets ?? [];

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

  const { data: ifaceChart, isLoading: ifaceLoading } = useQuery({
    queryKey: ['iface-chart', deviceId, expandedIface, chartRange],
    queryFn: async () => {
      const base = `/admin/api/devices/${deviceId}/interfaces/${expandedIface}`;
      const [sflow, snmp] = await Promise.all([
        apiFetch<any[]>(`${base}/sflow-chart?range=${chartRange}`).catch(() => []),
        apiFetch<any[]>(`${base}/chart?range=${chartRange}`).catch(() => []),
      ]);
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
  });

  const ifaceSeries = useMemo(() => {
    const rows = ifaceChart?.rows ?? [];
    const ts = rows.map((r: any) => Number(r.bucket_ms) || 0);
    // Interface rows are cumulative counters; per-interval deltas (not a single
    // median span) are what the classic console plots.
    return {
      timestamps: ts,
      series: [
        {
          label: 'In',
          color: 'var(--fwmon-series-1)',
          values: counterDeltasToBps(
            rows.map((r: any) => numOrNull(r.in_bytes)),
            ts,
          ),
        },
        {
          label: 'Out',
          color: 'var(--fwmon-series-3)',
          values: counterDeltasToBps(
            rows.map((r: any) => numOrNull(r.out_bytes)),
            ts,
          ),
        },
      ] as ChartSeries[],
    };
  }, [ifaceChart]);

  const { data: tunnelChart, isLoading: tunnelLoading } = useQuery({
    queryKey: ['vpn-chart', deviceId, expandedTunnel, chartRange],
    queryFn: () => {
      // A logical tunnel is several vpn_status rows (provisioned name, dialup
      // counters, …). The group endpoint is the one that aggregates them, and
      // the group rides in the query string because names may contain '/'.
      const row = vpns.find((v: any) => v.tunnel_name === expandedTunnel);
      const group = row?.tunnel_group || row?.phase1_name || expandedTunnel || '';
      return apiFetch<any[]>(
        `/admin/api/devices/${deviceId}/vpn-group-chart?group=${encodeURIComponent(group)}&range=${chartRange}`,
      );
    },
    enabled: Boolean(deviceId) && activeTab === 'vpn' && expandedTunnel != null,
  });

  const tunnelSeries = useMemo(() => {
    const rows = Array.isArray(tunnelChart) ? tunnelChart : [];
    const ts = rows.map((r: any) => Number(r.bucket_ms) || 0);
    const seconds = bucketSeconds(ts);
    return {
      timestamps: ts,
      series: [
        {
          label: 'In',
          color: 'var(--fwmon-series-1)',
          values: toBitsPerSecond(
            rows.map((r: any) => numOrNull(r.in_bytes)),
            seconds,
          ),
        },
        {
          label: 'Out',
          color: 'var(--fwmon-series-3)',
          values: toBitsPerSecond(
            rows.map((r: any) => numOrNull(r.out_bytes)),
            seconds,
          ),
        },
      ] as ChartSeries[],
    };
  }, [tunnelChart]);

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
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-semibold text-text">
                {device?.name || `Device #${deviceId}`}
              </h1>
              <span
                className={cn(
                  'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                  device?.status === 'online'
                    ? 'bg-sig-ok/15 text-sig-ok-text'
                    : 'bg-sig-crit/15 text-sig-crit-text'
                )}
              >
                {device?.status || 'unknown'}
              </span>
            </div>
            <div className="text-xs font-mono text-text-dim mt-0.5">
              {device?.ip_address} • {device?.vendor || 'Firewall'} {device?.model || ''}{' '}
              {device?.os_version ? `(${device.os_version})` : ''}
            </div>
          </div>
        </div>

        {/*
          The pivot to the device's full alert history. The Alerts page
          reads `device_id` out of the URL (V1: cmd/api/static/js/
          admin-device-detail.js:1562-1565), so the link carries the filter
          and the page applies it.
        */}
        <Link
          to={`/alerts?device_id=${deviceId}`}
          className="self-start rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text-dim hover:text-text"
        >
          View all alerts for this device
        </Link>
      </div>

      {isLoading ? (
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
            onCancelPurge={() => cancelPurgeMutation.mutate()}
          />

          {/*
            The device's own numbers, above the tabs: sessions, uptime, the
            session rates, IPv6 sessions, SSL-VPN, the signature versions and
            the firmware — each one only when the device reports it.
          */}
          <DeviceHeaderStats status={systemStatus} />

          {/* The gauges and the three telemetry charts. */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-text">Telemetry</h2>
            {chartRangePills}
          </div>
          <DeviceOverviewPanels
            status={systemStatus}
            sensors={sensors}
            charts={chartSeries}
            isLoading={statusLoading}
            error={statusError instanceof Error ? statusError.message : null}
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
                <div className="mt-4 rounded-lg border border-border bg-bg-card p-4">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <h3 className="text-xs font-semibold text-text">
                        {interfaces.find((i) => i.index === expandedIface)?.name ||
                          `Interface ${expandedIface}`}{' '}
                        traffic
                      </h3>
                      {ifaceChart?.source && (
                        <span className="rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-accent-text">
                          {ifaceChart.source}
                        </span>
                      )}
                    </div>
                    {chartRangePills}
                  </div>
                  <TimeSeriesChart
                    timestamps={ifaceSeries.timestamps}
                    series={ifaceSeries.series}
                    kind="bps"
                    isLoading={ifaceLoading}
                    emptyMessage="Not enough history for this interface in this range."
                  />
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
                onToggleExpand={(name) =>
                  setExpandedTunnel(expandedTunnel === name ? null : name)
                }
              />

              {expandedTunnel != null && (
                <div className="mt-4 rounded-lg border border-border bg-bg-card p-4">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-text">
                      {expandedTunnel} traffic
                    </h3>
                    {chartRangePills}
                  </div>
                  <TimeSeriesChart
                    timestamps={tunnelSeries.timestamps}
                    series={tunnelSeries.series}
                    kind="bps"
                    isLoading={tunnelLoading}
                    emptyMessage="Not enough history for this tunnel in this range."
                  />
                </div>
              )}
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
              {(processorStats.length > 0 || disks.length > 0 || loadAverage) && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <CoreCpuPanel processors={processorStats} />
                  <DiskUsagePanel disks={disks} />
                  {loadAverage && (
                    <div className="lg:col-span-2">
                      <LoadAveragePanel load={loadAverage} />
                    </div>
                  )}
                </div>
              )}
              {processorStats.length === 0 && disks.length === 0 && !loadAverage && (
                <div className="rounded-xl border border-border bg-bg-card p-4 text-xs text-text-dim">
                  This device does not report per-core CPU, filesystem or load telemetry.
                </div>
              )}
            </div>
          )}

          {activeTab === 'security' && (
            <div className="space-y-4">
              <SecurityStatsPanel stats={securityStats} />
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
              {!securityStats && licenceInfo.length === 0 && (
                <div className="rounded-xl border border-border bg-bg-card p-4 text-xs text-text-dim">
                  This device does not report security inspection counters or licences.
                </div>
              )}
              <div className="rounded-xl border border-border bg-bg-card p-4">
                <h2 className="text-sm font-semibold text-text">
                  Vendor telemetry capability matrix
                </h2>
                <p className="mt-0.5 text-[11px] text-text-faint">
                  Static vendor profile joined with the fields this device was observed sending.
                </p>
                <div className="mt-3">
                  <DeviceCapabilitiesPanel
                    capabilities={capabilities}
                    isLoading={capabilitiesLoading}
                  />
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
              <HAPanel rows={haStatus} />
              <SdwanPanel rows={sdwanHealth} />
              <PingSlaPanel rows={pingStats} />
              {haStatus.length === 0 && sdwanHealth.length === 0 && pingStats.length === 0 && (
                <div className="rounded-xl border border-border bg-bg-card p-4 text-xs text-text-dim">
                  This device does not report HA, SD-WAN or ping-SLA telemetry.
                </div>
              )}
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
                <div className="flex items-center gap-2">
                  <span className="text-[11px] text-text-dim">
                    {selectedFrom?.id ?? '—'} → {selectedTo?.id ?? '—'}
                  </span>
                  <button
                    type="button"
                    disabled={!selectedFrom || !selectedTo || selectedFrom.id === selectedTo.id}
                    onClick={() => setDiffOpen(true)}
                    className="rounded-md bg-accent px-3.5 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:opacity-40"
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
                emptyTitle="No configuration backups archived yet."
                emptyDescription="Backups are created when polling detects device configuration changes."
                renderMobileCard={(rev) => (
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-mono text-xs font-semibold text-text">#{rev.id}</div>
                        <div className="text-[11px] text-text-faint">
                          {formatRelativeTime(rev.timestamp)}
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
                      <span>
                        {rev.trigger_source || '—'}
                        {rev.backup_quality ? ` · ${rev.backup_quality}` : ''}
                      </span>
                      <span>{rev.changed_by || (rev.attribution_checked ? 'out-of-band' : '—')}</span>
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
                      disabled={restoreDeviceMutation.isPending}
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
                      disabled={!isAdmin}
                      title={isAdmin ? undefined : 'Admin only — a permanent purge is an admin action'}
                      className="flex items-center gap-1.5 rounded-md bg-sig-crit px-3 py-1.5 text-xs font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Permanently Purge Device Data
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    onClick={() => retireMutation.mutate('retire')}
                    className="flex items-center gap-1.5 rounded-md border border-sig-warn/40 bg-sig-warn/10 px-3 py-1.5 text-xs font-semibold text-sig-warn-text"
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
        onPurged={() => navigate('/devices')}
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
