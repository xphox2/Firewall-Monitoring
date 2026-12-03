import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  HardDrive,
  Database,
  Archive,
  Sliders,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  PauseCircle,
  RotateCcw,
  Search,
  FolderOpen,
  Play,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { apiFetch, ApiError, hasMinRole, type MeResponse } from '@/lib/api';
import { roleRequirement, useRouteGate, useSession } from '@/lib/role-gate';
import { cn, formatBytes, formatDateTime, formatNumber } from '@/lib/utils';
import { StickySaveBar } from '@/components/ui/sticky-save-bar';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import type { ColumnDef } from '@tanstack/react-table';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { StepUpAuthDialog, type StepUpCredentials } from '@/components/ui/step-up-auth-dialog';
import { ArchiveRestores } from '@/components/storage/archive-restores';
import { useToast } from '@/components/ui/toast';
import { Textarea } from '@/components/ui/input';
import { Select } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { ArchiveIssueList, type ArchiveIssueJump } from '@/components/storage/archive-issue-list';
import { ArchiveStreamTable } from '@/components/storage/archive-stream-table';
import { ArchiveDetails } from '@/components/storage/archive-details';
import { ArchiveTestResultView } from '@/components/storage/archive-test-result';
import { FolderPicker } from '@/components/storage/folder-picker';
import { LiveAge, LiveRelativeTime } from '@/components/storage/archive-details';
import {
  archiveBehindFact,
  archiveIssueCounts,
  archiveStreamRows,
  archiveTargetFact,
  formatUtc,
  type ArchiveParkedChunk,
  type ArchiveStatusResponse,
} from '@/lib/archive-status';
import {
  archiveChangedDraft,
  archiveChangedKeys,
  archiveStreamWarnings,
  type ArchiveSaveResult,
  type ArchiveSettingsResponse,
  type ArchiveTestResult,
} from '@/lib/archive-settings';

// --- Types matching Go backend ---

interface ArchiveGateStream {
  stream: string;
  enabled: boolean;
  override_active: boolean;
  override_until?: string | null;
}

interface ArchiveGateResponse {
  streams?: ArchiveGateStream[];
  max_hours?: number;
}

interface SystemSettingRow {
  key: string;
  value: string;
  category: string;
  type: string;
}

interface RetentionField {
  key: string;
  env_key: string;
  label: string;
  hint: string;
  unit: string;
  min: number;
  max: number;
  value: string;
  stored: string;
  env_value: string;
  source: 'ui' | 'env' | 'default';
}

interface SyslogSeverityRow {
  severity: number;
  name: string;
  days: number;
  months?: number;
  forever?: boolean;
  inherited?: boolean;
  tracked?: boolean;
  est_rows?: number;
  est_bytes?: number;
  rate_available?: boolean;
  rows_per_day?: number;
  bytes_per_day?: number;
  projected_bytes?: number;
  projected_forever?: boolean;
}

interface SyslogRetentionResponse {
  default_set: boolean;
  stats_available: boolean;
  rate_hours?: number;
  disk_width_measured?: boolean;
  volume_known?: boolean;
  volume_total_bytes?: number;
  volume_total_derived?: boolean;
  database_bytes?: number;
  current_syslog_bytes?: number;
  projected_syslog_bytes?: number;
  projected_forever?: boolean;
  severities: SyslogSeverityRow[];
}

type StorageTab = 'retention' | 'archive-status' | 'archive-config';

function categorizeRetentionKey(key: string): string {
  if (key.includes('flow') || key.includes('sflow')) return 'Network Flows';
  if (key.includes('syslog') || key.includes('event') || key.includes('trap') || key.includes('alert'))
    return 'Logs, Events & Alerts';
  if (
    key.includes('interface') ||
    key.includes('status') ||
    key.includes('ping') ||
    key.includes('vpn') ||
    key.includes('sensor') ||
    key.includes('proc')
  )
    return 'Device Telemetry';
  return 'System & History';
}

const ARCHIVE_LABELS: Record<string, { label: string; hint: string; group: string }> = {
  ARCHIVE_TARGET: {
    label: 'Archive Storage Target',
    hint: 'S3-compatible object storage (Backblaze B2, AWS S3, MinIO) or a host-mounted local/NFS directory.',
    group: 'Target & Endpoint',
  },
  ARCHIVE_LOCAL_DIR: {
    label: 'Local Archive Directory',
    hint: 'Existing directory under ARCHIVE_ALLOWED_ROOT outside the Postgres volume.',
    group: 'Target & Endpoint',
  },
  ARCHIVE_S3_ENDPOINT: {
    label: 'S3 Endpoint URL',
    hint: 'https://host only (e.g. https://s3.us-west-002.example.com).',
    group: 'Target & Endpoint',
  },
  ARCHIVE_S3_REGION: {
    label: 'S3 Region',
    hint: 'Bucket region identifier (e.g. us-west-002).',
    group: 'Target & Endpoint',
  },
  ARCHIVE_S3_ACCESS_KEY_ID: {
    label: 'S3 Access Key ID',
    hint: 'Application key restricted to this bucket/prefix without delete privileges.',
    group: 'Credentials',
  },
  ARCHIVE_S3_SECRET_ACCESS_KEY: {
    label: 'S3 Secret Access Key',
    hint: 'Write-only encrypted secret. Leave blank to keep current secret.',
    group: 'Credentials',
  },
  ARCHIVE_S3_BUCKET: {
    label: 'Bucket Name',
    hint: 'Target S3/B2 bucket name.',
    group: 'Bucket & Object Lock',
  },
  ARCHIVE_S3_PREFIX: {
    label: 'Object Key Prefix',
    hint: 'Prefix prepended to every object (e.g. fwmon/prod).',
    group: 'Bucket & Object Lock',
  },
  ARCHIVE_S3_PATH_STYLE: {
    label: 'Use Path-Style Addressing',
    hint: 'Enable for Backblaze B2, MinIO, and Ceph RGW.',
    group: 'Bucket & Object Lock',
  },
  ARCHIVE_OBJECT_LOCK_MODE: {
    label: 'Object Lock Mode',
    hint: 'GOVERNANCE (recommended) or COMPLIANCE.',
    group: 'Bucket & Object Lock',
  },
  ARCHIVE_OBJECT_LOCK_DAYS: {
    label: 'Object Lock Retention (Days)',
    hint: '0 disables per-object lock retention (max 3000).',
    group: 'Bucket & Object Lock',
  },
  ARCHIVE_STAGING_DIR: {
    label: 'Local Staging Directory',
    hint: 'Directory with >= 2 GiB free where chunks are compressed before upload.',
    group: 'Streams & Staging',
  },
  ARCHIVE_SYSLOG_ENABLED: {
    label: 'Archive Raw Syslog Stream',
    hint: 'Export, verify, and gate raw syslog pruning on verified archive chunks.',
    group: 'Streams & Staging',
  },
  ARCHIVE_FLOWS_ENABLED: {
    label: 'Archive Raw Flows Stream',
    hint: 'Export and verify sFlow, NetFlow, and sFlow interface counters.',
    group: 'Streams & Staging',
  },
  ARCHIVE_WINDOW: {
    label: 'Syslog Export Window (UTC)',
    hint: 'HH:MM-HH:MM (or blank to run continuously).',
    group: 'Schedule & Pacing',
  },
  ARCHIVE_MIN_AGE_HOURS: {
    label: 'Minimum Chunk Age Before Export (Hours)',
    hint: '1 to 168 hours.',
    group: 'Schedule & Pacing',
  },
  ARCHIVE_SEAL_GRACE_HOURS: {
    label: 'Monthly Seal Grace Period (Hours)',
    hint: '6 to 168 hours after month end.',
    group: 'Schedule & Pacing',
  },
  ARCHIVE_SEAL_REVERIFY: {
    label: 'Monthly Seal Verification Mode',
    hint: 'head (check size + ETag) or full (stream back every object).',
    group: 'Schedule & Pacing',
  },
  ARCHIVE_SYSLOG_RATE_ROWS_PER_SEC: {
    label: 'Syslog Export Read Rate (rows/sec)',
    hint: '100 to 100,000 rows/sec.',
    group: 'Schedule & Pacing',
  },
  ARCHIVE_FLOW_RATE_ROWS_PER_SEC: {
    label: 'Flow Export Read Rate (rows/sec)',
    hint: '100 to 100,000 rows/sec.',
    group: 'Schedule & Pacing',
  },
  ARCHIVE_ALLOW_HTTP: {
    label: 'Allow Unencrypted HTTP Endpoint (Lab Only)',
    hint: 'Never enable on untrusted networks.',
    group: 'Schedule & Pacing',
  },
  ARCHIVE_ALLOW_PRIVATE_ENDPOINT: {
    label: 'Allow Private / RFC1918 Endpoint',
    hint: 'Enable for self-hosted MinIO, Garage, or SeaweedFS on LAN.',
    group: 'Schedule & Pacing',
  },
};

const S3_ONLY_RE =
  /^ARCHIVE_(S3_(ENDPOINT|REGION|BUCKET|PATH_STYLE|ACCESS_KEY_ID|SECRET_ACCESS_KEY)|OBJECT_LOCK_|ALLOW_)/;

/**
 * The effective retention window for one syslog severity.
 *
 * The table and the mobile card both show it, so it is computed once.
 */
function syslogEffectiveWindow(sev: any): string {
  if (sev.forever) return 'Kept forever';
  if (sev.months) return `${sev.months} ${sev.months === 1 ? 'month' : 'months'}`;
  return `${sev.days} days`;
}

/**
 * The lowest role each tab is for, from the server's role maps: every role
 * may READ the retention windows (`GET /settings/retention` and
 * `/settings/syslog-retention`), while the archive status, settings, gate and
 * restores are admin-only.
 */
const STORAGE_TAB_MIN_ROLE: Record<StorageTab, 'viewer' | 'admin'> = {
  retention: 'viewer',
  'archive-status': 'admin',
  'archive-config': 'admin',
};
const STORAGE_TABS: readonly StorageTab[] = ['retention', 'archive-status', 'archive-config'];

export function StorageWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { data: me, isPending: mePending } = useSession();
  const isAdmin = hasMinRole(me?.role, 'admin');
  const requestedTab = searchParams.get('tab') as StorageTab | null;
  const requestedKnown = requestedTab !== null && STORAGE_TABS.includes(requestedTab);
  /*
   * The tab on screen. An archive tab the role may not open falls back to
   * the retention view (a viewer following an archive link lands on what it
   * can read, with a notice), as the System page does.
   */
  const activeTab: StorageTab =
    requestedTab && requestedKnown && hasMinRole(me?.role, STORAGE_TAB_MIN_ROLE[requestedTab])
      ? requestedTab
      : 'retention';
  // The session is not known yet and the URL asks for an admin tab: wait
  // rather than flash the retention view and jump.
  const waitingForSession =
    !me && mePending && requestedKnown && STORAGE_TAB_MIN_ROLE[requestedTab!] === 'admin';
  const setTab = (tab: StorageTab) => {
    setSearchParams({ tab }, { replace: true });
  };
  // Every retention write is `POST /admin/api/settings`, admin-only.
  const retentionGate = useRouteGate('POST', '/admin/api/settings');
  const canEditRetention = retentionGate.allowed;

  const queryClient = useQueryClient();
  const toast = useToast();

  // --- Queries for Sub-Tab 1: Hot Retention Matrix ---
  // The stored syslog overrides come from the full settings list, which the
  // server serves to admins only; a lesser role reads the effective windows
  // from /settings/syslog-retention instead and never asks for it.
  const { data: allSettings = [] } = useQuery({
    queryKey: ['settings-all'],
    queryFn: () => apiFetch<SystemSettingRow[]>('/admin/api/settings'),
    enabled: isAdmin,
  });

  const {
    data: retentionData,
    isLoading: loadingRetention,
    isError: retentionError,
    error: retentionErrorDetail,
    refetch: refetchRetention,
  } = useQuery({
    queryKey: ['settings-retention-knobs'],
    queryFn: () => apiFetch<{ fields: RetentionField[] }>('/admin/api/settings/retention'),
  });

  const {
    data: syslogRetention,
    isLoading: loadingSyslogRet,
    isError: syslogRetError,
    error: syslogRetErrorDetail,
    refetch: refetchSyslogRet,
  } = useQuery({
    queryKey: ['settings-syslog-retention'],
    queryFn: () => apiFetch<SyslogRetentionResponse>('/admin/api/settings/syslog-retention'),
  });

  // --- Queries for Sub-Tab 2: Archive Status & Restores ---
  const {
    data: archiveStatus,
    isLoading: loadingArchStatus,
    isError: archStatusError,
    error: archStatusErrorDetail,
    refetch: refetchArchiveStatus,
  } = useQuery({
    queryKey: ['archive-status'],
    queryFn: () => apiFetch<ArchiveStatusResponse>('/admin/api/archive/status'),
    refetchInterval: activeTab === 'archive-status' ? 15_000 : false,
    enabled: isAdmin,
  });

  // --- Queries for Sub-Tab 3: Archive Settings ---
  const {
    data: archiveSettings,
    isLoading: loadingArchSettings,
    isError: archSettingsError,
    error: archSettingsErrorDetail,
    refetch: refetchArchSettings,
  } = useQuery({
    queryKey: ['archive-settings'],
    queryFn: () => apiFetch<ArchiveSettingsResponse>('/admin/api/archive/settings'),
    enabled: isAdmin,
  });

  // =========================================================================
  // SUB-TAB 1 STATE: Hot Retention Matrix + Syslog Per-Severity Retention
  // =========================================================================
  const [retEdits, setRetEdits] = useState<Record<string, string>>({});
  const [retSearch, setRetSearch] = useState('');
  const [retCategory, setRetCategory] = useState<string>('ALL');
  const [onlyOverridden, setOnlyOverridden] = useState(false);
  const [savingRetention, setSavingRetention] = useState(false);

  // Baseline map for Retention tab (combines 26 data retention knobs + syslog severity keys)
  const retentionBaseline = useMemo(() => {
    const map: Record<string, string> = {};
    for (const f of retentionData?.fields || []) {
      map[f.key] = f.stored ?? '';
    }
    const findStored = (k: string) => allSettings.find((s) => s.key === k)?.value ?? '';
    map['syslog_retention_days_default'] = findStored('syslog_retention_days_default');
    map['syslog_summary_retention_days'] = findStored('syslog_summary_retention_days');
    for (let sev = 0; sev <= 7; sev++) {
      const k = `syslog_retention_days_${sev}`;
      map[k] = findStored(k);
    }
    return map;
  }, [retentionData, allSettings]);

  // Reset edits when baseline first loads
  useEffect(() => {
    setRetEdits({});
  }, [retentionBaseline]);

  const dirtyRetentionKeys = useMemo(() => {
    return Object.keys(retEdits).filter(
      (k) => (retEdits[k] ?? '') !== (retentionBaseline[k] ?? ''),
    );
  }, [retEdits, retentionBaseline]);

  const getRetVal = (key: string) =>
    key in retEdits ? retEdits[key] : (retentionBaseline[key] ?? '');


  /*
   * The syslog severity retention rows.
   *
   * The columns close over the retention edits, so they live inside the
   * component. The table used to be a raw `<table>` in a horizontal
   * scroller, so a phone got a sideways scroll for six columns — and the
   * "keep days" input was off-screen.
   */
  const syslogSeverityColumns: ColumnDef<any, any>[] = useMemo(
    () => [
      {
        accessorKey: 'severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span className="font-medium whitespace-nowrap text-text">
            <span className="inline-block w-5 font-mono text-text-faint">{row.original.severity}</span>
            <span>{row.original.name}</span>
          </span>
        ),
      },
      {
        id: 'keep',
        header: 'Keep (Days)',
        cell: ({ row }) => {
          const key = `syslog_retention_days_${row.original.severity}`;
          return (
            <input
              type="number"
              aria-label={`Keep days for severity ${row.original.name}`}
              min={0}
              max={3650}
              value={getRetVal(key)}
              onChange={(e) =>
                setRetEdits((prev) => ({ ...prev, [key]: e.target.value }))
              }
              {...retentionGate.props}
              placeholder={canEditRetention ? 'inherit' : '—'}
              className="w-24 rounded-md border border-border bg-bg-panel px-2 py-1 font-mono text-xs text-text focus:border-accent focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-offset-2 focus-visible:outline-accent"
            />
          );
        },
      },
      {
        id: 'effective',
        header: 'Effective Window',
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono text-xs text-text">
            {syslogEffectiveWindow(row.original)}{' '}
            {row.original.inherited && (
              <span className="font-sans text-text-faint">(inherited)</span>
            )}
          </span>
        ),
      },
      {
        id: 'volume',
        header: 'Current Volume',
        // The legacy table hid this below `lg`, so it starts there - not
        // at `xl`, which is where the shared view's blanket option hides a
        // column.
        meta: { hideUntil: 'sm' },
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono text-text-faint">
            {row.original.tracked
              ? `~${formatNumber(row.original.est_rows)} rows (${formatBytes(row.original.est_bytes)})`
              : 'below threshold'}
          </span>
        ),
      },
      {
        id: 'ingest',
        header: 'Daily Ingest',
        meta: { hideUntil: 'md' },
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono text-text-dim">
            {row.original.rate_available
              ? `~${formatNumber(row.original.rows_per_day)}/d (${formatBytes(row.original.bytes_per_day)}/d)`
              : 'measuring...'}
          </span>
        ),
      },
      {
        id: 'footprint',
        header: 'Projected Footprint',
        meta: { hideUntil: 'lg' },
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono text-text">
            {!row.original.rate_available
              ? '—'
              : row.original.projected_forever
                ? 'Unbounded'
                : `~${formatBytes(row.original.projected_bytes)}`}
          </span>
        ),
      },
    ],
    [getRetVal, setRetEdits, canEditRetention, retentionGate.props],
  );

  /*
   * The table retention policy matrix rows.
   *
   * The columns close over retention edits, so they live inside the
   * component. Converted from a raw table to ResponsiveDataView so mobile
   * gets a touch-friendly card stack with full override controls.
   */
  const retentionMatrixColumns: ColumnDef<RetentionField, any>[] = useMemo(
    () => [
      {
        accessorKey: 'label',
        header: 'Data Stream / Table',
        cell: ({ row }) => (
          <div>
            <div className="font-medium text-text flex items-center gap-2 flex-wrap">
              <span>{row.original.label}</span>
              <code className="rounded bg-bg-panel px-1.5 py-0.5 font-mono text-[10px] text-text-faint border border-border/70">
                {row.original.env_key}
              </code>
            </div>
            <div className="text-[11px] text-text-faint mt-0.5">{row.original.hint}</div>
          </div>
        ),
      },
      {
        id: 'category',
        header: 'Category',
        // The legacy table hid this below `lg`, so it starts there - not at
        // `xl`, which is where the shared view's blanket option hides a
        // column.
        meta: { hideUntil: 'lg' },
        accessorFn: (row) => categorizeRetentionKey(row.key),
        cell: ({ row }) => (
          <span className="whitespace-nowrap text-text-faint">
            {categorizeRetentionKey(row.original.key)}
          </span>
        ),
      },
      {
        accessorKey: 'source',
        header: 'Source',
        cell: ({ row }) => (
          <span
            className={cn(
              'inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase whitespace-nowrap',
              row.original.source === 'ui' && 'bg-accent/15 text-accent-text',
              row.original.source === 'env' && 'bg-sig-ok/15 text-sig-ok-text',
              row.original.source === 'default' && 'bg-bg-panel text-text-mute',
            )}
          >
            {row.original.source === 'ui'
              ? 'Custom UI'
              : row.original.source === 'env'
                ? 'Env Var'
                : 'Default'}
          </span>
        ),
      },
      {
        accessorKey: 'value',
        header: 'Effective',
        cell: ({ row }) => (
          <span className="whitespace-nowrap font-mono font-semibold text-text tabular-nums">
            {row.original.value} {row.original.unit}
          </span>
        ),
      },
      {
        id: 'override',
        header: 'Custom Override',
        enableSorting: false,
        cell: ({ row }) => {
          const f = row.original;
          const val = getRetVal(f.key);
          const isEdited = (val ?? '') !== (retentionBaseline[f.key] ?? '');
          return (
            <div className="flex items-center gap-1.5">
              <input
                type="number"
                aria-label={f.label}
                min={f.min}
                max={f.max}
                step={1}
                value={val}
                onChange={(e) =>
                  setRetEdits((prev) => ({ ...prev, [f.key]: e.target.value }))
                }
                {...retentionGate.props}
                placeholder={`inherit (${f.env_value} ${f.unit})`}
                className={cn(
                  'w-36 rounded-md border bg-bg-panel px-2.5 py-1 font-mono text-xs text-text focus:border-accent focus:outline-hidden tabular-nums',
                  isEdited ? 'border-accent' : 'border-border',
                )}
              />
              {val !== '' && canEditRetention && (
                <button
                  type="button"
                  onClick={() =>
                    setRetEdits((prev) => ({ ...prev, [f.key]: '' }))
                  }
                  title="Clear override and inherit default"
                  aria-label={`Reset ${f.label} to default`}
                  className="rounded p-1 text-text-faint hover:bg-bg-panel hover:text-text"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          );
        },
      },
    ],
    [getRetVal, retEdits, retentionBaseline, canEditRetention, retentionGate.props],
  );


  const handleSaveRetention = async () => {
    if (dirtyRetentionKeys.length === 0) return;
    setSavingRetention(true);
    try {
      const payload = dirtyRetentionKeys.map((key) => ({
        key,
        value: (retEdits[key] ?? '').trim(),
        category: 'retention',
        type: 'string',
      }));
      await apiFetch('/admin/api/settings', {
        method: 'POST',
        body: payload,
      });
      toast.success(
        'Retention settings saved',
        `Updated ${dirtyRetentionKeys.length} retention ${
          dirtyRetentionKeys.length === 1 ? 'setting' : 'settings'
        }.`,
      );
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['settings-all'] }),
        queryClient.invalidateQueries({ queryKey: ['settings-retention-knobs'] }),
        queryClient.invalidateQueries({ queryKey: ['settings-syslog-retention'] }),
      ]);
      setRetEdits({});
    } catch (err) {
      toast.error(
        'Failed to save retention settings',
        err instanceof ApiError ? err.message : 'Unexpected error',
      );
    } finally {
      setSavingRetention(false);
    }
  };

  // =========================================================================
  // SUB-TAB 3 STATE: Archive Target Configuration
  // =========================================================================
  const [archEdits, setArchEdits] = useState<Record<string, string>>({});
  const [archReverts, setArchReverts] = useState<Record<string, boolean>>({});
  const [testingArchive, setTestingArchive] = useState(false);
  // TestArchiveSettings answers with `message` (the refusal/failure reason),
  // `warnings`, the target's `checks` and — the part the V2 console ignored —
  // `staging`, `staging_ok` and `staging_checks`. A staging directory that
  // FAILED used to be drawn as a green, passed test.
  const [testResult, setTestResult] = useState<ArchiveTestResult | null>(null);
  // ARCHIVE_OBJECT_LOCK_DAYS as it was when the test ran: the checklist must
  // not change when the field is edited afterwards.
  const [testLockDays, setTestLockDays] = useState(0);
  // The server's answer to the save: its message and its warnings (a stream
  // switched off, …).
  const [saveResult, setSaveResult] = useState<ArchiveSaveResult | null>(null);
  // The field the settings form should focus (an issue's "open the setting").
  const [focusArchField, setFocusArchField] = useState<string | null>(null);
  const [folderPickerKey, setFolderPickerKey] = useState<string | null>(null);
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const [stepUpContext, setStepUpContext] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    danger?: boolean;
    action: (creds: StepUpCredentials) => Promise<void>;
  } | null>(null);

  const archBaseline = useMemo(() => {
    const map: Record<string, string> = {};
    for (const f of archiveSettings?.fields || []) {
      map[f.key] = f.kind === 'secret' ? '' : f.value ?? '';
    }
    return map;
  }, [archiveSettings]);

  useEffect(() => {
    setArchEdits({});
    setArchReverts({});
  }, [archBaseline]);

  const getArchVal = (key: string) =>
    key in archEdits ? archEdits[key] : (archBaseline[key] ?? '');

  /*
   * The form's edits.
   *
   * Every edit clears the save result: the banner describes the
   * configuration that was SAVED, and once the form differs from it the
   * banner is stale — it would claim "saved" above a form that no longer
   * matches what was saved.
   */
  const editArchiveField = (key: string, value: string) => {
    setArchEdits((prev) => ({ ...prev, [key]: value }));
    // Editing a field after "revert" keeps the edit instead (the V1 console
    // did the same, admin-archive-settings.js:561-567). The draft sends a
    // reverted key as a revert only, so without this the typed value stayed
    // on screen and was silently dropped by the save.
    setArchReverts((prev) => (prev[key] ? { ...prev, [key]: false } : prev));
    setSaveResult(null);
  };

  const toggleArchiveRevert = (key: string) => {
    const reverting = !archReverts[key];
    setArchReverts((prev) => ({ ...prev, [key]: reverting }));
    setArchEdits((prev) => {
      const next = { ...prev };
      if (reverting) {
        // The control shows what the revert leaves in effect: the
        // environment's value. The write-only key is never returned, so its
        // control is just emptied.
        const field = (archiveSettings?.fields ?? []).find((f) => f.key === key);
        next[key] = field && field.kind === 'secret' ? '' : (field?.env_value ?? '');
      } else {
        // Un-reverting goes back to the stored value.
        delete next[key];
      }
      return next;
    });
    setSaveResult(null);
  };

  /*
   * The draft the form sends: the keys the operator CHANGED.
   *
   * The V1 console sent only those
   * (cmd/api/static/js/admin-archive-settings.js, `draft()`), and the server
   * applies them ON TOP of the configuration in effect. Sending every field
   * is not the same thing: the server refuses a blank bool or int
   * ("ARCHIVE_MIN_AGE_HOURS needs a value"), so a field nobody touched could
   * fail the whole request.
   */
  const archiveDraft = useMemo(
    () =>
      archiveChangedDraft({
        fields: archiveSettings?.fields ?? [],
        valueOf: getArchVal,
        revert: Object.keys(archReverts).filter((k) => archReverts[k]),
        locked: (archiveSettings?.fields ?? [])
          .filter((f) => f.location && archiveSettings?.location_locked)
          .map((f) => f.key),
      }),
    // getArchVal closes over archEdits and archBaseline.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [archiveSettings, archEdits, archBaseline, archReverts],
  );

  const dirtyArchiveKeys = useMemo(() => {
    /*
     * The keys the operator CHANGED, from the draft the form sends.
     *
     * The draft and this count must agree: the save bar says "N fields
     * modified" and the request carries the same N keys. A count computed
     * separately could promise a change the request does not make.
     */
    const changed = new Set<string>([
      ...Object.keys(archiveDraft.set),
      ...archiveDraft.revert,
    ]);
    return Array.from(changed).sort();
  }, [archiveDraft]);

  const currentArchiveTarget = (getArchVal('ARCHIVE_TARGET') || archiveSettings?.target || 's3') as
    | 's3'
    | 'local';

  /*
   * The per-stream rows.
   *
   * They come from `health.streams` — the array that carries the state, the
   * verified-through, the backlog and the stored figures — joined with the
   * tables' backlog views for the progress, the rate and the ETA.
   */
  // The banner's facts: how far behind, where to, and the issue counts.
  const behindFact = archiveBehindFact(archiveStatus?.health);
  const targetFact = archiveTargetFact(archiveStatus?.config);
  const issueCounts = archiveIssueCounts(archiveStatus?.health);

  const streamRows = useMemo(
    () => archiveStreamRows(archiveStatus?.health, archiveStatus?.tables),
    [archiveStatus?.health, archiveStatus?.tables],
  );

  /*
   * Focus a setting the status card's issue points at.
   *
   * The issue's fix is "open the setting", so the form has to show the field
   * the issue names — and the field has to be the one the operator's eyes
   * land on.
   */
  useEffect(() => {
    if (!focusArchField) return;
    if (activeTab !== 'archive-config') return;
    const el = document.getElementById(`arch-${focusArchField}`);
    if (el instanceof HTMLElement) {
      el.focus();
      el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
    setFocusArchField(null);
  }, [focusArchField, activeTab]);

  const handleTestArchiveConnection = async () => {
    setTestingArchive(true);
    setTestResult(null);
    try {
      /*
       * The draft: the keys the operator CHANGED.
       *
       * The V1 console sent only those
       * (cmd/api/static/js/admin-archive-settings.js, `draft()`), and the
       * server applies them ON TOP of the configuration in effect. Sending
       * every field is not the same thing: the server refuses a blank bool
       * or int ("ARCHIVE_MIN_AGE_HOURS needs a value"), so a field nobody
       * touched could fail the whole request.
       */
      const { set, revert } = archiveDraft;
      // The retention the test was run with, for the checklist's Object Lock
      // line: a reverted field falls back to the environment's value.
      const lockField = (archiveSettings?.fields || []).find(
        (f) => f.key === 'ARCHIVE_OBJECT_LOCK_DAYS',
      );
      const lockDays = Number(
        (revert.includes('ARCHIVE_OBJECT_LOCK_DAYS')
          ? lockField?.env_value
          : set.ARCHIVE_OBJECT_LOCK_DAYS ?? lockField?.value) || 0,
      );
      const res = await apiFetch<ArchiveTestResult>('/admin/api/archive/settings/test', {
        method: 'POST',
        // The handler binds `set`, not `values`. With the wrong key the test
        // silently preflighted the SAVED config instead of the typed one.
        body: { set, revert },
      });
      setTestResult(res);
      setTestLockDays(lockDays);
      // The staging directory is part of the test: a failed one is a failed
      // test, whatever the target answered.
      if (res.ok && res.staging_ok !== false) {
        toast.success('Archive target preflight passed', res.message || 'All checks succeeded.');
      } else {
        toast.warning(
          'Archive target preflight reported issues',
          res.staging_ok === false
            ? res.staging || 'The staging directory failed — see the checklist.'
            : res.message || 'Check details below.',
        );
      }
    } catch (err) {
      toast.error(
        'Archive connection test failed',
        err instanceof ApiError ? err.message : 'Preflight failed',
      );
    } finally {
      setTestingArchive(false);
    }
  };

  const triggerSaveArchiveSettings = () => {
    if (dirtyArchiveKeys.length === 0) return;
    const { set, revert } = archiveDraft;
    const keys = archiveChangedKeys(set, revert);
    // The consequences of switching a stream off are shown BEFORE the save,
    // not after: switching one off deletes its raw rows without waiting for
    // the archive.
    const warnings = archiveStreamWarnings(archiveSettings, set, revert);
    const description = [
      `Save ${keys.length} archive setting${keys.length === 1 ? '' : 's'} (${keys.join(', ')})?`,
      warnings.join(' '),
      'The poller applies the change within a minute, without a restart.',
      'Saving requires admin password verification.',
    ]
      .filter(Boolean)
      .join(' ');
    setStepUpContext({
      title: 'Confirm Archive Configuration Change',
      description,
      confirmLabel: 'Verify & Save Archive Config',
      action: async (creds) => {
        // `set` carries the typed secret. The closure holds it until the
        // step-up context is dropped, which happens when the dialog closes.
        const res = await apiFetch<ArchiveSaveResult>('/admin/api/archive/settings', {
          method: 'POST',
          body: {
            set,
            revert,
            password: creds.password,
            totp_code: creds.totp_code,
          },
        });
        setSaveResult(res ?? null);
        toast.success(
          'Archive configuration saved',
          res?.message || 'The poller applies it within a minute.',
        );
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ['archive-settings'] }),
          queryClient.invalidateQueries({ queryKey: ['archive-status'] }),
        ]);
        setArchEdits({});
        setArchReverts({});
      },
    });
    setStepUpOpen(true);
  };

  /*
   * The issues' fix buttons.
   *
   * The status card's issues point at the control that fixes them: Test
   * connection (the form's own test), a setting (the form's field), a
   * released gate (re-engage it) and the sections below.
   */
  const openArchiveSetting = (key: string) => {
    setTab('archive-config');
    setFocusArchField(key || null);
  };

  const jumpToArchiveSection = (target: ArchiveIssueJump) => {
    const id =
      target === 'months'
        ? 'arch-sec-months'
        : target === 'parked'
          ? // The gate panel's list, not the details' one: the issue's fix is
            // "Review and reset", and Reset is there.
            'arch-sec-reset'
          : 'arch-sec-problems';
    const el = document.getElementById(id);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const reengageArchiveGate = async (stream: string) => {
    if (!stream) return;
    try {
      await apiFetch('/admin/api/archive/override', {
        method: 'POST',
        body: { stream, hours: 0, reason: 're-engaged from the archive status' },
      });
      toast.success(`Re-engaged the ${stream} retention gate`);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['archive-gate'] }),
        queryClient.invalidateQueries({ queryKey: ['archive-status'] }),
      ]);
    } catch (err) {
      toast.error(
        'Could not re-engage the gate',
        err instanceof ApiError ? err.message : undefined,
      );
    }
  };

  const browseFolders = (key: string) => {
    setFolderPickerKey(key);
  };

  // Filtered retention rows
  const filteredRetentionFields = useMemo(() => {
    const list = retentionData?.fields || [];
    return list.filter((f) => {
      const cat = categorizeRetentionKey(f.key);
      if (retCategory !== 'ALL' && cat !== retCategory) return false;
      const curVal = getRetVal(f.key);
      const isOverridden = curVal !== '' || f.source === 'ui' || f.source === 'env';
      if (onlyOverridden && !isOverridden) return false;
      if (retSearch.trim()) {
        const q = retSearch.toLowerCase();
        return (
          f.label.toLowerCase().includes(q) ||
          f.env_key.toLowerCase().includes(q) ||
          f.key.toLowerCase().includes(q) ||
          f.hint.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [retentionData, retCategory, onlyOverridden, retSearch, retEdits, retentionBaseline]);

  // Projected volume calculation for Syslog banner
  const volumeProjection = useMemo(() => {
    if (!syslogRetention?.volume_known || !syslogRetention.volume_total_bytes) return null;
    const otherBytes = Math.max(
      0,
      (syslogRetention.database_bytes || 0) - (syslogRetention.current_syslog_bytes || 0),
    );
    const projectedTotal = (syslogRetention.projected_syslog_bytes || 0) + otherBytes;
    const pct = Math.round((projectedTotal / syslogRetention.volume_total_bytes) * 100);
    const fits = projectedTotal <= syslogRetention.volume_total_bytes;
    return {
      projectedTotal,
      syslogBytes: syslogRetention.projected_syslog_bytes || 0,
      otherBytes,
      totalVolume: syslogRetention.volume_total_bytes,
      pct,
      fits,
    };
  }, [syslogRetention]);

  return (
    <div className="space-y-5 pb-20">
      {/* Workspace Header + Sub-Tab Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2">
            <HardDrive className="h-5 w-5 text-accent" />
            <h1 className="font-display text-lg sm:text-xl font-bold text-text">
              Storage, Retention & Raw Archive
            </h1>
          </div>
          <p className="text-xs text-text-faint mt-0.5">
            Manage hot PostgreSQL table retention windows, syslog severity tiers, and immutable S3/B2 or local raw archive pipelines.
          </p>
        </div>

        {/* 3 Cohesive Sub-Tabs (Replaces the 9,589px single-column scroll wall!) */}
        <div
          role="tablist"
          aria-label="Storage and Archive sections"
          className="inline-flex rounded-lg border border-border bg-bg-panel p-1 self-start sm:self-auto overflow-x-auto max-w-full"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'retention'}
            onClick={() => setTab('retention')}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap',
              activeTab === 'retention'
                ? 'bg-bg-card text-accent shadow-xs font-semibold'
                : 'text-text-faint hover:text-text',
            )}
          >
            <Database className="h-3.5 w-3.5" />
            <span>Hot Retention Matrix</span>
            {dirtyRetentionKeys.length > 0 && (
              <span className="ml-1 rounded-full bg-sig-warn/20 px-1.5 py-0.2 font-mono text-[10px] text-sig-warn-text">
                {dirtyRetentionKeys.length}
              </span>
            )}
          </button>

          {isAdmin && (
            <>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'archive-status'}
                onClick={() => setTab('archive-status')}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap',
                  activeTab === 'archive-status'
                    ? 'bg-bg-card text-accent shadow-xs font-semibold'
                    : 'text-text-faint hover:text-text',
                )}
              >
                <Archive className="h-3.5 w-3.5" />
                <span>Archive Health & Restore</span>
                {archiveStatus?.health?.verdict && (
                  <span
                    className={cn(
                      'h-2 w-2 rounded-full',
                      archiveStatus.health.verdict === 'healthy' && 'bg-sig-ok',
                      archiveStatus.health.verdict === 'warning' && 'bg-sig-warn',
                      archiveStatus.health.verdict === 'error' && 'bg-sig-crit',
                      (archiveStatus.health.verdict === 'disabled' ||
                        archiveStatus.health.verdict === 'not_configured') &&
                        'bg-text-mute',
                    )}
                  />
                )}
              </button>
    
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'archive-config'}
                onClick={() => setTab('archive-config')}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap',
                  activeTab === 'archive-config'
                    ? 'bg-bg-card text-accent shadow-xs font-semibold'
                    : 'text-text-faint hover:text-text',
                )}
              >
                <Sliders className="h-3.5 w-3.5" />
                <span>Archive Target Config</span>
                {dirtyArchiveKeys.length > 0 && (
                  <span className="ml-1 rounded-full bg-sig-warn/20 px-1.5 py-0.2 font-mono text-[10px] text-sig-warn-text">
                    {dirtyArchiveKeys.length}
                  </span>
                )}
              </button>
            </>
          )}
        </div>
      </div>

      {me && requestedTab && requestedKnown && requestedTab !== activeTab && (
        <p
          role="status"
          className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim"
        >
          The raw archive {roleRequirement(STORAGE_TAB_MIN_ROLE[requestedTab]).toLowerCase()}.
          Showing the retention windows your role can read instead.
        </p>
      )}

      {me && !canEditRetention && activeTab === 'retention' && (
        <p
          role="status"
          data-testid="storage-read-only"
          className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim"
        >
          Read-only: changing retention {roleRequirement('admin').toLowerCase()}. The Effective
          columns show what applies now; the syslog overrides stored here are shown to admins only.
        </p>
      )}

      {waitingForSession && (
        <div
          role="status"
          className="rounded-xl border border-border bg-bg-card p-8 text-center text-sm text-text-dim"
        >
          Loading your session…
        </div>
      )}

      {/* ===================================================================
       * SUB-TAB 1: HOT RETENTION MATRIX + SYSLOG SEVERITY WINDOWS
       * =================================================================== */}
      {activeTab === 'retention' && !waitingForSession && (
        <div className="space-y-6">
          {/* Volume Projection Strip */}
          {volumeProjection && (
            <div className="rounded-lg border border-border bg-bg-card p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs font-semibold text-text">
                  <span>Projected Steady-State Database Footprint:</span>
                  <span className="font-mono text-sm text-accent">
                    ~{formatBytes(volumeProjection.projectedTotal)}
                  </span>
                  <span className="text-text-faint font-normal">
                    on {formatBytes(volumeProjection.totalVolume)} volume
                  </span>
                </div>
                <div className="text-xs text-text-faint">
                  Syslog ~{formatBytes(volumeProjection.syslogBytes)} + Other tables ~
                  {formatBytes(volumeProjection.otherBytes)}
                </div>
              </div>
              <div className="flex items-center gap-3">
                <div className="w-40 h-2.5 rounded-full bg-bg-panel overflow-hidden border border-border">
                  <div
                    className={cn(
                      'h-full rounded-full transition-all',
                      volumeProjection.fits ? 'bg-sig-ok' : 'bg-sig-crit',
                    )}
                    style={{ width: `${Math.min(100, volumeProjection.pct)}%` }}
                  />
                </div>
                <span
                  className={cn(
                    'font-mono text-xs font-semibold',
                    volumeProjection.fits ? 'text-sig-ok-text' : 'text-sig-crit-text',
                  )}
                >
                  {volumeProjection.fits
                    ? `Fits (~${volumeProjection.pct}%)`
                    : `Exceeds volume (${volumeProjection.pct}%)`}
                </span>
              </div>
            </div>
          )}

          {/* Section A: Compact 26-Knob Data Retention Matrix */}
          <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
            <div className="border-b border-border bg-bg-panel/50 px-4 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-sm font-bold text-text">
                  Table Retention Policy Matrix ({filteredRetentionFields.length} of{' '}
                  {retentionData?.fields?.length || 0} tables)
                </h2>
                <p className="text-xs text-text-faint mt-0.5">
                  Leave any override blank to inherit from its environment variable or built-in default.
                </p>
              </div>

              {/* Filter & Category Bar */}
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative flex-1 sm:flex-initial sm:w-52">
                  <Search className="h-3.5 w-3.5 text-text-faint absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={retSearch}
                    onChange={(e) => setRetSearch(e.target.value)}
                    placeholder="Filter tables or ENV..."
                    aria-label="Filter retention tables"
                    className="w-full rounded-md border border-border bg-bg-card pl-8 pr-2.5 py-1.5 text-xs text-text focus:border-accent focus:outline-hidden"
                  />
                </div>

                <select
                  value={retCategory}
                  onChange={(e) => setRetCategory(e.target.value)}
                  aria-label="Filter by retention category"
                  className="rounded-md border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text focus:border-accent focus:outline-hidden"
                >
                  <option value="ALL">All Categories</option>
                  <option value="Device Telemetry">Device Telemetry</option>
                  <option value="Logs, Events & Alerts">Logs, Events & Alerts</option>
                  <option value="Network Flows">Network Flows</option>
                  <option value="System & History">System & History</option>
                </select>

                <label className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text-dim cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={onlyOverridden}
                    onChange={(e) => setOnlyOverridden(e.target.checked)}
                    className="rounded border-border"
                  />
                  <span>Overridden Only</span>
                </label>
              </div>
            </div>

            {loadingRetention ? (
              <div className="p-6 text-center text-xs text-text-faint">
                Loading retention policy matrix...
              </div>
            ) : (
              <ResponsiveDataView
                data={filteredRetentionFields}
                columns={retentionMatrixColumns}
                getRowId={(f) => f.key}
                isError={retentionError}
                error={retentionErrorDetail}
                onRetry={() => void refetchRetention()}
                emptyTitle="No retention policies match your filter."
                emptyDescription="Adjust your search query or category filter to see retention policies."
                renderMobileCard={(f) => {
                  const val = getRetVal(f.key);
                  const isEdited = (val ?? '') !== (retentionBaseline[f.key] ?? '');
                  return (
                    <div className="space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="text-xs font-semibold text-text">{f.label}</div>
                          <code className="font-mono text-[10px] text-text-mute">
                            {f.env_key}
                          </code>
                        </div>
                        <div className="flex flex-col items-end gap-1 shrink-0">
                          <span className="font-mono text-xs font-semibold text-accent">
                            {f.value} {f.unit}
                          </span>
                          <span
                            className={cn(
                              'inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase',
                              f.source === 'ui' && 'bg-accent/15 text-accent-text',
                              f.source === 'env' && 'bg-sig-ok/15 text-sig-ok-text',
                              f.source === 'default' && 'bg-bg-panel text-text-mute',
                            )}
                          >
                            {f.source === 'ui'
                              ? 'Custom UI'
                              : f.source === 'env'
                                ? 'Env Var'
                                : 'Default'}
                          </span>
                        </div>
                      </div>
                      <div className="text-[11px] text-text-faint">{f.hint}</div>
                      <div className="flex items-center gap-2 pt-1">
                        <input
                          type="number"
                          aria-label={f.label}
                          min={f.min}
                          max={f.max}
                          step={1}
                          value={val}
                          onChange={(e) =>
                            setRetEdits((prev) => ({ ...prev, [f.key]: e.target.value }))
                          }
                          {...retentionGate.props}
                          placeholder={`inherit (${f.env_value} ${f.unit})`}
                          className={cn(
                            'flex-1 rounded-md border bg-bg-panel px-2.5 py-1.5 font-mono text-xs text-text focus:border-accent focus:outline-hidden tabular-nums',
                            isEdited ? 'border-accent' : 'border-border',
                          )}
                        />
                        {val !== '' && canEditRetention && (
                          <button
                            type="button"
                            onClick={() => setRetEdits((prev) => ({ ...prev, [f.key]: '' }))}
                            aria-label={`Reset ${f.label} to default`}
                            title="Clear override and inherit default"
                            className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-xs text-text-faint hover:text-text"
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            <span>Reset</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                }}
              />
            )}
          </section>

          {/* Section B: Syslog Per-Severity Retention & Summary Horizon */}
          <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
            <div className="border-b border-border bg-bg-panel/50 px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-sm font-bold text-text">
                  Syslog Retention by Severity (RFC 5424 Levels 0–7)
                </h2>
                <p className="text-xs text-text-faint mt-0.5">
                  Set a global default or uncouple high-volume informational/notice severities independently.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="v2-syslog-default-days"
                    className="text-xs font-medium text-text-dim whitespace-nowrap"
                  >
                    Default (days):
                  </label>
                  <input
                    id="v2-syslog-default-days"
                    type="number"
                    min={0}
                    max={3650}
                    value={getRetVal('syslog_retention_days_default')}
                    onChange={(e) =>
                      setRetEdits((prev) => ({
                        ...prev,
                        syslog_retention_days_default: e.target.value,
                      }))
                    }
                    {...retentionGate.props}
                    placeholder={
                      !canEditRetention ? '—' : syslogRetention?.default_set ? '' : 'not set'
                    }
                    className="w-24 rounded-md border border-border bg-bg-card px-2.5 py-1 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
                  />
                </div>
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="v2-syslog-summary-days"
                    className="text-xs font-medium text-text-dim whitespace-nowrap"
                  >
                    Summaries (days):
                  </label>
                  <input
                    id="v2-syslog-summary-days"
                    type="number"
                    min={0}
                    max={3650}
                    value={getRetVal('syslog_summary_retention_days')}
                    onChange={(e) =>
                      setRetEdits((prev) => ({
                        ...prev,
                        syslog_summary_retention_days: e.target.value,
                      }))
                    }
                    {...retentionGate.props}
                    placeholder={canEditRetention ? '365' : '—'}
                    className="w-24 rounded-md border border-border bg-bg-card px-2.5 py-1 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
                  />
                </div>
              </div>
            </div>

            {loadingSyslogRet ? (
              <div className="p-6 text-center text-xs text-text-faint">
                Loading syslog severity statistics...
              </div>
            ) : (
              <ResponsiveDataView
                data={syslogRetention?.severities ?? []}
                columns={syslogSeverityColumns}
                getRowId={(row) => String(row.severity)}
                isError={syslogRetError}
                error={syslogRetErrorDetail}
                onRetry={() => void refetchSyslogRet()}
                renderMobileCard={(sev) => (
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] text-text-faint">{sev.severity}</span>
                      <span className="text-xs font-medium text-text">{sev.name}</span>
                    </div>
                    <div className="font-mono text-[11px] text-text">
                      {syslogEffectiveWindow(sev)}
                    </div>
                    <label className="block">
                      <span className="mb-1 block text-[10px] font-medium text-text-dim">
                        Keep (days)
                      </span>
                      <input
                        type="number"
                        aria-label={`Keep days for severity ${sev.name}`}
                        min={0}
                        max={3650}
                        value={getRetVal(`syslog_retention_days_${sev.severity}`)}
                        onChange={(e) =>
                          setRetEdits((prev) => ({
                            ...prev,
                            [`syslog_retention_days_${sev.severity}`]: e.target.value,
                          }))
                        }
                        {...retentionGate.props}
                        placeholder={canEditRetention ? 'inherit' : '—'}
                        className="w-24 rounded-md border border-border bg-bg-panel px-2 py-1 font-mono text-xs text-text focus:border-accent focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-offset-2 focus-visible:outline-accent"
                      />
                    </label>
                  </div>
                )}
              />
            )}

            {/*
              What the figures are based on, and what the two free-standing
              fields mean. A summary window shorter than a severity's raw
              window deletes the summaries as they are written — the page
              has to say so, since nothing stops the value being saved.
            */}
            {syslogRetention ? (
              <div className="space-y-1.5 border-t border-border px-4 py-3 text-[11px] text-text-faint">
                {!syslogRetention.stats_available ? (
                  <p>
                    Volume statistics are not yet collected for this table; the figures appear
                    after the database next analyses it.
                  </p>
                ) : null}
                {syslogRetention.rate_hours ? (
                  <p>
                    Ingest figures are measured as rows arrive, over the last{' '}
                    {Math.max(1, Math.round(syslogRetention.rate_hours))} h
                    {syslogRetention.disk_width_measured
                      ? ''
                      : '; the on-disk cost per row is not yet measured, so projections use the received size'}
                    .
                  </p>
                ) : null}
                {syslogRetention.volume_total_derived ? (
                  <p>The volume size is derived, not measured directly.</p>
                ) : null}
                {syslogRetention.projected_forever ? (
                  <p>
                    Severities kept forever grow without bound and are not included in the
                    projection.
                  </p>
                ) : null}
                <p>
                  <span className="font-medium text-text-dim">Default:</span> applies to every
                  severity left blank. 0 keeps everything forever.
                  {syslogRetention.default_set
                    ? ''
                    : ' With no default set, each severity falls back to the server’s configured retention — see Effective.'}
                </p>
                <p>
                  <span className="font-medium text-text-dim">Summaries:</span> aggregated hourly
                  and daily counts outlive the raw messages they came from, so the long-range
                  Syslog view keeps working after the raw rows age out. Blank uses 365 days; 0
                  keeps them forever.{' '}
                  <span className="text-sig-warn-text">
                    Setting this shorter than a severity’s window above deletes summaries as fast
                    as they are written.
                  </span>
                </p>
              </div>
            ) : null}
          </section>

          {canEditRetention ? (
            <StickySaveBar
              isDirty={dirtyRetentionKeys.length > 0}
              dirtyCount={dirtyRetentionKeys.length}
              isSaving={savingRetention}
              onDiscard={() => setRetEdits({})}
              onSave={handleSaveRetention}
              saveLabel="Save Retention Policy"
            />
          ) : null}
        </div>
      )}

      {/* ===================================================================
       * SUB-TAB 2: ARCHIVE HEALTH, STREAMS & STAGING RESTORES
       * =================================================================== */}
      {activeTab === 'archive-status' && (
        <div className="space-y-6">
          <ArchiveGatePanel
            me={me}
            onReengage={reengageArchiveGate}
            // Unknown until the status is read: a failed request must not
            // read as "no parked chunks".
            parked={archiveStatus ? (archiveStatus.needs_attention ?? []) : undefined}
          />
          {/* Health Verdict Banner */}
          <section className="rounded-lg border border-border bg-bg-card p-5">
            {loadingArchStatus ? (
              <div className="text-xs text-text-faint">Loading archive health status...</div>
            ) : archStatusError ? (
              <div role="alert" className="space-y-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-sig-crit-text">
                  <XCircle className="h-4 w-4" aria-hidden="true" />
                  The archive status could not be read
                </div>
                <p className="text-[11px] text-text-dim">
                  {archStatusErrorDetail instanceof Error
                    ? archStatusErrorDetail.message
                    : 'The request failed.'}
                </p>
                <button
                  type="button"
                  onClick={() => refetchArchiveStatus()}
                  className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text-dim hover:text-text"
                >
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                  Retry
                </button>
              </div>
            ) : (
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="flex items-start gap-3.5">
                  <div
                    className={cn(
                      'rounded-lg p-2.5 shrink-0',
                      archiveStatus?.health?.verdict === 'healthy' && 'bg-sig-ok/15 text-sig-ok-text',
                      archiveStatus?.health?.verdict === 'warning' &&
                        'bg-sig-warn/15 text-sig-warn-text',
                      archiveStatus?.health?.verdict === 'error' && 'bg-sig-crit/15 text-sig-crit-text',
                      (!archiveStatus?.health?.verdict ||
                        archiveStatus.health.verdict === 'disabled' ||
                        archiveStatus.health.verdict === 'not_configured') &&
                        'bg-bg-panel text-text-faint',
                    )}
                  >
                    {archiveStatus?.health?.verdict === 'healthy' && (
                      <CheckCircle2 className="h-6 w-6" />
                    )}
                    {archiveStatus?.health?.verdict === 'warning' && (
                      <AlertTriangle className="h-6 w-6" />
                    )}
                    {archiveStatus?.health?.verdict === 'error' && <XCircle className="h-6 w-6" />}
                    {(!archiveStatus?.health?.verdict ||
                      archiveStatus.health.verdict === 'disabled' ||
                      archiveStatus.health.verdict === 'not_configured') && (
                      <PauseCircle className="h-6 w-6" />
                    )}
                  </div>
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <h2 className="font-display text-base font-bold text-text capitalize">
                        Raw Archive Verdict:{' '}
                        {(archiveStatus?.health?.verdict || 'unknown').replace('_', ' ')}
                      </h2>
                      {issueCounts ? (
                        <span className="rounded bg-bg-panel px-2 py-0.5 font-mono text-[11px] text-text-dim">
                          {issueCounts}
                        </span>
                      ) : null}
                      <button
                        type="button"
                        onClick={() => refetchArchiveStatus()}
                        className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-0.5 text-[11px] text-text-faint hover:text-text"
                      >
                        <RefreshCw className="h-3 w-3" />
                        Refresh
                      </button>
                    </div>
                    <p className="text-xs text-text-dim mt-1">
                      {archiveStatus?.health?.summary || 'No archive summary reported.'}
                    </p>
                    <div className="mt-3 flex flex-wrap items-center gap-4 text-xs text-text-faint">
                      <div>
                        <span className="text-text-mute">Last Success: </span>
                        <span className="font-mono text-text">
                          <LiveRelativeTime iso={archiveStatus?.health?.last_success_at} />
                        </span>
                      </div>
                      <div>
                        <span className="text-text-mute">Behind: </span>
                        <span className="font-mono text-text">{behindFact.text}</span>
                        {behindFact.detail ? (
                          <span className="font-mono text-text-faint"> · {behindFact.detail}</span>
                        ) : null}
                      </div>
                      <div>
                        <span className="text-text-mute">Target: </span>
                        <code className="font-mono text-text">{targetFact.text}</code>
                        {targetFact.detail ? (
                          <span className="font-mono text-text-faint"> · {targetFact.detail}</span>
                        ) : null}
                      </div>
                    </div>
                    <p className="mt-2 text-[11px] text-text-faint">
                      Updated <LiveAge since={archiveStatus?.generated_at} /> ago · refreshed every
                      15 s while this page is open
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 self-start lg:self-center">
                  <button
                    type="button"
                    onClick={() => setTab('archive-config')}
                    className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
                  >
                    <Sliders className="h-3.5 w-3.5 text-accent" />
                    Configure Target
                  </button>
                </div>
              </div>
            )}
          </section>

          {/* Action needed: the server's issues (health.issues). */}
          {archiveStatus?.health && (
            <ArchiveIssueList
              issues={archiveStatus.health.issues ?? []}
              healthy={archiveStatus.health.verdict === 'healthy'}
              onTestConnection={() => {
                setTab('archive-config');
                void handleTestArchiveConnection();
              }}
              onOpenSetting={openArchiveSetting}
              onReengage={reengageArchiveGate}
              onJump={jumpToArchiveSection}
            />
          )}

          {/* Per-Stream Status Table — the health streams, not the top-level ones. */}
          {streamRows.length > 0 && (
            <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
              <div className="border-b border-border bg-bg-panel/50 px-4 py-3">
                <h3 className="font-display text-sm font-bold text-text">
                  Archived Telemetry Streams
                </h3>
              </div>
              <ArchiveStreamTable rows={streamRows} />
            </section>
          )}

          {/* The details: current activity, retries, months, the stage failures. */}
          {archiveStatus && <ArchiveDetails status={archiveStatus} />}

          {/*
            Restores to staging: the list, and the start, cancel, resume and
            drop of a restore. Every restore route is admin-only.
          */}
          <ArchiveRestores
            isAdmin={me?.role === 'admin'}
            adminTitle={me ? 'Admin role required' : 'Checking your role…'}
            totpEnabled={me?.totp_enabled}
          />
        </div>
      )}

      {/* ===================================================================
       * SUB-TAB 3: ARCHIVE TARGET CONFIGURATION
       * =================================================================== */}
      {activeTab === 'archive-config' && (
        <div className="space-y-6">
          <div className="rounded-lg border border-border bg-bg-card p-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-sm font-bold text-text">
                Raw Archive Target & Pipeline Configuration
              </h2>
              <p className="text-xs text-text-faint mt-0.5">
                Configure S3/Backblaze B2 object storage or a local/NFS directory. Test connection runs a full non-destructive preflight.
              </p>
              {/* The archive's verdict, with the way to its details. */}
              {archiveStatus?.health?.verdict ? (
                <p className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-text-dim">
                  <span
                    className={cn(
                      'rounded px-1.5 py-0.5 font-semibold uppercase',
                      archiveStatus.health.verdict === 'healthy' && 'bg-sig-ok/15 text-sig-ok-text',
                      archiveStatus.health.verdict === 'warning' &&
                        'bg-sig-warn/15 text-sig-warn-text',
                      archiveStatus.health.verdict === 'error' && 'bg-sig-crit/15 text-sig-crit-text',
                      (archiveStatus.health.verdict === 'disabled' ||
                        archiveStatus.health.verdict === 'not_configured') &&
                        'bg-bg-panel text-text-faint',
                    )}
                  >
                    {archiveStatus.health.verdict.replace('_', ' ')}
                  </span>
                  <span>{archiveStatus.health.summary}</span>
                  <button
                    type="button"
                    onClick={() => setTab('archive-status')}
                    className="rounded border border-border bg-bg-panel px-2 py-0.5 text-[11px] text-text-dim hover:text-text"
                  >
                    View status
                  </button>
                </p>
              ) : null}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleTestArchiveConnection}
                disabled={testingArchive}
                className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-semibold text-text hover:border-border-strong disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5 text-sig-ok-text" />
                <span>{testingArchive ? 'Running Preflight...' : 'Test Connection'}</span>
              </button>
            </div>
          </div>

          {/*
            The form-level notices.

            The operator must be told that the configuration IN EFFECT is
            refused, where the directories have to live, and that the staging
            directory in effect sits outside the allowed root.
          */}
          {archiveSettings?.problem ? (
            <p
              role="alert"
              className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-[11px] text-sig-crit-text"
            >
              The configuration in effect is refused: {archiveSettings.problem}
            </p>
          ) : null}
          {archiveSettings?.allowed_root_problem ? (
            <p
              role="alert"
              className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-[11px] text-sig-crit-text"
            >
              ARCHIVE_ALLOWED_ROOT cannot be used: {archiveSettings.allowed_root_problem}
            </p>
          ) : null}
          <p className="rounded-lg border border-border bg-bg-card px-3 py-2 text-[11px] text-text-faint">
            Allowed root:{' '}
            <code className="font-mono text-text-dim">
              {archiveSettings?.allowed_root || '—'}
            </code>{' '}
            (<code className="font-mono">ARCHIVE_ALLOWED_ROOT</code>, set in the environment; it
            must be a bind mount of the host&rsquo;s archive volume). Database volume:{' '}
            <code className="font-mono text-text-dim">
              {archiveSettings?.database_dir || '—'}
            </code>
            {archiveSettings?.staging_outside_root ? (
              <span className="mt-1 block text-sig-warn-text">
                The staging directory in effect is outside the allowed root: it keeps working, but
                a new one chosen here must be under it.
              </span>
            ) : null}
            {archiveSettings?.location_locked ? (
              <span className="mt-1 block">
                The archive holds chunks, so the target, its directory or endpoint, the bucket and
                the prefix are fixed here.
              </span>
            ) : null}
          </p>

          {/*
            The save's result: the server's message and its warnings (a
            stream switched off deletes its raw rows without waiting for the
            archive).

            It is DISMISSIBLE and it goes away when the operator edits the
            form again: the result describes the configuration that was
            saved, and once the form differs from it the banner is stale —
            it would claim "saved" above a form that no longer matches what
            was saved.
          */}
          {saveResult && (
            <div
              className={cn(
                'rounded-lg border p-4 space-y-1.5',
                (saveResult.warnings ?? []).length > 0
                  ? 'border-sig-warn/40 bg-sig-warn/10'
                  : 'border-sig-ok/40 bg-sig-ok/10',
              )}
              role="status"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-bold text-text">
                  <ShieldCheck
                    className={cn(
                      'h-4 w-4 shrink-0',
                      (saveResult.warnings ?? []).length > 0
                        ? 'text-sig-warn-text'
                        : 'text-sig-ok-text',
                    )}
                    aria-hidden="true"
                  />
                  <span>{saveResult.message || 'Saved.'}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setSaveResult(null)}
                  aria-label="Dismiss the save result"
                  className="shrink-0 rounded p-1 text-text-faint hover:text-text"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
              {(saveResult.warnings ?? []).map((w, idx) => (
                <p key={idx} className="text-[11px] text-sig-warn-text">
                  {w}
                </p>
              ))}
            </div>
          )}

          {testResult && (
            <ArchiveTestResultView
              result={testResult}
              objectLockDays={testLockDays}
            />
          )}

          {loadingArchSettings ? (
            <div className="p-6 text-center text-xs text-text-faint">
              Loading archive configuration...
            </div>
          ) : archSettingsError ? (
            <div role="alert" className="space-y-2 rounded-lg border border-sig-crit/40 bg-sig-crit/5 p-4">
              <div className="flex items-center gap-2 text-xs font-semibold text-sig-crit-text">
                <XCircle className="h-4 w-4" aria-hidden="true" />
                The archive settings could not be read
              </div>
              <p className="text-[11px] text-text-dim">
                {archSettingsErrorDetail instanceof Error
                  ? archSettingsErrorDetail.message
                  : 'The request failed.'}
              </p>
              <button
                type="button"
                onClick={() => refetchArchSettings()}
                className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text-dim hover:text-text"
              >
                <RefreshCw className="h-3 w-3" aria-hidden="true" />
                Retry
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              {[
                'Target & Endpoint',
                'Credentials',
                'Bucket & Object Lock',
                'Streams & Staging',
                'Schedule & Pacing',
              ].map((groupTitle) => {
                const groupFields = (archiveSettings?.fields || []).filter((f) => {
                  const meta = ARCHIVE_LABELS[f.key];
                  if ((meta?.group || 'Schedule & Pacing') !== groupTitle) return false;
                  if (currentArchiveTarget === 'local' && S3_ONLY_RE.test(f.key)) return false;
                  if (currentArchiveTarget === 's3' && f.key === 'ARCHIVE_LOCAL_DIR') return false;
                  return true;
                });

                if (groupFields.length === 0) return null;

                return (
                  <section
                    key={groupTitle}
                    className="rounded-lg border border-border bg-bg-card p-4 space-y-4"
                  >
                    <h3 className="font-display text-xs font-bold uppercase tracking-wider text-accent border-b border-border pb-2">
                      {groupTitle}
                    </h3>
                    <div className="space-y-3.5">
                      {groupFields.map((f) => {
                        const meta = ARCHIVE_LABELS[f.key] || {
                          label: f.key,
                          hint: f.hint || '',
                        };
                        const val = getArchVal(f.key);
                        const locked = f.location && archiveSettings?.location_locked;
                        const canBrowse =
                          (f.key === 'ARCHIVE_LOCAL_DIR' || f.key === 'ARCHIVE_STAGING_DIR') &&
                          !locked;

                        return (
                          <div key={f.key} className="space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <label
                                htmlFor={`arch-${f.key}`}
                                className="text-xs font-medium text-text"
                              >
                                {meta.label}
                              </label>
                              <div className="flex items-center gap-1.5">
                                <code className="font-mono text-[10px] text-text-mute">
                                  {f.key}
                                </code>
                                {/*
                                  Where the value in effect comes from: set
                                  on this page, the environment, or the
                                  built-in default.
                                */}
                                <span
                                  className={cn(
                                    'rounded px-1.5 py-0.5 font-mono text-[10px]',
                                    archReverts[f.key]
                                      ? 'bg-sig-warn/20 text-sig-warn-text'
                                      : f.source === 'ui'
                                        ? 'bg-accent/15 text-accent-text'
                                        : f.source === 'env'
                                          ? 'bg-sig-ok/15 text-sig-ok-text'
                                          : 'bg-bg-panel text-text-mute',
                                  )}
                                >
                                  {archReverts[f.key]
                                    ? 'reverts on save'
                                    : f.source === 'ui'
                                      ? 'set here'
                                      : f.source === 'env'
                                        ? 'environment'
                                        : 'default'}
                                </span>
                                {f.source === 'ui' && !locked && (
                                  <button
                                    type="button"
                                    onClick={() => toggleArchiveRevert(f.key)}
                                    aria-pressed={Boolean(archReverts[f.key])}
                                    className="rounded border border-border bg-bg-panel px-1.5 py-0.5 text-[10px] text-text-dim hover:text-text"
                                  >
                                    {archReverts[f.key]
                                      ? 'Keep the value set here'
                                      : f.kind === 'secret'
                                        ? "Clear (use the environment's)"
                                        : 'Revert to env default'}
                                  </button>
                                )}
                              </div>
                            </div>
                            {f.source === 'ui' && !locked ? (
                              <div className="text-right text-[10px] text-text-faint">
                                environment / default:{' '}
                                <span className="font-mono">
                                  {f.kind === 'secret'
                                    ? "the environment's key, if it sets one"
                                    : (f.env_value ?? '') === ''
                                      ? 'blank'
                                      : f.env_value}
                                </span>
                              </div>
                            ) : null}

                            {f.kind === 'bool' ? (
                              <label className="inline-flex items-center gap-2 text-xs text-text-dim cursor-pointer pt-0.5">
                                <input
                                  id={`arch-${f.key}`}
                                  type="checkbox"
                                  disabled={locked}
                                  checked={val === 'true'}
                                  onChange={(e) =>
                                    editArchiveField(f.key, String(e.target.checked))
                                  }
                                  className="rounded border-border bg-bg-panel"
                                />
                                <span>Enabled</span>
                              </label>
                            ) : f.key === 'ARCHIVE_TARGET' ? (
                              <Select  className="px-2.5 py-1.5"
                                id={`arch-${f.key}`}
                                disabled={locked}
                                value={val || 's3'}
                                onChange={(e) => editArchiveField(f.key, e.target.value)}
                              >
                                <option value="s3">s3 — S3-Compatible Object Storage</option>
                                <option value="local">
                                  local — Local Partition or Mounted Network Share
                                </option>
                              </Select>
                            ) : f.key === 'ARCHIVE_SEAL_REVERIFY' ? (
                              <Select
                                className="px-2.5 py-1.5"
                                id={`arch-${f.key}`}
                                value={val}
                                onChange={(e) => editArchiveField(f.key, e.target.value)}
                              >
                                {/* A stored value the list does not hold stays selectable. */}
                                {val !== 'head' && val !== 'full' ? (
                                  <option value={val}>{val || '(not set)'}</option>
                                ) : null}
                                <option value="head">head — check size and ETag</option>
                                <option value="full">full — read every object back</option>
                              </Select>
                            ) : f.key === 'ARCHIVE_OBJECT_LOCK_MODE' ? (
                              <Select  className="px-2.5 py-1.5"
                                id={`arch-${f.key}`}
                                value={val.toUpperCase()}
                                onChange={(e) => editArchiveField(f.key, e.target.value)}
                              >
                                <option value="">(none)</option>
                                <option value="GOVERNANCE">GOVERNANCE (Recommended)</option>
                                <option value="COMPLIANCE">COMPLIANCE</option>
                              </Select>
                            ) : (
                              <div className="flex items-center gap-1.5">
                                <input
                                  id={`arch-${f.key}`}
                                  type={
                                    f.kind === 'secret'
                                      ? 'password'
                                      : f.kind === 'int'
                                        ? 'number'
                                        : 'text'
                                  }
                                  disabled={locked}
                                  value={val}
                                  onChange={(e) => editArchiveField(f.key, e.target.value)}
                                  placeholder={
                                    f.kind === 'secret'
                                      ? f.set
                                        ? `Stored (key ID ends in ${f.hint || '...'}); type to replace`
                                        : 'Not set'
                                      : ''
                                  }
                                  className="flex-1 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
                                />
                                {canBrowse && (
                                  <button
                                    type="button"
                                    onClick={() => browseFolders(f.key)}
                                    className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-xs text-text-dim hover:text-text"
                                  >
                                    <FolderOpen className="h-3.5 w-3.5 text-accent" />
                                    Browse
                                  </button>
                                )}
                              </div>
                            )}

                            {folderPickerKey === f.key && (
                              <FolderPicker
                                fieldKey={f.key}
                                initialPath={val}
                                allowedRoot={archiveSettings?.allowed_root ?? ''}
                                onChoose={(path) => {
                                  editArchiveField(f.key, path);
                                  setFolderPickerKey(null);
                                }}
                                onClose={() => setFolderPickerKey(null)}
                              />
                            )}

                            {meta.hint && (
                              <div className="text-[11px] text-text-faint">{meta.hint}</div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </section>
                );
              })}
            </div>
          )}

          <StickySaveBar
            isDirty={dirtyArchiveKeys.length > 0}
            dirtyCount={dirtyArchiveKeys.length}
            onDiscard={() => {
              setArchEdits({});
              setArchReverts({});
            }}
            onSave={triggerSaveArchiveSettings}
            saveLabel="Verify & Save Archive Config"
          />
        </div>
      )}

      {/* Step-Up Password + TOTP Verification Modal */}
      {stepUpContext && (
        <StepUpAuthDialog
          open={stepUpOpen}
          onOpenChange={(next) => {
            setStepUpOpen(next);
            /*
             * The step-up context holds the action, and the archive save's
             * action holds the TYPED SECRET: `set` carries it in its
             * closure. The context is dropped as soon as the dialog
             * closes — after the save and after a cancel alike — so the
             * secret does not sit in the component state once the
             * confirmation is over.
             */
            if (!next) setStepUpContext(null);
          }}
          title={stepUpContext.title}
          description={stepUpContext.description}
          confirmLabel={stepUpContext.confirmLabel}
          danger={stepUpContext.danger}
          totpEnabled={me?.totp_enabled}
          onConfirm={stepUpContext.action}
        />
      )}
    </div>
  );
}

function ArchiveGatePanel({
  me,
  onReengage,
  parked,
}: {
  me?: MeResponse;
  /** Re-engage a released gate (the status card's issues use it too). */
  onReengage?: (stream: string) => void;
  /**
   * The parked chunks (the archive status's `needs_attention`).
   *
   * The ONE list of parked chunks: the V1 console showed them once, in the
   * status card, with the mismatch count, the "holds deletes" badge, the
   * error and the Reset button (admin-archive-status.js:349-353). The V2
   * console listed them TWICE — here (with the Reset) and in the details
   * (with the mismatch count) — so a chunk parked on a table with a mismatch
   * appeared in two places and the operator could not tell which list was
   * the real one.
   */
  parked: ArchiveParkedChunk[] | undefined;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const { data, refetch, isLoading } = useQuery({
    queryKey: ['archive-gate'],
    queryFn: () => apiFetch<ArchiveGateResponse>('/admin/api/archive/override'),
    refetchInterval: 30_000,
  });

  const [release, setRelease] = useState<{ stream: string; hours: string; reason: string } | null>(
    null,
  );
  const [reset, setReset] = useState<{ chunk: ArchiveParkedChunk; reason: string } | null>(null);

  /*
   * The parked chunks.
   *
   * The columns close over the reset dialog, so they live inside the
   * component.
   */
  const parkedChunkColumns: ColumnDef<ArchiveParkedChunk, any>[] = useMemo(
    () => [
      {
        accessorKey: 'id',
        header: 'Chunk',
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-mono text-[11px] text-text">
              #{row.original.id} · {row.original.table} seq {row.original.seq}
            </span>
            {row.original.holds_gate ? (
              <span className="rounded bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-sig-warn-text">
                holds deletes
              </span>
            ) : null}
          </div>
        ),
      },
      {
        accessorKey: 'period_start',
        header: 'Period',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-dim">
            {formatUtc(row.original.period_start)}
          </span>
        ),
      },
      {
        accessorKey: 'attempts',
        header: 'Attempts',
        cell: ({ row }) => (
          <span className="text-right font-mono">{row.original.attempts ?? 0}</span>
        ),
      },
      {
        accessorKey: 'mismatches',
        header: 'Mismatches',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text">
            {row.original.mismatches ?? 0}
          </span>
        ),
      },
      {
        accessorKey: 'error',
        header: 'Error',
        cell: ({ row }) => (
          /*
           * The error IN FULL.
           *
           * It was truncated with the full text only in a `title`: the reason
           * a chunk failed is the one thing the operator has to read, and a
           * hover-only tooltip hides it on a touch screen.
           */
          <span className="block max-w-[22rem] whitespace-pre-wrap break-words text-[10px] text-sig-warn-text">
            {row.original.error || '—'}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <button
            type="button"
            onClick={() => setReset({ chunk: row.original, reason: '' })}
            className="rounded border border-border bg-bg-panel px-2.5 py-1 text-[10px] font-semibold uppercase text-text hover:bg-bg-hover"
          >
            Reset…
          </button>
        ),
      },
    ],
    [],
  );
  const [stepUp, setStepUp] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    action: (creds: StepUpCredentials) => Promise<void>;
  } | null>(null);

  const refresh = () => {
    refetch();
    queryClient.invalidateQueries({ queryKey: ['archive-status'] });
  };

  const reengage = async (stream: string) => {
    if (onReengage) {
      await onReengage(stream);
      return;
    }
    try {
      await apiFetch('/admin/api/archive/override', {
        method: 'POST',
        body: { stream, hours: 0, reason: 're-engaged from the archive gate panel' },
      });
      toast.success(`Re-engaged the ${stream} retention gate`);
      refresh();
    } catch (err) {
      toast.error('Could not re-engage the gate', err instanceof Error ? err.message : undefined);
    }
  };

  const continueRelease = () => {
    if (!release) return;
    const payload = release;
    const hours = Math.max(1, Math.floor(Number(payload.hours) || 0));
    setRelease(null);
    setStepUp({
      title: `Release ${payload.stream} retention gate`,
      description: `Raw ${payload.stream} deletes resume for ${hours}h. The release is audit-logged and expires automatically.`,
      confirmLabel: 'Release gate',
      action: async (creds) => {
        await apiFetch('/admin/api/archive/override', {
          method: 'POST',
          body: {
            stream: payload.stream,
            hours,
            reason: payload.reason.trim(),
            password: creds.password,
            totp_code: creds.totp_code,
          },
        });
        toast.success(`Gate released for ${hours}h`);
        refresh();
      },
    });
  };

  const continueReset = () => {
    if (!reset) return;
    const payload = reset;
    setReset(null);
    setStepUp({
      title: `Reset archive chunk #${payload.chunk.id}`,
      description:
        'The worker exports, uploads and verifies this chunk again on its next pass. Each attempt writes another Object-Lock-retained copy, so fix the cause first.',
      confirmLabel: 'Reset chunk',
      action: async (creds) => {
        await apiFetch(`/admin/api/archive/chunks/${payload.chunk.id}/reset`, {
          method: 'POST',
          body: {
            reason: payload.reason.trim(),
            password: creds.password,
            totp_code: creds.totp_code,
          },
        });
        toast.success(`Chunk #${payload.chunk.id} is pending again`);
        refresh();
      },
    });
  };

  const streams = data?.streams ?? [];
  const maxHours = data?.max_hours ?? 24;

  return (
    <div className="space-y-4">
      <section className="rounded-lg border border-border bg-bg-card p-4">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-text">Retention gate</h2>
            <p className="text-[11px] text-text-faint">
              While a stream is archived, raw-row deletion waits for verified chunks. Releasing the
              gate lets deletion proceed for a bounded window; it re-engages automatically.
            </p>
          </div>
          <RefreshCw
            className={cn('h-3.5 w-3.5 text-text-faint', isLoading && 'animate-spin motion-reduce:animate-none')}
            aria-hidden="true"
          />
        </div>
        {streams.length === 0 ? (
          <p className="text-[11px] text-text-faint">No archive streams configured.</p>
        ) : (
          <div className="space-y-1.5">
            {streams.map((stream) => (
              <div
                key={stream.stream}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-bg-panel px-3 py-2"
              >
                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  <span className="font-mono font-semibold text-text">{stream.stream}</span>
                  <span
                    className={cn(
                      'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                      stream.enabled
                        ? 'bg-sig-ok/15 text-sig-ok-text'
                        : 'bg-bg-card text-text-faint',
                    )}
                  >
                    {stream.enabled ? 'archiving' : 'off'}
                  </span>
                  {stream.override_active ? (
                    <span className="text-sig-warn-text">
                      released until{' '}
                      {stream.override_until ? formatDateTime(stream.override_until) : 'unknown'}
                    </span>
                  ) : (
                    <span className="text-text-dim">
                      {stream.enabled ? 'gated' : 'deletes ungated'}
                    </span>
                  )}
                </div>
                {stream.override_active ? (
                  <button
                    type="button"
                    onClick={() => reengage(stream.stream)}
                    className="rounded border border-border bg-bg-card px-2.5 py-1 text-[10px] font-semibold uppercase text-text hover:bg-bg-hover"
                  >
                    Re-engage
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={!stream.enabled}
                    onClick={() =>
                      setRelease({ stream: stream.stream, hours: '6', reason: '' })
                    }
                    className="rounded border border-sig-warn/40 bg-sig-warn/10 px-2.5 py-1 text-[10px] font-semibold uppercase text-sig-warn-text disabled:opacity-40"
                  >
                    Release…
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      <section
        id="arch-sec-reset"
        className="scroll-mt-20 rounded-lg border border-border bg-bg-card p-4"
      >
        <h2 className="text-sm font-semibold text-text">
          Chunks needing attention{parked ? ` (${parked.length})` : ''}
        </h2>
        <p className="text-[11px] text-text-faint">
          Parked chunks hold their raw rows in the database. Reset one only after fixing the cause
          in the chunk's error.
        </p>
        {!parked ? (
          <p className="mt-2 text-[11px] text-text-faint">
            Not known: the archive status has not been read.
          </p>
        ) : parked.length === 0 ? (
          <p className="mt-2 text-[11px] text-text-faint">No parked chunks.</p>
        ) : (
          <div className="mt-2">
            <ResponsiveDataView
              data={parked}
              columns={parkedChunkColumns}
              getRowId={(row) => String(row.id)}
              renderMobileCard={(chunk) => (
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-text">
                      #{chunk.id} · {chunk.table} seq {chunk.seq}
                    </span>
                    {chunk.holds_gate ? (
                      <span className="rounded bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-sig-warn-text">
                        holds deletes
                      </span>
                    ) : null}
                  </div>
                  <div className="font-mono text-[10px] text-text-dim">
                    {/* The count in its own element, so it can be read on its
                        own (the desktop table's cell holds it alone too). */}
                    <span>{chunk.mismatches ?? 0}</span> mismatches ·{' '}
                    {formatUtc(chunk.period_start)}
                  </div>
                  <div className="whitespace-pre-wrap break-words font-mono text-[10px] text-sig-warn-text">
                    {chunk.error || '—'}
                  </div>
                  {/* No Reset here: the data view carries the actions column
                      into the card, and a second button would duplicate it. */}
                </div>
              )}
            />
          </div>
        )}
      </section>

      <SlideOverDrawer
        open={!!release}
        onOpenChange={(open) => {
          if (!open) setRelease(null);
        }}
        title={`Release ${release?.stream ?? ''} retention gate`}
        subtitle="Raw deletion is allowed for a bounded window, then the gate re-engages."
        size="md"
      >
        <div className="space-y-3">
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">
              Hours (1–{maxHours})
            </span>
            <input
              type="number"
              min={1}
              max={maxHours}
              value={release?.hours ?? '6'}
              onChange={(e) =>
                setRelease((current) => (current ? { ...current, hours: e.target.value } : current))
              }
              className="w-32 rounded-md border border-border bg-bg-panel px-3 py-2 font-mono text-xs text-text"
            />
          </label>
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Reason</span>
            <Textarea className="p-2.5"
              rows={3}
              value={release?.reason ?? ''}
              onChange={(e) =>
                setRelease((current) => (current ? { ...current, reason: e.target.value } : current))
              }
              maxLength={500}
              placeholder="Why the gate must be released (audit-logged)"
             
            />
          </label>
          <button
            type="button"
            disabled={
              !release ||
              !release.reason.trim() ||
              Number(release.hours) < 1 ||
              Number(release.hours) > maxHours
            }
            onClick={continueRelease}
            className="rounded-md bg-sig-warn px-3.5 py-1.5 text-xs font-semibold text-white disabled:opacity-50"
          >
            Continue to verification
          </button>
        </div>
      </SlideOverDrawer>

      <SlideOverDrawer
        open={!!reset}
        onOpenChange={(open) => {
          if (!open) setReset(null);
        }}
        title={`Reset archive chunk #${reset?.chunk.id ?? ''}`}
        subtitle="The worker re-exports, uploads and verifies it on its next pass."
        size="md"
      >
        <div className="space-y-3">
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">
              Reason (audit-logged)
            </span>
            <Textarea className="p-2.5"
              rows={3}
              value={reset?.reason ?? ''}
              onChange={(e) =>
                setReset((current) => (current ? { ...current, reason: e.target.value } : current))
              }
              maxLength={500}
             
            />
          </label>
          <Button
            type="button"
            disabled={!reset || !reset.reason.trim()}
            onClick={continueReset}
            
          >
            Continue to verification
          </Button>
        </div>
      </SlideOverDrawer>

      {stepUp && (
        <StepUpAuthDialog
          open={!!stepUp}
          onOpenChange={(open) => {
            if (!open) setStepUp(null);
          }}
          title={stepUp.title}
          description={stepUp.description}
          confirmLabel={stepUp.confirmLabel}
          danger
          totpEnabled={me?.totp_enabled}
          onConfirm={async (creds) => {
            await stepUp.action(creds);
          }}
        />
      )}
    </div>
  );
}
