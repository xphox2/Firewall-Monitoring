import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Sliders,
  ShieldAlert,
  BellRing,
  Layers,
  RotateCcw,
  Plus,
  Copy,
  Trash2,
  Edit3,
  CheckCircle2,
  FlaskConical,
} from 'lucide-react';
import { apiFetch, ApiError } from '@/lib/api';
import { keepRulePrefill, takeRulePrefill, type RulePrefill } from '@/lib/rule-prefill';
import {
  clearUnknownScope,
  seedFromHandoff,
  seedScopeProblems,
  type RuleSeed,
} from '@/lib/event-rule-seed';
import {
  RULE_FILTERS,
  RULE_SOURCE_LABELS,
  matchSummary,
  pickRuleForType,
  ruleExpiry,
  ruleMatchesFilter,
  type RuleFilter,
} from '@/lib/event-rule-list';
import {
  overrideMetric,
  overrideScopeLabel,
  overrideShadowed,
  overrideValue,
  sortOverrides,
  type AlertOverrideRow,
} from '@/lib/alert-overrides';
import { roleGate, roleRequirement, useSession } from '@/lib/role-gate';
import { retiredSuffix } from '@/lib/device-label';
import { AlertConfigDrawer } from '@/components/devices/alert-config-drawer';
import {
  REDACTED_MASK,
  buildAlertPolicyBody,
  draftFromPolicy,
  type AlertPolicy,
  type AlertPolicyDraft,
} from '@/lib/alert-policy';
import {
  alertRulesChanged,
  buildAlertRulesPayload,
  mergeDraftRows,
  typesFromStoredRules,
  type AlertRuleRow,
} from '@/lib/alert-policy-rules';
import {
  buildEscalationSteps,
  escalationStepsError,
  parseEscalationSteps,
  type EscalationStepDraft,
} from '@/lib/alert-policy-escalation';
import {
  describeEffectiveState,
  enabledChannels,
  formatAlertThreshold,
  provenanceLabel,
  type EffectiveAlertConfig,
} from '@/lib/effective-policy';
import { cn, formatDateTime } from '@/lib/utils';
import { StickySaveBar } from '@/components/ui/sticky-save-bar';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import type { ColumnDef } from '@tanstack/react-table';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { useToast } from '@/components/ui/toast';
import {
  EventRuleDrawer,
  type EventRuleRecord,
} from '@/components/alerting/event-rule-drawer';
import { ProfileMatrixDrawer } from '@/components/alerting/profile-matrix-drawer';
import { ProfileAssignmentsDrawer } from '@/components/alerting/profile-assignments-drawer';
import { ProfileRulesDrawer } from '@/components/alerting/profile-rules-drawer';
import { EffectiveCoverageDrawer } from '@/components/alerting/effective-coverage-drawer';
import { PolicyRulesEditor } from '@/components/alerting/policy-rules-editor';
import { EscalationStepsEditor } from '@/components/alerting/escalation-steps-editor';
import {
  RuleTestResultPanel,
  type RuleTestResult,
} from '@/components/alerting/rule-test-result';
import type { AlertTypeInfo } from '@/lib/event-profiles';
import {
  detectorToggleOptions,
  detectorToggleState,
  detectorToggleValue,
  type DetectorToggleState,
} from '@/lib/detector-toggle';
import { Input, Textarea } from '@/components/ui/input';
import { Select } from '@/components/ui/input';
import { Button } from '@/components/ui/button';

type AlertingTab = 'thresholds' | 'event-rules' | 'notification-profiles' | 'effective';

interface SystemSettingRow {
  key: string;
  value: string;
  category: string;
  type: string;
}

interface AlertOverviewResponse {
  global: Record<string, any>;
  // A Go nil slice arrives as null.
  overrides: AlertOverrideRow[] | null;
}

interface EventRuleProfile {
  id: number;
  name: string;
  description?: string;
  is_default?: boolean;
  // ListEventRuleProfiles nests these under `counts`.
  counts?: {
    rule_count?: number;
    temp_rule_count?: number;
    toggle_count?: number;
    toggle_off_count?: number;
    site_count?: number;
    device_count?: number;
  };
}

type EventRule = EventRuleRecord;

// Structured metadata for the 27 sFlow & Deny Anomaly Detection keys
interface DetectorKnobMeta {
  key: string;
  label: string;
  defaultVal: string;
  unit?: string;
  kind: 'number' | 'toggle' | 'text';
  step?: string;
  group:
    | 'Port & Host Scans'
    | 'DDoS Volumetric & Prefix Protection'
    | 'Exfiltration & C2 Beaconing'
    | 'Firewall Deny Storms'
    | 'Capacity & Sampling Guards';
  hint: string;
}

const DETECTOR_KNOBS: DetectorKnobMeta[] = [
  // Group 1: Port & Host Scans
  {
    key: 'detect_port_scan_ports',
    label: 'Port Scan Threshold',
    defaultVal: '100',
    unit: 'distinct dst ports',
    kind: 'number',
    group: 'Port & Host Scans',
    hint: 'Distinct destination ports contacted by one source within the detection window.',
  },
  {
    key: 'detect_super_spreader_hosts',
    label: 'Super-Spreader Threshold',
    defaultVal: '100',
    unit: 'distinct dst hosts',
    kind: 'number',
    group: 'Port & Host Scans',
    hint: 'Distinct destination hosts contacted by one source within the detection window.',
  },
  // Group 2: DDoS Protection
  {
    key: 'detect_ddos_volumetric_enabled',
    label: 'Enable Per-Host Volumetric DDoS Detector',
    defaultVal: '1',
    kind: 'toggle',
    group: 'DDoS Volumetric & Prefix Protection',
    hint: 'Fires when traffic toward a single victim IP crosses the bps, pps, or fps threshold.',
  },
  {
    key: 'detect_ddos_prefix_enabled',
    label: 'Enable /24 Prefix DDoS Detector',
    defaultVal: '1',
    kind: 'toggle',
    group: 'DDoS Volumetric & Prefix Protection',
    hint: 'Aggregates inbound traffic across /24 subnets to catch carpet-bombing attacks.',
  },
  {
    key: 'detect_ddos_bps',
    label: 'DDoS Victim Bandwidth Ceiling',
    defaultVal: '1000000000',
    unit: 'bits/s (1 Gbps)',
    kind: 'number',
    group: 'DDoS Volumetric & Prefix Protection',
    hint: 'Peak-minute bits/sec per victim host (1000000000 = 1 Gbps).',
  },
  {
    key: 'detect_ddos_pps',
    label: 'DDoS Victim Packet Rate Ceiling',
    defaultVal: '20000',
    unit: 'packets/s',
    kind: 'number',
    group: 'DDoS Volumetric & Prefix Protection',
    hint: 'Packets/sec per victim host.',
  },
  {
    key: 'detect_ddos_fps',
    label: 'DDoS Victim Flow Rate Ceiling (NetFlow)',
    defaultVal: '3500',
    unit: 'flows/s',
    kind: 'number',
    group: 'DDoS Volumetric & Prefix Protection',
    hint: 'Flows/sec per victim host (NetFlow streams).',
  },
  {
    key: 'detect_ddos_prefix_bps',
    label: 'DDoS /24 Prefix Bandwidth Ceiling',
    defaultVal: 'per-host',
    unit: 'bits/s',
    kind: 'number',
    group: 'DDoS Volumetric & Prefix Protection',
    hint: 'Blank inherits per-host bps threshold.',
  },
  {
    key: 'detect_ddos_prefix_pps',
    label: 'DDoS /24 Prefix Packet Rate Ceiling',
    defaultVal: 'per-host',
    unit: 'packets/s',
    kind: 'number',
    group: 'DDoS Volumetric & Prefix Protection',
    hint: 'Blank inherits per-host pps threshold.',
  },
  {
    key: 'detect_ddos_prefix_fps',
    label: 'DDoS /24 Prefix Flow Rate Ceiling',
    defaultVal: 'per-host',
    unit: 'flows/s',
    kind: 'number',
    group: 'DDoS Volumetric & Prefix Protection',
    hint: 'Blank inherits per-host fps threshold.',
  },
  // Group 3: Exfiltration & C2 Beaconing
  {
    key: 'detect_data_exfil_bytes',
    label: 'Outbound Data Exfiltration Threshold',
    defaultVal: '1073741824',
    unit: 'bytes (1 GiB)',
    kind: 'number',
    group: 'Exfiltration & C2 Beaconing',
    hint: 'Outbound bytes transferred by an internal host (1073741824 = 1 GiB).',
  },
  {
    key: 'detect_beacon_min_samples',
    label: 'C2 Beacon Minimum Flow Samples',
    defaultVal: '8',
    unit: 'flows',
    kind: 'number',
    group: 'Exfiltration & C2 Beaconing',
    hint: 'Minimum periodic flows required before evaluating interval regularity.',
  },
  {
    key: 'detect_beacon_max_avg_bytes',
    label: 'C2 Beacon Maximum Average Flow Size',
    defaultVal: '1500',
    unit: 'bytes',
    kind: 'number',
    group: 'Exfiltration & C2 Beaconing',
    hint: 'Filters out bulk transfers so only small heartbeat flows match.',
  },
  {
    key: 'detect_beacon_max_cv',
    label: 'C2 Beacon Max Interval Coefficient of Variation',
    defaultVal: '0.35',
    unit: 'CV (0–5)',
    kind: 'number',
    step: '0.01',
    group: 'Exfiltration & C2 Beaconing',
    hint: 'Lower CV means stricter periodicity (0.35 = highly regular interval).',
  },
  // Group 4: Firewall Deny Storms
  {
    key: 'detect_deny_storm_enabled',
    label: 'Enable Source Deny-Storm Detector',
    defaultVal: '1',
    kind: 'toggle',
    group: 'Firewall Deny Storms',
    hint: 'Alerts when a single source triggers excessive firewall denies in 15 minutes.',
  },
  {
    key: 'detect_deny_storm_victim_enabled',
    label: 'Enable Distributed Deny-Storm Victim Detector',
    defaultVal: '1',
    kind: 'toggle',
    group: 'Firewall Deny Storms',
    hint: 'Alerts when a destination is targeted by many denied sources.',
  },
  {
    key: 'detect_denied_then_allowed_enabled',
    label: 'Enable Denied-Then-Allowed Breach Detector',
    defaultVal: '1',
    kind: 'toggle',
    group: 'Firewall Deny Storms',
    hint: 'Alerts when a source is repeatedly denied and subsequently permitted.',
  },
  {
    key: 'detect_deny_storm_min_denies',
    label: 'External (WAN) Deny Storm Threshold',
    defaultVal: '300',
    unit: 'denies / 15m',
    kind: 'number',
    group: 'Firewall Deny Storms',
    hint: 'Minimum WAN denies in 15 minutes from one external source.',
  },
  {
    key: 'detect_deny_storm_min_denies_internal',
    label: 'Internal (LAN) Deny Storm Threshold',
    defaultVal: '100',
    unit: 'denies / 15m',
    kind: 'number',
    group: 'Firewall Deny Storms',
    hint: 'Minimum LAN denies in 15 minutes from an internal host.',
  },
  {
    key: 'detect_deny_storm_victim_min_sources',
    label: 'Deny Storm Victim — Distinct Sources',
    defaultVal: '200',
    unit: 'sources',
    kind: 'number',
    group: 'Firewall Deny Storms',
    hint: 'Distinct denied source IPs hitting the same victim.',
  },
  {
    key: 'detect_deny_storm_victim_min_denies',
    label: 'Deny Storm Victim — Total Denies',
    defaultVal: '2000',
    unit: 'denies',
    kind: 'number',
    group: 'Firewall Deny Storms',
    hint: 'Raw denied count hitting the same victim.',
  },
  {
    key: 'detect_denied_then_allowed_min',
    label: 'Denied-Then-Allowed Prior Denies',
    defaultVal: '2',
    unit: 'prior denies',
    kind: 'number',
    group: 'Firewall Deny Storms',
    hint: 'Number of prior denies before an allow triggers an alert.',
  },
  {
    key: 'detect_deny_policy_pattern',
    label: 'Block-Policy Name Glob',
    defaultVal: 'IP_BLOCK*',
    kind: 'text',
    group: 'Firewall Deny Storms',
    hint: 'Policy name pattern treated as known blocklist drops (e.g. IP_BLOCK*).',
  },
  // Group 5: Capacity & Sampling Guards
  {
    key: 'detect_capacity_threshold',
    label: 'Interface Capacity Utilisation Fraction',
    defaultVal: '0.80',
    unit: 'fraction (0–1)',
    kind: 'number',
    step: '0.01',
    group: 'Capacity & Sampling Guards',
    hint: '0.80 = alert at 80% sustained link utilisation.',
  },
  {
    key: 'detect_sampling_rate_change_enabled',
    label: 'Enable sFlow Sampling-Rate Drift Guard',
    defaultVal: '1',
    kind: 'toggle',
    group: 'Capacity & Sampling Guards',
    hint: 'Alerts when a device unexpectedly changes its sFlow packet sampling rate.',
  },
  {
    key: 'detect_samprate_min_rows',
    label: 'Sampling-Rate Guard Minimum Samples',
    defaultVal: '3',
    unit: 'samples',
    kind: 'number',
    group: 'Capacity & Sampling Guards',
    hint: 'Minimum samples at the new rate before alerting.',
  },
];

const GLOBAL_THRESHOLD_META: Array<{
  key: string;
  label: string;
  unit: string;
  category: 'alerts' | 'spike';
  group: string;
  step?: string;
  min?: number;
  max?: number;
  /** Shown in the empty field: the value the server uses when it is blank. */
  placeholder?: string;
  /** What the number means, under the field. */
  hint?: string;
}> = [
  { key: 'cpu_threshold', label: 'Firewall CPU High', unit: '%', category: 'alerts', group: 'Device Resource Thresholds', min: 0, max: 100 },
  { key: 'memory_threshold', label: 'Firewall Memory High', unit: '%', category: 'alerts', group: 'Device Resource Thresholds', min: 0, max: 100 },
  {
    key: 'disk_threshold', label: 'Firewall Disk High', unit: '%', category: 'alerts', group: 'Device Resource Thresholds', min: 0, max: 100,
    hint: 'The disks of the monitored firewalls. The monitoring server has its own threshold below.',
  },
  { key: 'session_threshold', label: 'Concurrent Sessions High', unit: 'sessions', category: 'alerts', group: 'Device Resource Thresholds', min: 0 },
  {
    key: 'telemetry_stale_minutes', label: 'Polled Telemetry Stale After', unit: 'minutes (0 = off)', category: 'alerts', group: 'Server & Collector Health', min: 0, max: 1440,
    hint: 'Minutes without polled telemetry on a still-reachable device before TELEMETRY_STALE fires. It must exceed the slowest per-device collection interval (for example the SSH poll), or that device fires and recovers on every poll.',
  },
  {
    key: 'server_disk_threshold', label: 'Monitoring Server Disk High', unit: '% (0 = off)', category: 'alerts', group: 'Server & Collector Health', min: 0, max: 100,
    hint: "The server's own volumes (the root filesystem and the database volume). A full database volume stops PostgreSQL.",
  },
  {
    key: 'server_disk_free_floor_gb', label: 'Server Disk Free Floor', unit: 'GiB (0 = off)', category: 'alerts', group: 'Server & Collector Health', min: 0, max: 10000,
    hint: 'Alerts when a server volume has less than this free, whatever the percentage. Fires on whichever trips first, this or the percentage.',
  },
  {
    key: 'flow_summary_stall_alert_minutes', label: 'Flow Summary Stalled After', unit: 'minutes (0 = off)', category: 'alerts', group: 'Server & Collector Health', min: 0, max: 1440,
    hint: '0, or 30 to 1440. Minutes a flow summary tier may go without a successful update; a rebuild in progress never alerts.',
  },
  { key: 'spike_stddev_threshold', label: 'Traffic Spike StdDev Multiplier', unit: 'σ (1–10)', category: 'spike', group: 'Bandwidth Spike Detector', step: '0.1', min: 1, max: 10 },
  { key: 'spike_min_duration_minutes', label: 'Spike Sustained Duration', unit: 'minutes', category: 'spike', group: 'Bandwidth Spike Detector', min: 1, max: 1440 },
  {
    key: 'spike_min_throughput_mbps', label: 'Spike Minimum Throughput Floor', unit: 'Mbps (0 = off)', category: 'spike', group: 'Bandwidth Spike Detector', step: 'any', min: 0,
    hint: "No spike alert unless the interface's busiest normal period reaches this rate AND the spike exceeds it. 0 disables the floor.",
  },
  {
    key: 'archive_lag_alert_hours_syslog', label: 'Archive Syslog Lag Alert', unit: 'hours late', category: 'alerts', group: 'Raw Archive Health Alerts', min: 0, max: 720, placeholder: '3',
    hint: "Hours the syslog archive may be late past when its next day was due — not the age of its data.",
  },
  {
    key: 'archive_lag_alert_hours_flows', label: 'Archive Flows Lag Alert', unit: 'hours late', category: 'alerts', group: 'Raw Archive Health Alerts', min: 0, max: 720, placeholder: '3',
    hint: 'sFlow and NetFlow streams: hours late past when the next hourly chunk was due. While their archive lags, raw flows are kept instead of rolled up.',
  },
  {
    key: 'archive_lag_alert_hours_counters', label: 'Archive Counters Lag Alert', unit: 'hours late', category: 'alerts', group: 'Raw Archive Health Alerts', min: 0, max: 720, placeholder: '3',
    hint: 'The sFlow counters stream: hours late past when its next daily chunk was due.',
  },
  {
    key: 'archive_seal_overdue_alert_days', label: 'Monthly Seal Overdue Alert', unit: 'days', category: 'alerts', group: 'Raw Archive Health Alerts', min: 0, max: 720, placeholder: '3',
    hint: 'Days a closed month may stay unsealed past its seal time.',
  },
  {
    key: 'retention_held_alert_hours', label: 'Retention Gate Held Alert', unit: 'hours', category: 'alerts', group: 'Raw Archive Health Alerts', min: 0, max: 720, placeholder: '6',
    hint: 'Hours past their retention window the gate may hold unarchived raw rows, while the database volume grows.',
  },
  {
    key: 'archive_unsettled_alert_hours', label: 'Unsettled Chunk Alert', unit: 'hours', category: 'alerts', group: 'Raw Archive Health Alerts', min: 0, max: 720, placeholder: '6',
    hint: "Hours a table's next archive chunk may wait for an open writing transaction, an unattached partition or a statement timeout.",
  },
];

/** What a threshold group is about, under its heading. */
const GLOBAL_THRESHOLD_GROUP_NOTE: Record<string, string> = {
  'Raw Archive Health Alerts':
    "The server's own archive to object storage. 0 turns an alert off; blank uses the default shown in the field.",
};

function PolicySimCell({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  tone?: string;
}) {
  return (
    <div className="rounded-lg border border-border bg-bg-panel/40 p-3">
      <div className="text-[10px] font-semibold uppercase tracking-wider text-text-faint">
        {label}
      </div>
      <div className={cn('mt-1 text-sm font-semibold', tone ?? 'text-text')}>{value}</div>
      {hint && <div className="mt-0.5 text-[10px] leading-relaxed text-text-faint">{hint}</div>}
    </div>
  );
}

/** A failed request, with the way to try again. */
function LoadError({ what, error, onRetry }: { what: string; error: unknown; onRetry: () => void }) {
  return (
    <div
      role="alert"
      className="m-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
    >
      <span>
        Could not load {what}.{error instanceof ApiError ? ` ${error.message}` : ''}
      </span>
      <button
        type="button"
        onClick={onRetry}
        className="rounded border border-sig-crit/40 px-2 py-0.5 font-semibold hover:bg-sig-crit/10"
      >
        Retry
      </button>
    </div>
  );
}

export function AlertingWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab = ((searchParams.get('tab') as AlertingTab) || 'thresholds') as AlertingTab;
  const setTab = (tab: AlertingTab) => setSearchParams({ tab }, { replace: true });

  const queryClient = useQueryClient();
  const toast = useToast();

  const { data: me } = useSession();

  // Thresholds and detectors are saved through the admin-only settings
  // route, and the event-rule routes are admin-only too.
  const adminGate = roleGate(me?.role, 'admin');
  const isAdmin = adminGate.allowed;
  // The alert-policy routes are NOT in the server's adminOnlyRoutes, so
  // RequireRole lets an OPERATOR create and edit a notification profile
  // (V1's policy page was operator-level too).
  const operatorGate = roleGate(me?.role, 'operator');
  const canEditPolicies = operatorGate.allowed;

  // --- Queries ---
  const overviewQuery = useQuery({
    queryKey: ['alert-config-overview'],
    queryFn: () => apiFetch<AlertOverviewResponse>('/admin/api/alert-config/overview'),
  });
  const overview = overviewQuery.data;

  // The settings list is admin-only on the server; the detector knobs it
  // feeds are read-only (and blank) for the other roles.
  const settingsQuery = useQuery({
    queryKey: ['settings-all'],
    queryFn: () => apiFetch<SystemSettingRow[] | null>('/admin/api/settings'),
    enabled: isAdmin,
  });
  const allSettings = useMemo(() => settingsQuery.data ?? [], [settingsQuery.data]);

  const policiesQuery = useQuery({
    queryKey: ['alert-policies'],
    queryFn: () => apiFetch<AlertPolicy[] | null>('/admin/api/alert-policies'),
    enabled:
      activeTab === 'notification-profiles' ||
      activeTab === 'effective' ||
      activeTab === 'event-rules',
  });
  const policies = useMemo(() => policiesQuery.data ?? [], [policiesQuery.data]);
  const refetchPolicies = policiesQuery.refetch;

  // Event rules and their profiles are admin-only on the server: the other
  // roles are told so instead of being sent into a 403.
  const eventProfilesQuery = useQuery({
    queryKey: ['event-rule-profiles'],
    queryFn: () => apiFetch<EventRuleProfile[] | null>('/admin/api/event-rule-profiles'),
    enabled: isAdmin && (activeTab === 'event-rules' || activeTab === 'effective'),
  });
  const eventProfiles = useMemo(
    () => eventProfilesQuery.data ?? [],
    [eventProfilesQuery.data],
  );

  const alertTypesQuery = useQuery({
    queryKey: ['alert-types'],
    queryFn: () => apiFetch<AlertTypeInfo[] | null>('/admin/api/alert-types'),
    // The notification-profile rules table is built from the registry too.
    enabled: activeTab === 'event-rules' || activeTab === 'notification-profiles',
  });
  const alertTypes = useMemo(() => alertTypesQuery.data ?? [], [alertTypesQuery.data]);
  const alertTypesLoading = alertTypesQuery.isLoading;

  const eventRulesQuery = useQuery({
    queryKey: ['event-rules'],
    queryFn: () => apiFetch<EventRule[] | null>('/admin/api/event-rules'),
    enabled: isAdmin && activeTab === 'event-rules',
  });
  const eventRules = useMemo(() => eventRulesQuery.data ?? [], [eventRulesQuery.data]);
  const refetchEventRules = eventRulesQuery.refetch;

  const devicesQuery = useQuery({
    queryKey: ['devices-list'],
    queryFn: () =>
      apiFetch<Array<{
        id: number;
        name: string;
        site_id?: number;
        retired_at?: string | null;
      }> | null>('/admin/api/devices'),
  });
  const devices = useMemo(() => devicesQuery.data ?? [], [devicesQuery.data]);

  const sitesQuery = useQuery({
    queryKey: ['sites-list'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/sites'),
    enabled: activeTab === 'event-rules',
  });
  const sites = useMemo(() => sitesQuery.data ?? [], [sitesQuery.data]);

  const [ruleDrawerOpen, setRuleDrawerOpen] = useState(false);

  const [editingRule, setEditingRule] = useState<EventRuleRecord | null>(null);
  const [ruleToDelete, setRuleToDelete] = useState<EventRuleRecord | null>(null);
  const [ruleToDisable, setRuleToDisable] = useState<EventRuleRecord | null>(null);

  const [profileFormOpen, setProfileFormOpen] = useState(false);
  const [profileForm, setProfileForm] = useState<{
    id?: number;
    name: string;
    description: string;
    isDefault?: boolean;
  }>({ name: '', description: '' });
  const [matrixProfile, setMatrixProfile] = useState<{
    id: number;
    name: string;
    is_default?: boolean;
  } | null>(null);
  // A NEW rule the editor opens with (suggested from an alert, or a shipped
  // default re-created from its template), and the caveats shown with it.
  const [ruleSeed, setRuleSeed] = useState<RuleSeed | null>(null);
  const [ruleNotices, setRuleNotices] = useState<string[]>([]);
  // The one-shot hand-off from the Alerts page, until the lists it needs load.
  const [pendingHandoff, setPendingHandoff] = useState<RulePrefill | null>(null);
  const [ruleFilter, setRuleFilter] = useState<RuleFilter>('all');
  const [assignmentsProfile, setAssignmentsProfile] = useState<{ id: number; name: string } | null>(
    null,
  );
  const [rulesProfile, setRulesProfile] = useState<{ id: number; name: string } | null>(null);
  // The profile a new event rule is created in (the profile's Rules tab).
  const [rulePresetProfileId, setRulePresetProfileId] = useState<number | null>(null);
  // The profile filter of the all-rules table.
  const [ruleProfileFilter, setRuleProfileFilter] = useState<string>('all');
  const [profileToDelete, setProfileToDelete] = useState<EventRuleProfile | null>(null);
  const [cloneSource, setCloneSource] = useState<EventRuleProfile | null>(null);
  const [cloneName, setCloneName] = useState('');
  const [profileBusy, setProfileBusy] = useState(false);
  const [effectiveOpen, setEffectiveOpen] = useState(false);

  const refreshProfiles = () => {
    queryClient.invalidateQueries({ queryKey: ['event-rule-profiles'] });
    queryClient.invalidateQueries({ queryKey: ['alert-config-overview'] });
  };

  const saveProfile = async () => {
    if (!profileForm.name.trim() || profileBusy) {
      if (!profileForm.name.trim()) toast.error('Profile name is required');
      return;
    }
    setProfileBusy(true);
    try {
      if (profileForm.id) {
        await apiFetch(`/admin/api/event-rule-profiles/${profileForm.id}`, {
          method: 'PUT',
          body: { name: profileForm.name.trim(), description: profileForm.description.trim() },
        });
        toast.success('Profile updated');
      } else {
        const created = await apiFetch<EventRuleProfile>('/admin/api/event-rule-profiles', {
          method: 'POST',
          body: { name: profileForm.name.trim(), description: profileForm.description.trim() },
        });
        toast.success('Profile created');
        // Straight into the new profile: an empty profile changes nothing
        // until its toggles, rules or assignments are set.
        if (created?.id) setMatrixProfile({ id: created.id, name: created.name });
      }
      setProfileFormOpen(false);
      refreshProfiles();
    } catch (err) {
      toast.error('Could not save profile', err instanceof ApiError ? err.message : 'Error');
    } finally {
      setProfileBusy(false);
    }
  };

  const cloneProfile = async () => {
    if (!cloneSource || !cloneName.trim() || profileBusy) return;
    setProfileBusy(true);
    try {
      const clone = await apiFetch<EventRuleProfile>(
        `/admin/api/event-rule-profiles/${cloneSource.id}/clone`,
        { method: 'POST', body: { name: cloneName.trim() } },
      );
      toast.success('Profile cloned', 'Its toggles and its rules were copied.');
      if (clone?.id) setMatrixProfile({ id: clone.id, name: clone.name });
      setCloneSource(null);
      setCloneName('');
      refreshProfiles();
    } catch (err) {
      toast.error('Clone failed', err instanceof ApiError ? err.message : 'Error');
    } finally {
      setProfileBusy(false);
    }
  };

  const deleteProfile = async (profile: EventRuleProfile) => {
    if (profileBusy) return;
    setProfileBusy(true);
    try {
      await apiFetch(`/admin/api/event-rule-profiles/${profile.id}`, { method: 'DELETE' });
      toast.success('Profile deleted');
      setProfileToDelete(null);
      refreshProfiles();
    } catch (err) {
      toast.error('Delete failed', err instanceof ApiError ? err.message : 'Error');
    } finally {
      setProfileBusy(false);
    }
  };

  const deleteRule = async (rule: EventRuleRecord) => {
    try {
      await apiFetch(`/admin/api/event-rules/${rule.id}`, { method: 'DELETE' });
      toast.success('Event rule deleted');
      setRuleToDelete(null);
      refetchEventRules();
    } catch (err) {
      toast.error('Delete failed', err instanceof ApiError ? err.message : 'Error');
    }
  };

  const setRuleEnabled = async (rule: EventRuleRecord, enabled: boolean) => {
    try {
      await apiFetch(`/admin/api/event-rules/${rule.id}`, {
        method: 'PUT',
        body: { ...rule, enabled },
      });
      refetchEventRules();
    } catch (err) {
      toast.error('Could not update rule', err instanceof ApiError ? err.message : 'Error');
    }
  };

  const toggleRule = (rule: EventRuleRecord) => {
    // Disabling a shipped default is asked twice elsewhere in the console; it
    // can stop baseline alerting, so make it explicit here too.
    if (rule.enabled && (rule.seed_version ?? 0) > 0) {
      setRuleToDisable(rule);
      return;
    }
    void setRuleEnabled(rule, !rule.enabled);
  };

  const openRuleEditor = (
    rule: EventRuleRecord | null,
    options: { seed?: RuleSeed | null; notices?: string[]; profileId?: number | null } = {},
  ) => {
    setEditingRule(rule);
    setRuleSeed(rule ? null : (options.seed ?? null));
    setRuleNotices(options.notices ?? []);
    setRulePresetProfileId(options.profileId ?? null);
    setRuleDrawerOpen(true);
  };

  /*
   * The hand-off from the Alerts page ("Suppress / Customize with a rule").
   *
   * The stash is read once, on arrival, whichever tab the link landed on, and
   * the editor opens on it as soon as the lists it selects from are there.
   * Nothing is saved here: the editor is the review step.
   */
  useEffect(() => {
    const handoff = takeRulePrefill();
    if (!handoff) return;
    setPendingHandoff(handoff);
    setSearchParams({ tab: 'event-rules' }, { replace: true });
  }, [setSearchParams]);

  useEffect(() => {
    if (!pendingHandoff || !me) return;
    if (!isAdmin) {
      // Kept, so an admin signing in on this browser session still gets it.
      keepRulePrefill(pendingHandoff);
      setPendingHandoff(null);
      toast.error('Event rules need the admin role', 'The suggested rule was not opened.');
      return;
    }
    if (activeTab !== 'event-rules') return;
    const queries = [eventProfilesQuery, eventRulesQuery, devicesQuery, sitesQuery];
    if (queries.some((q) => q.isError)) {
      // Put it back: the next visit opens the editor instead of losing the rule.
      keepRulePrefill(pendingHandoff);
      setPendingHandoff(null);
      toast.error(
        'Could not open the suggested rule',
        'The profiles, rules, devices or sites did not load. Open Event Rules again to retry.',
      );
      return;
    }
    if (queries.some((q) => !q.isSuccess)) return;

    const handoff = pendingHandoff;
    setPendingHandoff(null);
    const warnings = handoff.scope_warning ? [handoff.scope_warning] : [];
    if (handoff.editId) {
      // "Customize" on an alert a rule fired: open that rule, not a copy.
      const existing = eventRules.find((rule) => rule.id === handoff.editId);
      if (!existing) {
        toast.error('That rule no longer exists.');
        return;
      }
      openRuleEditor(existing, { notices: warnings });
      return;
    }
    const lists = { devices, sites, profiles: eventProfiles };
    const seed = seedFromHandoff(handoff);
    openRuleEditor(null, {
      seed: clearUnknownScope(seed, lists),
      notices: [...seedScopeProblems(seed, lists), ...warnings],
    });
    // The queries are read through their settled data; the effect re-runs on
    // their status, which is what it waits for.
  }, [
    pendingHandoff,
    me,
    isAdmin,
    activeTab,
    eventProfilesQuery.status,
    eventRulesQuery.status,
    devicesQuery.status,
    sitesQuery.status,
  ]);

  /*
   * The toggle matrix's per-type "Rule" shortcut.
   *
   * The rule is where a type's severity, cooldown, routing and scope are set;
   * the toggle is only the kill-switch. The list is fetched fresh so the pick
   * is not made on a stale cache. When the shipped default was deleted, a new
   * copy is offered from the server's template — with the template's own
   * enabled flag, so a default that ships disabled does not go live.
   */
  const [ruleShortcutBusy, setRuleShortcutBusy] = useState(false);
  const openRuleForType = async (alertType: string, profileId: number) => {
    if (ruleShortcutBusy) return;
    setRuleShortcutBusy(true);
    try {
      let rules: EventRule[];
      try {
        rules =
          (await queryClient.fetchQuery({
            queryKey: ['event-rules'],
            queryFn: () => apiFetch<EventRule[] | null>('/admin/api/event-rules'),
            staleTime: 0,
          })) ?? [];
      } catch (err) {
        toast.error('The rules did not load', err instanceof ApiError ? err.message : 'Error');
        return;
      }
      const target = pickRuleForType(rules, alertType, profileId, defaultEventProfileId);
      if (target) {
        openRuleEditor(target);
        return;
      }
      try {
        const template = await apiFetch<RuleSeed>(
          `/admin/api/event-rules/template?alert_type=${encodeURIComponent(alertType)}`,
        );
        openRuleEditor(null, {
          seed: template,
          notices: [
            `The shipped default rule for ${alertType} was deleted. This is a fresh copy of it — nothing is saved until you create it.`,
          ],
        });
      } catch (err) {
        // The server names the reason (a type nothing emits has no default).
        toast.error(
          err instanceof ApiError ? err.message : 'No default rule exists for this alert type.',
        );
      }
    } finally {
      setRuleShortcutBusy(false);
    }
  };

  // =========================================================================
  // SUB-TAB 1: Unified Global Thresholds + 27 Detection Knobs State
  // =========================================================================
  const [edits, setEdits] = useState<Record<string, string>>({});
  const [onlyOverriddenDetectors, setOnlyOverriddenDetectors] = useState(false);
  const [savingThresholds, setSavingThresholds] = useState(false);

  const baseline = useMemo(() => {
    const map: Record<string, string> = {};
    const g = overview?.global || {};
    for (const m of GLOBAL_THRESHOLD_META) {
      map[m.key] = g[m.key] !== undefined && g[m.key] !== null ? String(g[m.key]) : '';
    }
    map['spike_alert_enabled'] = g.spike_alert_enabled === true ? 'true' : 'false';

    for (const d of DETECTOR_KNOBS) {
      const found = allSettings.find((s) => s.key === d.key);
      map[d.key] = found ? found.value : '';
    }
    return map;
  }, [overview, allSettings]);

  useEffect(() => {
    setEdits({});
  }, [baseline]);

  const getVal = (key: string) => (key in edits ? edits[key] : (baseline[key] ?? ''));

  const dirtyKeys = useMemo(() => {
    return Object.keys(edits).filter((k) => (edits[k] ?? '') !== (baseline[k] ?? ''));
  }, [edits, baseline]);

  const handleSaveThresholdsAndDetectors = async () => {
    if (dirtyKeys.length === 0) return;
    setSavingThresholds(true);
    try {
      const payload = dirtyKeys.map((key) => {
        if (key === 'spike_alert_enabled') {
          return { key, value: getVal(key), category: 'spike', type: 'bool' };
        }
        const gMeta = GLOBAL_THRESHOLD_META.find((m) => m.key === key);
        if (gMeta) {
          return {
            key,
            value: getVal(key).trim(),
            category: gMeta.category,
            type: 'string',
          };
        }
        return {
          key,
          value: getVal(key).trim(),
          category: 'detection',
          type: 'string',
        };
      });

      await apiFetch('/admin/api/settings', {
        method: 'POST',
        body: payload,
      });
      toast.success(
        'Alerting & detection thresholds saved',
        `Updated ${dirtyKeys.length} ${dirtyKeys.length === 1 ? 'setting' : 'settings'}.`,
      );
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['alert-config-overview'] }),
        queryClient.invalidateQueries({ queryKey: ['settings-all'] }),
      ]);
      setEdits({});
    } catch (err) {
      toast.error(
        'Failed to save thresholds',
        err instanceof ApiError ? err.message : 'Save failed',
      );
    } finally {
      setSavingThresholds(false);
    }
  };

  // =========================================================================
  // SUB-TAB 2: Event Rules & Live Tester Drawer State
  // =========================================================================
  const [testerOpen, setTesterOpen] = useState(false);
  const [testMatchJson, setTestMatchJson] = useState('');
  const [testResultJson, setTestResultJson] = useState<RuleTestResult | null>(null);

  const handleRunRuleTest = async () => {
    if (!testMatchJson.trim()) return;
    try {
      // TestEventRule binds match_json and evaluates it against recent syslog;
      // raw_message was ignored, so every "test" compiled a match-all rule.
      const res = await apiFetch<RuleTestResult>('/admin/api/event-rules/test', {
        method: 'POST',
        body: { match_json: testMatchJson.trim() },
      });
      setTestResultJson(res);
    } catch (err) {
      toast.error('Rule test failed', err instanceof ApiError ? err.message : 'Test error');
    }
  };

  // =========================================================================
  // SUB-TAB 3: Notification Profile Slide-Over Drawer (Replaces 2,746px Modal!)
  // =========================================================================
  const [editingPolicy, setEditingPolicy] = useState<AlertPolicy | null>(null);
  const [policyDrawerTab, setPolicyDrawerTab] = useState<
    'general' | 'channels' | 'escalation' | 'rules'
  >('general');
  const [policyDraft, setPolicyDraft] = useState<AlertPolicyDraft>(() => draftFromPolicy(null));
  const [policySteps, setPolicySteps] = useState<EscalationStepDraft[]>([]);
  const [policyRules, setPolicyRules] = useState<AlertRuleRow[]>([]);
  const [policyToDelete, setPolicyToDelete] = useState<AlertPolicy | null>(null);
  const [deletingPolicy, setDeletingPolicy] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);

  const setDraft = <K extends keyof AlertPolicyDraft>(
    field: K,
    value: AlertPolicyDraft[K],
  ) => setPolicyDraft((d) => ({ ...d, [field]: value }));

  const openPolicyDrawer = (pol?: AlertPolicy) => {
    if (pol) {
      setEditingPolicy(pol);
      setPolicyDraft(draftFromPolicy(pol));
      setPolicySteps(parseEscalationSteps(pol.escalation_steps));
      setPolicyRules([]);
    } else {
      setEditingPolicy({ id: 0, name: '' });
      setPolicyDraft({ ...draftFromPolicy(null), email: true });
      setPolicySteps([]);
      setPolicyRules([]);
    }
    setPolicyDrawerTab('general');
  };

  // The types the rules table shows. The registry is readable by every role,
  // so a failure here is a failed request, not a permission: the table falls
  // back to the types that already have a stored rule (the policy itself
  // names them) and offers a retry.
  const registryFailed = alertTypes.length === 0 && alertTypesQuery.isError;
  const policyRuleTypes = useMemo(
    () =>
      alertTypes.length > 0
        ? alertTypes
        : registryFailed
          ? typesFromStoredRules(editingPolicy?.rules)
          : [],
    [alertTypes, registryFailed, editingPolicy],
  );

  // The type list can arrive after the drawer opened. Rows the operator has
  // already edited are kept; the others are read from the stored rules.
  useEffect(() => {
    if (!editingPolicy) return;
    setPolicyRules((rows) => mergeDraftRows(policyRuleTypes, editingPolicy.rules ?? [], rows));
  }, [policyRuleTypes, editingPolicy]);

  // A webhook URL typed into the drawer is a credential: drop it with the
  // rest of the draft when the drawer closes.
  useEffect(() => {
    if (editingPolicy) return;
    setPolicyDraft(draftFromPolicy(null));
    setPolicySteps([]);
    setPolicyRules([]);
  }, [editingPolicy]);

  const handleSavePolicy = async () => {
    if (!editingPolicy) return;
    if (!policyDraft.name.trim()) {
      toast.error('Profile name is required');
      return;
    }
    // A per-policy URL is either blank (use the global one), the untouched
    // mask (keep the stored one) or a real URL. Anything else - above all a
    // half-edited mask - would be stored as the live webhook address.
    for (const [label, value] of [
      ['Slack', policyDraft.slackUrl],
      ['Discord', policyDraft.discordUrl],
      ['Generic webhook', policyDraft.webhookUrl],
    ] as const) {
      const url = (value ?? '').trim();
      const keepsStored = url === REDACTED_MASK && editingPolicy.id !== 0;
      if (url !== '' && !keepsStored && !/^https?:\/\/\S+$/i.test(url)) {
        toast.error(`${label} URL must start with http:// or https://`);
        setPolicyDrawerTab('channels');
        return;
      }
    }
    const stepsProblem = escalationStepsError(policySteps);
    if (stepsProblem) {
      toast.error(stepsProblem);
      setPolicyDrawerTab('escalation');
      return;
    }
    setSavingPolicy(true);
    const wasNew = editingPolicy.id === 0;
    // How far the save got, so a failure is reported as what it is: the rules
    // are a separate request and the profile write before it is not undone.
    let profileSaved = false;
    try {
      const body = buildAlertPolicyBody(editingPolicy.id ? editingPolicy : null, {
        ...policyDraft,
        slackUrl: (policyDraft.slackUrl ?? '').trim(),
        discordUrl: (policyDraft.discordUrl ?? '').trim(),
        webhookUrl: (policyDraft.webhookUrl ?? '').trim(),
        escalationSteps: buildEscalationSteps(policySteps),
      });
      let policyId = editingPolicy.id;

      /*
       * One default profile — the SERVER keeps that true.
       *
       * Saving a profile with is_default=true clears the flag on every other
       * profile in the same transaction, and clearing the flag on the only
       * default is refused with a 400. So the console sends is_default only
       * when the operator changed it here: an update without the key keeps
       * whatever the server has, which is what stops a stale drawer from
       * stealing the default back or dropping it.
       */
      const flagChanged = policyDraft.isDefault !== !!editingPolicy.is_default;
      const { is_default: draftDefault, ...bodyWithoutDefault } = body;
      const updateBody = flagChanged
        ? { ...bodyWithoutDefault, is_default: draftDefault }
        : bodyWithoutDefault;

      if (policyId === 0) {
        // The create handler always stores is_default=false (the flag is
        // server-owned on create), so a new default is created, then promoted.
        const created = await apiFetch<AlertPolicy>('/admin/api/alert-policies', {
          method: 'POST',
          body: bodyWithoutDefault,
        });
        policyId = created.id;
        // From here on the profile exists: if a later step fails, a second
        // Save must update it, not try to create it again.
        setEditingPolicy({ ...created, rules: [] });
        if (policyDraft.isDefault) {
          try {
            await apiFetch(`/admin/api/alert-policies/${policyId}`, {
              method: 'PUT',
              body: { ...bodyWithoutDefault, is_default: true },
            });
            setEditingPolicy({ ...created, is_default: true, rules: [] });
          } catch (err) {
            // The profile EXISTS; only the promotion failed. The drawer stays
            // on the created profile so the promotion can be saved again.
            toast.error(
              'Profile created, but it could not be made the default',
              `${err instanceof ApiError ? err.message : 'Error'} — save again to retry.`,
            );
            refetchPolicies();
            return;
          }
        }
      } else {
        await apiFetch(`/admin/api/alert-policies/${policyId}`, {
          method: 'PUT',
          body: updateBody,
        });
      }

      profileSaved = true;

      // The rules are a separate association behind a delete-all-then-insert
      // endpoint, so they are sent only when the table really changed them.
      const storedRules = editingPolicy.rules ?? [];
      const rulesPayload = buildAlertRulesPayload(policyRules, storedRules);
      if (alertRulesChanged(rulesPayload, storedRules)) {
        await apiFetch(`/admin/api/alert-policies/${policyId}/rules`, {
          method: 'PUT',
          body: rulesPayload,
        });
      }

      toast.success(wasNew ? 'Notification profile created' : 'Notification profile updated');
      setEditingPolicy(null);
      refetchPolicies();
    } catch (err) {
      const detail = err instanceof ApiError ? err.message : 'Error';
      if (profileSaved) {
        // Only the rules request can fail after this point; the drawer stays
        // open so they can be saved again.
        toast.error('Profile saved, but its rules were not', `${detail} — save again to retry.`);
      } else {
        toast.error('Failed to save profile', detail);
      }
      // An earlier step of the save may have gone through.
      refetchPolicies();
    } finally {
      setSavingPolicy(false);
    }
  };

  const deletePolicy = async (policy: AlertPolicy) => {
    if (deletingPolicy) return;
    setDeletingPolicy(true);
    try {
      await apiFetch(`/admin/api/alert-policies/${policy.id}`, { method: 'DELETE' });
      toast.success(`Deleted "${policy.name}"`);
      setPolicyToDelete(null);
      refetchPolicies();
    } catch (err) {
      toast.error('Delete failed', err instanceof ApiError ? err.message : 'Error');
    } finally {
      setDeletingPolicy(false);
    }
  };

  // =========================================================================
  // SUB-TAB 4: Effective Policy Simulator State
  // =========================================================================
  const [simDeviceId, setSimDeviceId] = useState<string>('');
  // GetEffectiveAlertConfig REQUIRES alert_type and 400s without it.
  const [simAlertType, setSimAlertType] = useState('CPU_HIGH');
  const {
    data: effectiveConfig,
    isLoading: simLoading,
    isError: simError,
  } = useQuery({
    queryKey: ['effective-alert-config', simDeviceId, simAlertType],
    queryFn: () =>
      apiFetch<EffectiveAlertConfig>(
        `/admin/api/alert-config/effective?device_id=${encodeURIComponent(simDeviceId)}&alert_type=${encodeURIComponent(simAlertType)}`,
      ),
    enabled: activeTab === 'effective' && !!simDeviceId,
  });
  const simEffective = effectiveConfig?.effective;
  const simProvenance = effectiveConfig?.provenance;
  const simState = describeEffectiveState(simEffective, simProvenance);
  const simChannels = enabledChannels(simEffective);
  const simZScore = String(simEffective?.mode ?? 'static').toLowerCase() === 'zscore';
  const simThreshold = formatAlertThreshold(simAlertType, simEffective?.threshold);
  const simClear =
    (simEffective?.clear_threshold ?? 0) > 0
      ? formatAlertThreshold(simAlertType, simEffective?.clear_threshold)
      : '';
  const simSeverity = String(simEffective?.severity ?? 'info').toLowerCase();
  const simSeverityTone =
    simSeverity === 'critical'
      ? 'text-sig-crit-text'
      : simSeverity === 'warning'
        ? 'text-sig-warn-text'
        : 'text-text';
  const simThresholdHint = `from ${provenanceLabel(simProvenance?.threshold)}${
    simProvenance?.threshold === 'rule' && simProvenance?.rule_name
      ? ` (${simProvenance.rule_name})`
      : ''
  }`;

  // The Default profile's real id. The server folds the 0-sentinel into it, so
  // an unstamped rule belongs to the Default layer.
  const defaultEventProfileId = eventProfiles.find((p) => p.is_default)?.id ?? 0;

  // The profile filter of the all-rules table.
  const filteredEventRules = useMemo(() => {
    const byChip = eventRules.filter((rule) => ruleMatchesFilter(rule, ruleFilter));
    if (ruleProfileFilter === 'all') return byChip;
    const target = Number(ruleProfileFilter);
    if (target === defaultEventProfileId) {
      return byChip.filter(
        (rule) => !rule.profile_id || rule.profile_id === defaultEventProfileId,
      );
    }
    return byChip.filter((rule) => rule.profile_id === target);
  }, [eventRules, ruleProfileFilter, ruleFilter, defaultEventProfileId]);

  // The tiles count the whole fleet, not the filtered table.
  const ruleStats = useMemo(
    () => ({
      suppress: eventRules.filter((rule) => rule.action === 'suppress').length,
      temporary: eventRules.filter((rule) => !!rule.expires_at).length,
      enabled: eventRules.filter((rule) => rule.enabled).length,
      hits: eventRules.reduce((sum, rule) => sum + (rule.hit_count ?? 0), 0),
    }),
    [eventRules],
  );

  const ruleExpiryBadge = (rule: EventRule) => {
    const expiry = ruleExpiry(rule.expires_at, Date.now());
    if (expiry.kind === 'permanent') return <span className="text-text-faint">—</span>;
    if (expiry.kind === 'expired') {
      return (
        <span className="rounded bg-bg-panel px-1.5 py-0.5 font-mono text-[10px] text-text-faint">
          expired
        </span>
      );
    }
    return (
      <span
        className="rounded bg-sig-warn/15 px-1.5 py-0.5 font-mono text-[10px] text-sig-warn-text"
        title={rule.expires_at ? `Expires ${formatDateTime(rule.expires_at)}` : undefined}
      >
        in {expiry.label}
      </span>
    );
  };

  // --- The scoped overrides table ---
  const sortedOverrides = useMemo(() => sortOverrides(overview?.overrides), [overview]);
  // id → retirement time, so a label can name the day (two retirements of
  // the same name are told apart).
  const retiredDeviceIds = useMemo(
    () => new Map(devices.filter((d) => d.retired_at).map((d) => [d.id, d.retired_at ?? null])),
    [devices],
  );
  // The device or site whose alert-config drawer is open (the place a
  // device/site override is set).
  const [overrideTarget, setOverrideTarget] = useState<{
    scope: 'device' | 'site';
    id: number;
    name: string;
  } | null>(null);

  const overrideTargetName = useCallback(
    (row: AlertOverrideRow) => {
      const name = row.scope_name || `#${row.scope_id}`;
      return row.scope === 'device' && retiredDeviceIds.has(row.scope_id)
        ? `${name}${retiredSuffix(retiredDeviceIds.get(row.scope_id))}`
        : name;
    },
    [retiredDeviceIds],
  );

  // The drill-in for a row: device and site rows open the drawer that sets
  // the override; profile and rule rows go to the tab that owns them.
  const overrideAction = useCallback(
    (row: AlertOverrideRow) => {
      const cls =
        'rounded border border-border bg-bg-panel px-2 py-0.5 text-[10px] font-semibold uppercase text-text-dim hover:text-text disabled:opacity-40';
      if (row.scope === 'device' || row.scope === 'site') {
        const scope = row.scope;
        return (
          <button
            type="button"
            disabled={!canEditPolicies}
            title={canEditPolicies ? undefined : roleRequirement('operator')}
            aria-label={`Edit the alert settings of ${row.scope_name || `#${row.scope_id}`}`}
            onClick={() =>
              setOverrideTarget({
                scope,
                id: row.scope_id,
                name: row.scope_name || `${scope} ${row.scope_id}`,
              })
            }
            className={cls}
          >
            Edit
          </button>
        );
      }
      const target: AlertingTab = row.scope === 'policy' ? 'notification-profiles' : 'event-rules';
      return (
        <button
          type="button"
          aria-label={`Open ${overrideScopeLabel(row.scope)} ${row.scope_name || `#${row.scope_id}`}`}
          onClick={() => setSearchParams({ tab: target }, { replace: true })}
          className={cls}
        >
          Open
        </button>
      );
    },
    [canEditPolicies, setSearchParams],
  );

  const scopeOverrideColumns: ColumnDef<AlertOverrideRow, any>[] = useMemo(
    () => [
      {
        accessorKey: 'scope',
        header: 'Scope',
        cell: ({ row }) => (
          <span className="text-[11px] text-text-faint">
            {overrideScopeLabel(row.original.scope)}
          </span>
        ),
      },
      {
        accessorKey: 'scope_name',
        header: 'Name',
        cell: ({ row }) => (
          <span className="font-semibold text-text">{overrideTargetName(row.original)}</span>
        ),
      },
      {
        id: 'metric',
        header: 'Metric',
        cell: ({ row }) => {
          const metric = overrideMetric(row.original);
          return (
            <span className={metric.disabled ? 'text-sig-crit-text' : 'text-text-dim'}>
              {metric.text}
            </span>
          );
        },
      },
      {
        id: 'value',
        header: 'Value',
        cell: ({ row }) => (
          <span className="font-mono tabular-nums text-accent">{overrideValue(row.original)}</span>
        ),
      },
      {
        id: 'note',
        header: 'Note',
        cell: ({ row }) =>
          overrideShadowed(row.original) ? (
            <span
              className="text-[11px] text-accent-text"
              title="An event rule sets this threshold for the same scope, so the value shown here is not the one in effect."
            >
              overridden by an event rule
            </span>
          ) : null,
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => overrideAction(row.original),
      },
    ],
    [overrideAction, overrideTargetName],
  );

  /*
   * The event rules.
   *
   * The columns close over the admin gate and the row actions, so they live
   * inside the component. The table used to be a raw `<table>` in a
   * horizontal scroller: a phone got a sideways scroll for six columns, and
   * the sort was mouse-only.
   */
  const eventRuleColumns: ColumnDef<any, any>[] = useMemo(
    () => [
      {
        accessorKey: 'priority',
        header: 'Priority',
        cell: ({ row }) => <span className="font-mono">#{row.original.priority}</span>,
      },
      {
        accessorKey: 'name',
        header: 'Rule Name',
        cell: ({ row }) => (
          <span className="font-semibold text-text">
            {row.original.name}
            {(row.original.seed_version ?? 0) > 0 && (
              <span
                className="ml-1.5 rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-accent-text"
                title="Shipped default rule"
              >
                default
              </span>
            )}
          </span>
        ),
      },
      {
        accessorKey: 'source',
        header: 'Source',
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {RULE_SOURCE_LABELS[row.original.source] ?? row.original.source}
          </span>
        ),
      },
      {
        id: 'match',
        header: 'Match',
        cell: ({ row }) => (
          <span
            className="block max-w-64 truncate font-mono text-[11px] text-text-dim"
            title={row.original.match_json || 'Matches every event of its source and scope'}
          >
            {matchSummary(row.original.match_json)}
          </span>
        ),
      },
      {
        accessorKey: 'action',
        header: 'Action',
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase',
              row.original.action === 'suppress' && 'bg-sig-warn/15 text-sig-warn-text',
              row.original.action === 'alert' && 'bg-sig-crit/15 text-sig-crit-text',
              row.original.action === 'customize' && 'bg-accent/15 text-accent-text',
            )}
          >
            {row.original.action}
          </span>
        ),
      },
      {
        accessorKey: 'vendor_scope',
        header: 'Vendor',
        cell: ({ row }) => (
          <span className="font-mono text-text-faint">{row.original.vendor_scope || 'any'}</span>
        ),
      },
      {
        accessorKey: 'severity',
        header: 'Severity',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-dim">
            {row.original.severity || <span className="text-text-faint">default</span>}
          </span>
        ),
      },
      {
        accessorKey: 'expires_at',
        header: 'Expires',
        cell: ({ row }) => ruleExpiryBadge(row.original),
      },
      {
        id: 'profile',
        header: 'Profile',
        cell: ({ row }) => {
          const profile = eventProfiles.find(
            (p) => p.id === (row.original.profile_id || defaultEventProfileId),
          );
          return (
            <span className="font-mono text-[11px] text-text-dim">
              {profile?.name ?? 'Default'}
            </span>
          );
        },
      },
      {
        accessorKey: 'hit_count',
        header: 'Hits',
        cell: ({ row }) => (
          <span
            className="font-mono text-[11px] text-text-dim"
            title={row.original.last_hit_at ? `Last hit ${formatDateTime(row.original.last_hit_at)}` : 'Never hit'}
          >
            {row.original.hit_count ?? 0}
          </span>
        ),
      },
      {
        accessorKey: 'enabled',
        header: 'Status',
        cell: ({ row }) => (
          <button
            type="button"
            disabled={!isAdmin}
            title={isAdmin ? 'Toggle this rule' : roleRequirement('admin')}
            aria-label={`${row.original.enabled ? 'Disable' : 'Enable'} ${row.original.name}`}
            onClick={() => toggleRule(row.original)}
            className={cn(
              'rounded px-2 py-0.5 font-mono text-[10px] font-semibold uppercase',
              row.original.enabled ? 'bg-sig-ok/15 text-sig-ok-text' : 'bg-bg-panel text-text-mute',
            )}
          >
            {row.original.enabled ? 'Enabled' : 'Disabled'}
          </button>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              disabled={!isAdmin}
              onClick={() => openRuleEditor(row.original)}
              aria-label={`Edit ${row.original.name}`}
              className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text disabled:opacity-40"
            >
              <Edit3 className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              disabled={!isAdmin}
              onClick={() => setRuleToDelete(row.original)}
              aria-label={`Delete ${row.original.name}`}
              className="rounded border border-sig-crit/30 bg-sig-crit/10 p-1 text-sig-crit-text disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        ),
      },
    ],
    [isAdmin, eventProfiles, defaultEventProfileId],
  );


  return (
    <div className="space-y-5 pb-20">
      {/* Header & 4 Unified Sub-Tabs */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2">
            <Sliders className="h-5 w-5 text-accent" />
            <h1 className="font-display text-lg sm:text-xl font-bold text-text">
              Unified Alerting, Anomaly Detection & Rules
            </h1>
          </div>
          <p className="text-xs text-text-faint mt-0.5">
            Single source of truth for resource thresholds, sFlow/Deny anomaly detectors, event rule profiles, and notification routing.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Alerting configuration sections"
          className="inline-flex rounded-lg border border-border bg-bg-panel p-1 self-start lg:self-auto overflow-x-auto max-w-full"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'thresholds'}
            onClick={() => setTab('thresholds')}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors',
              activeTab === 'thresholds'
                ? 'bg-bg-card text-accent shadow-xs font-semibold'
                : 'text-text-faint hover:text-text',
            )}
          >
            <Sliders className="h-3.5 w-3.5" />
            <span>Thresholds & Detection</span>
            {dirtyKeys.length > 0 && (
              <span className="rounded-full bg-sig-warn/20 px-1.5 py-0.2 font-mono text-[10px] text-sig-warn-text">
                {dirtyKeys.length}
              </span>
            )}
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'event-rules'}
            onClick={() => setTab('event-rules')}
            // Still selectable: the tab explains what the role is missing.
            title={me && !isAdmin ? roleRequirement('admin') : undefined}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors',
              activeTab === 'event-rules'
                ? 'bg-bg-card text-accent shadow-xs font-semibold'
                : 'text-text-faint hover:text-text',
            )}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            <span>Event Profiles & Rules</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'notification-profiles'}
            onClick={() => setTab('notification-profiles')}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors',
              activeTab === 'notification-profiles'
                ? 'bg-bg-card text-accent shadow-xs font-semibold'
                : 'text-text-faint hover:text-text',
            )}
          >
            <BellRing className="h-3.5 w-3.5" />
            <span>Notification Profiles</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'effective'}
            onClick={() => setTab('effective')}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors',
              activeTab === 'effective'
                ? 'bg-bg-card text-accent shadow-xs font-semibold'
                : 'text-text-faint hover:text-text',
            )}
          >
            <Layers className="h-3.5 w-3.5" />
            <span>Effective Policy Simulator</span>
          </button>
        </div>
      </div>

      {/* ===================================================================
       * SUB-TAB 1: GLOBAL THRESHOLDS & 5-CARD ANOMALY DETECTION
       * =================================================================== */}
      {activeTab === 'thresholds' && (
        <div className="space-y-6">
          {overviewQuery.isError && (
            <LoadError
              what="the alerting thresholds (the fields below are not the stored values)"
              error={overviewQuery.error}
              onRetry={() => void overviewQuery.refetch()}
            />
          )}
          {settingsQuery.isError && (
            <LoadError
              what="the detector settings (the detector fields below are not the stored values)"
              error={settingsQuery.error}
              onRetry={() => void settingsQuery.refetch()}
            />
          )}
          {me && !isAdmin && (
            <p
              data-testid="thresholds-read-only"
              className="rounded-lg border border-border bg-bg-panel/40 px-3 py-2 text-xs text-text-dim"
            >
              Read-only: changing thresholds requires the admin role. The detector settings are
              visible to admins only.
            </p>
          )}
          {/* Part 1: Global Resource, Spike & Archive Thresholds */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {[
              'Device Resource Thresholds',
              'Bandwidth Spike Detector',
              'Server & Collector Health',
              'Raw Archive Health Alerts',
            ].map((groupName) => {
              const items = GLOBAL_THRESHOLD_META.filter((m) => m.group === groupName);
              return (
                <section
                  key={groupName}
                  className="rounded-lg border border-border bg-bg-card p-4 space-y-3"
                >
                  <div className="flex items-center justify-between border-b border-border pb-2">
                    <h2 className="font-display text-xs font-bold uppercase tracking-wider text-accent">
                      {groupName}
                    </h2>
                    {groupName === 'Bandwidth Spike Detector' && (
                      <label className="inline-flex items-center gap-2 text-xs text-text cursor-pointer">
                        <input
                          type="checkbox"
                          disabled={!isAdmin || !overview}
                          title={adminGate.reason}
                          checked={getVal('spike_alert_enabled') === 'true'}
                          onChange={(e) =>
                            setEdits((prev) => ({
                              ...prev,
                              spike_alert_enabled: String(e.target.checked),
                            }))
                          }
                          className="rounded border-border"
                        />
                        <span className="font-medium">Enable Spike Alerts</span>
                      </label>
                    )}
                  </div>

                  {GLOBAL_THRESHOLD_GROUP_NOTE[groupName] && (
                    <p className="text-[11px] text-text-faint">
                      {GLOBAL_THRESHOLD_GROUP_NOTE[groupName]}
                    </p>
                  )}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {items.map((item) => {
                      const val = getVal(item.key);
                      const isEdited = (val ?? '') !== (baseline[item.key] ?? '');
                      return (
                        <div key={item.key} className="space-y-1">
                          <label
                            htmlFor={`g-${item.key}`}
                            className="block text-xs font-medium text-text-dim"
                          >
                            {item.label}
                          </label>
                          <div className="flex items-center gap-1.5">
                            <input
                              id={`g-${item.key}`}
                              type="number"
                              disabled={!isAdmin || !overview}
                              title={adminGate.reason}
                              step={item.step || '1'}
                              min={item.min}
                              max={item.max}
                              placeholder={item.placeholder}
                              aria-describedby={item.hint ? `g-${item.key}-hint` : undefined}
                              value={val}
                              onChange={(e) =>
                                setEdits((prev) => ({ ...prev, [item.key]: e.target.value }))
                              }
                              className={cn(
                                'w-full rounded-md border bg-bg-panel px-2.5 py-1.5 font-mono text-xs text-text focus:border-accent focus:outline-hidden tabular-nums',
                                isEdited ? 'border-accent' : 'border-border',
                              )}
                            />
                            <span className="font-mono text-[11px] text-text-faint shrink-0">
                              {item.unit}
                            </span>
                          </div>
                          {item.hint && (
                            <p
                              id={`g-${item.key}-hint`}
                              className="text-[11px] leading-relaxed text-text-faint"
                            >
                              {item.hint}
                            </p>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </section>
              );
            })}
          </div>

          {/* Part 2: 5-Domain Anomaly Detection Cards (Replaces 2,822px 1-column dump!) */}
          <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
            <div className="border-b border-border bg-bg-panel/50 px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-sm font-bold text-text">
                  Network Flow (sFlow/NetFlow) & Firewall Deny Anomaly Detectors
                </h2>
                <p className="text-xs text-text-faint mt-0.5">
                  Tune the sFlow detection engine. Leave a field blank to use the built-in default
                  (or the <code className="font-mono">DETECT_*</code> env value). Changes apply
                  within ~5 minutes — no restart. A port scan from a known-bad source (threat feed)
                  always escalates to critical.
                </p>
              </div>
              <label className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text-dim cursor-pointer select-none self-start sm:self-auto">
                <input
                  type="checkbox"
                  checked={onlyOverriddenDetectors}
                  onChange={(e) => setOnlyOverriddenDetectors(e.target.checked)}
                  className="rounded border-border"
                />
                <span>Show Overridden Only</span>
              </label>
            </div>

            <div className="p-4 grid grid-cols-1 lg:grid-cols-2 gap-4">
              {(
                [
                  'Port & Host Scans',
                  'DDoS Volumetric & Prefix Protection',
                  'Exfiltration & C2 Beaconing',
                  'Firewall Deny Storms',
                  'Capacity & Sampling Guards',
                ] as const
              ).map((domain) => {
                const knobs = DETECTOR_KNOBS.filter((k) => {
                  if (k.group !== domain) return false;
                  if (onlyOverriddenDetectors && getVal(k.key) === '') return false;
                  return true;
                });
                if (knobs.length === 0) return null;

                return (
                  <div
                    key={domain}
                    className="rounded-lg border border-border bg-bg-panel/30 p-4 space-y-3"
                  >
                    <h3 className="font-display text-xs font-bold uppercase tracking-wider text-accent border-b border-border pb-2">
                      {domain}
                    </h3>

                    <div className="space-y-3">
                      {knobs.map((k) => {
                        const rawVal = getVal(k.key);
                        const isEdited = (rawVal ?? '') !== (baseline[k.key] ?? '');

                        if (k.kind === 'toggle') {
                          // Three-state, as the server stores it: blank keeps the
                          // DETECT_* environment value or the built-in default.
                          return (
                            <div
                              key={k.key}
                              className="flex flex-col gap-2 rounded-md border border-border/70 bg-bg-card p-2.5 sm:flex-row sm:items-start sm:justify-between"
                            >
                              <div>
                                <label
                                  htmlFor={`det-${k.key}`}
                                  className="text-xs font-semibold text-text"
                                >
                                  {k.label}
                                </label>
                                <div className="text-[11px] text-text-faint mt-0.5">{k.hint}</div>
                              </div>
                              <select
                                id={`det-${k.key}`}
                                disabled={!isAdmin || !settingsQuery.data}
                                title={adminGate.reason}
                                value={detectorToggleState(rawVal)}
                                onChange={(e) =>
                                  setEdits((prev) => ({
                                    ...prev,
                                    [k.key]: detectorToggleValue(
                                      e.target.value as DetectorToggleState,
                                    ),
                                  }))
                                }
                                className={cn(
                                  'shrink-0 rounded-md border bg-bg-card px-2 py-1 text-xs text-text focus:border-accent focus:outline-hidden sm:max-w-[16rem]',
                                  isEdited ? 'border-accent' : 'border-border',
                                )}
                              >
                                {detectorToggleOptions(k.defaultVal).map((o) => (
                                  <option key={o.value} value={o.value}>
                                    {o.label}
                                  </option>
                                ))}
                              </select>
                            </div>
                          );
                        }

                        return (
                          <div key={k.key} className="space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <label
                                htmlFor={`det-${k.key}`}
                                className="text-xs font-medium text-text"
                              >
                                {k.label}
                              </label>
                              {k.unit && (
                                <span className="font-mono text-[10px] text-text-mute">
                                  {k.unit}
                                </span>
                              )}
                            </div>
                            <div className="flex items-center gap-1.5">
                              <input
                                id={`det-${k.key}`}
                                type={k.kind === 'text' ? 'text' : 'number'}
                                disabled={!isAdmin || !settingsQuery.data}
                                title={adminGate.reason}
                                step={k.step || '1'}
                                min={k.kind === 'number' ? 0 : undefined}
                                value={rawVal}
                                onChange={(e) =>
                                  setEdits((prev) => ({ ...prev, [k.key]: e.target.value }))
                                }
                                placeholder={`default (${k.defaultVal})`}
                                className={cn(
                                  'flex-1 rounded-md border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text focus:border-accent focus:outline-hidden tabular-nums',
                                  isEdited ? 'border-accent' : 'border-border',
                                )}
                              />
                              {rawVal !== '' && isAdmin && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setEdits((prev) => ({ ...prev, [k.key]: '' }))
                                  }
                                  title="Reset to default"
                                  aria-label={`Reset ${k.label} to default`}
                                  className="rounded p-1.5 text-text-faint hover:bg-bg-card hover:text-text"
                                >
                                  <RotateCcw className="h-3.5 w-3.5" />
                                </button>
                              )}
                            </div>
                            <div className="text-[11px] text-text-faint">{k.hint}</div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {/* Part 3: Active Scoped Overrides Summary */}
          <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
            <div className="border-b border-border bg-bg-panel/50 px-4 py-3">
              <h2 className="font-display text-sm font-bold text-text">
                Active Scoped Overrides{overview ? ` (${sortedOverrides.length})` : ''}
              </h2>
              <p className="text-xs text-text-faint mt-0.5">
                Sites, Devices, Notification Profiles, and Event Profiles that override global defaults.
              </p>
            </div>
            {overviewQuery.isError ? (
              <LoadError
                what="the overrides"
                error={overviewQuery.error}
                onRetry={() => void overviewQuery.refetch()}
              />
            ) : (
              <ResponsiveDataView
                data={sortedOverrides}
                columns={scopeOverrideColumns}
                isLoading={overviewQuery.isLoading}
                emptyTitle="No threshold overrides"
                emptyDescription="Global defaults apply everywhere."
                getRowId={(row, index) => `${row.scope}-${row.scope_id}-${row.alert_type}-${index}`}
                renderMobileCard={(ov) => {
                  const metric = overrideMetric(ov);
                  return (
                    <div className="space-y-1">
                      <div className="text-xs font-semibold text-text">{overrideTargetName(ov)}</div>
                      <div className="text-[11px] text-text-faint">
                        {overrideScopeLabel(ov.scope)}
                      </div>
                      <div
                        className={cn(
                          'text-[11px]',
                          metric.disabled ? 'text-sig-crit-text' : 'text-text-dim',
                        )}
                      >
                        {metric.text}
                      </div>
                      <div className="font-mono text-[11px] text-accent">{overrideValue(ov)}</div>
                      {overrideShadowed(ov) && (
                        <div className="text-[11px] text-accent-text">
                          overridden by an event rule
                        </div>
                      )}
                      <div>{overrideAction(ov)}</div>
                    </div>
                  );
                }}
              />
            )}
          </section>

          <StickySaveBar
            isDirty={dirtyKeys.length > 0}
            dirtyCount={dirtyKeys.length}
            isSaving={savingThresholds}
            onDiscard={() => setEdits({})}
            onSave={handleSaveThresholdsAndDetectors}
            saveLabel="Save Thresholds & Detectors"
          />
        </div>
      )}

      {/* ===================================================================
       * SUB-TAB 2: EVENT PROFILES & CUSTOM EVENT RULES
       * =================================================================== */}
      {activeTab === 'event-rules' && !isAdmin && (
        <div className="rounded-lg border border-border bg-bg-card p-6 text-center text-xs text-text-dim">
          {me
            ? `${roleRequirement('admin')}: event rules and event-rule profiles can silence security alerting (a suppress rule or an Off toggle), so only admins can read or change them.`
            : 'Loading your session…'}
        </div>
      )}

      {activeTab === 'event-rules' && isAdmin && (
        <div className="space-y-6">
          {/* Fleet-wide counts */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {(
              [
                ['Profiles', eventProfilesQuery.isSuccess ? String(eventProfiles.length) : '—'],
                ['Rules', eventRulesQuery.isSuccess ? String(eventRules.length) : '—'],
                ['Suppress rules', eventRulesQuery.isSuccess ? String(ruleStats.suppress) : '—'],
                ['Temporary rules', eventRulesQuery.isSuccess ? String(ruleStats.temporary) : '—'],
              ] as const
            ).map(([label, value]) => (
              <div key={label} className="rounded-lg border border-border bg-bg-card p-3">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-text-faint">
                  {label}
                </div>
                <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-text">
                  {value}
                </div>
              </div>
            ))}
          </div>

          {/* Event Rule Profiles */}
          <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
            <div className="border-b border-border bg-bg-panel/50 px-4 py-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-sm font-bold text-text">
                  Event Rule Profiles (Default → Site → Device Toggle Chain)
                </h2>
                <p className="text-xs text-text-faint mt-0.5">
                  Enable or mute built-in alert types across sites or devices without writing regex rules.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setEffectiveOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-semibold text-text hover:bg-bg-hover"
                >
                  Effective coverage
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setProfileForm({ name: '', description: '' });
                    setProfileFormOpen(true);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90"
                >
                  <Plus className="h-3.5 w-3.5" />
                  New Profile
                </button>
              </div>
            </div>
            {eventProfilesQuery.isError ? (
              <LoadError
                what="the event-rule profiles"
                error={eventProfilesQuery.error}
                onRetry={() => void eventProfilesQuery.refetch()}
              />
            ) : eventProfilesQuery.isLoading ? (
              <p className="p-6 text-center text-xs text-text-dim">Loading profiles…</p>
            ) : eventProfiles.length === 0 ? (
              <p className="p-6 text-center text-xs text-text-faint">No profiles yet.</p>
            ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5 p-4">
              {eventProfiles.map((prof) => (
                <div
                  key={prof.id}
                  className="rounded-lg border border-border bg-bg-panel/30 p-4 flex flex-col justify-between gap-3"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-display text-xs font-bold text-text">{prof.name}</span>
                      {prof.is_default && (
                        <span
                          className="rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-accent-text"
                          title="The root of the chain: every alert type resolves here when nothing above overrides it."
                        >
                          DEFAULT
                        </span>
                      )}
                    </div>
                    {prof.description && (
                      <p className="text-xs text-text-faint mt-1">{prof.description}</p>
                    )}
                  </div>
                  <div className="space-y-2 border-t border-border pt-2.5">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] font-mono text-text-faint">
                      <span>
                        {prof.counts?.toggle_count ?? 0} toggles
                        {(prof.counts?.toggle_off_count ?? 0) > 0
                          ? ` (${prof.counts?.toggle_off_count} off)`
                          : ''}
                      </span>
                      <span>{prof.counts?.rule_count ?? 0} rules</span>
                      {(prof.counts?.temp_rule_count ?? 0) > 0 && (
                        <span>{prof.counts?.temp_rule_count} temporary</span>
                      )}
                    </div>
                    <div className="text-[11px] text-text-faint">
                      {prof.is_default
                        ? 'Applies to everything without a site or device profile'
                        : `Assigned: ${prof.counts?.site_count ?? 0} site(s) · ${prof.counts?.device_count ?? 0} device(s)`}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          setMatrixProfile({
                            id: prof.id,
                            name: prof.name,
                            is_default: prof.is_default,
                          })
                        }
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-accent hover:border-accent"
                      >
                        Matrix
                      </button>
                      <button
                        type="button"
                        onClick={() => setRulesProfile({ id: prof.id, name: prof.name })}
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-accent hover:border-accent"
                      >
                        Rules
                      </button>
                      {/* The Default profile applies everywhere and is never assigned. */}
                      {!prof.is_default && (
                        <button
                          type="button"
                          onClick={() => setAssignmentsProfile({ id: prof.id, name: prof.name })}
                          className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-text-dim hover:text-text"
                        >
                          Assignments
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          setProfileForm({
                            id: prof.id,
                            name: prof.name,
                            description: prof.description ?? '',
                            isDefault: prof.is_default,
                          });
                          setProfileFormOpen(true);
                        }}
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-text-dim hover:text-text"
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setCloneSource(prof);
                          setCloneName(`${prof.name} copy`);
                        }}
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-text-dim hover:text-text"
                      >
                        Clone
                      </button>
                      {!prof.is_default && (
                        <button
                          type="button"
                          onClick={() => setProfileToDelete(prof)}
                          className="rounded border border-sig-crit/30 bg-sig-crit/10 px-2 py-1 text-[10px] font-semibold uppercase text-sig-crit-text"
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
            )}
          </section>

          {/* Custom Event Rules Table + Tester Trigger */}
          <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
            <div className="border-b border-border bg-bg-panel/50 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-sm font-bold text-text">
                  Event Rules{eventRulesQuery.isSuccess ? ` (${eventRules.length})` : ''}
                </h2>
                <p className="text-xs text-text-faint mt-0.5">
                  Vendor-aware suppress and alert rules, evaluated in priority order inside their
                  profile&apos;s layer.
                  {eventRulesQuery.isSuccess
                    ? ` ${ruleStats.enabled} enabled · ${ruleStats.hits} hits in total.`
                    : ''}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  className="h-7 w-auto min-w-32 max-w-56 py-0 px-2 text-[11px]"
                  value={ruleProfileFilter}
                  onChange={(e) => setRuleProfileFilter(e.target.value)}
                  aria-label="Filter rules by profile"
                >
                  <option value="all">All profiles</option>
                  {eventProfiles.map((prof) => (
                    <option key={prof.id} value={String(prof.id)}>
                      {prof.name}
                    </option>
                  ))}
                </Select>
                <button
                  type="button"
                  onClick={() => setTesterOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-semibold text-accent hover:border-accent"
                >
                  <FlaskConical className="h-3.5 w-3.5" />
                  <span>Test Sample Syslog</span>
                </button>
                <button
                  type="button"
                  onClick={() => openRuleEditor(null)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90"
                >
                  <Plus className="h-3.5 w-3.5" />
                  New Rule
                </button>
              </div>
            </div>

            <div
              role="group"
              aria-label="Filter rules"
              className="flex flex-wrap items-center gap-1.5 border-b border-border px-4 py-2"
            >
              {RULE_FILTERS.map(([value, label]) => (
                <button
                  key={value}
                  type="button"
                  aria-pressed={ruleFilter === value}
                  onClick={() => setRuleFilter(value)}
                  className={cn(
                    'rounded-full border px-2.5 py-0.5 text-[11px] font-medium',
                    ruleFilter === value
                      ? 'border-accent bg-accent/15 text-accent-text'
                      : 'border-border bg-bg-panel text-text-dim hover:text-text',
                  )}
                >
                  {label}
                </button>
              ))}
            </div>

            {eventRulesQuery.isError ? (
              <LoadError
                what="the event rules"
                error={eventRulesQuery.error}
                onRetry={() => void eventRulesQuery.refetch()}
              />
            ) : eventRulesQuery.isLoading ? (
              <p className="p-6 text-center text-xs text-text-dim">Loading rules…</p>
            ) : eventRules.length === 0 ? (
              <div className="p-6 text-center text-xs text-text-faint">
                No event rules configured.
              </div>
            ) : filteredEventRules.length === 0 ? (
              <div className="p-6 text-center text-xs text-text-faint">
                No rules match this filter.
              </div>
            ) : (
              <ResponsiveDataView
                data={filteredEventRules}
                columns={eventRuleColumns}
                getRowId={(row) => String(row.id)}
                renderMobileCard={(r) => (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-text">
                        {r.name}
                        {(r.seed_version ?? 0) > 0 && (
                          <span className="ml-1.5 rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[10px] text-accent-text">
                            default
                          </span>
                        )}
                      </span>
                      <span
                        className={cn(
                          'rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase',
                          r.action === 'suppress' && 'bg-sig-warn/15 text-sig-warn-text',
                          r.action === 'alert' && 'bg-sig-crit/15 text-sig-crit-text',
                          r.action === 'customize' && 'bg-accent/15 text-accent-text',
                        )}
                      >
                        {r.action}
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-text-faint">
                      #{r.priority} · {RULE_SOURCE_LABELS[r.source] ?? r.source} ·{' '}
                      {r.vendor_scope || 'any'} ·{' '}
                      {eventProfiles.find(
                        (p) => p.id === (r.profile_id || defaultEventProfileId),
                      )?.name ?? 'Default'}{' '}
                      · {r.hit_count ?? 0} hits
                    </div>
                    <div className="truncate font-mono text-[11px] text-text-dim">
                      {matchSummary(r.match_json)}
                    </div>
                    <div className="flex items-center gap-2 text-[11px] text-text-dim">
                      <span>severity {r.severity || 'default'}</span>
                      {r.expires_at ? ruleExpiryBadge(r) : null}
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        aria-label={`${r.enabled ? 'Disable' : 'Enable'} ${r.name}`}
                        onClick={() => toggleRule(r)}
                        className={cn(
                          'rounded px-2 py-0.5 font-mono text-[10px] font-semibold uppercase',
                          r.enabled ? 'bg-sig-ok/15 text-sig-ok-text' : 'bg-bg-panel text-text-mute',
                        )}
                      >
                        {r.enabled ? 'Enabled' : 'Disabled'}
                      </button>
                      <button
                        type="button"
                        onClick={() => openRuleEditor(r)}
                        aria-label={`Edit ${r.name}`}
                        className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text"
                      >
                        <Edit3 className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setRuleToDelete(r)}
                        aria-label={`Delete ${r.name}`}
                        className="rounded border border-sig-crit/30 bg-sig-crit/10 p-1 text-sig-crit-text"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                )}
              />
            )}
          </section>

          {/* Slide-Over Syslog Rule Tester */}
          <SlideOverDrawer
            open={testerOpen}
            onOpenChange={setTesterOpen}
            title="Event Rule Match Tester"
            subtitle="Test a match expression against the most recent syslog messages and see the sample matches."
            size="lg"
            footer={
              <>
                <Button  variant="secondary"
                  type="button"
                  onClick={() => setTesterOpen(false)}
                  
                >
                  Close
                </Button>
                <button
                  type="button"
                  onClick={handleRunRuleTest}
                  className="rounded-md bg-accent px-3.5 py-1.5 text-xs font-semibold text-on-accent hover:bg-accent-hover"
                >
                  Test Match Expression
                </button>
              </>
            }
          >
            <div className="space-y-4">
              <div>
                <label
                  htmlFor="rule-test-input"
                  className="block text-xs font-medium text-text-dim mb-1"
                >
                  Match Expression (JSON)
                </label>
                <textarea
                  id="rule-test-input"
                  rows={5}
                  value={testMatchJson}
                  onChange={(e) => setTestMatchJson(e.target.value)}
                  placeholder='{"op":"contains","field":"srcip","value":"198.51.100."}'
                  className="w-full rounded-md border border-border bg-bg-panel p-2.5 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
                />
                <p className="mt-1 text-[11px] text-text-faint">
                  Operators: and, or, eq, neq, contains, not_contains, in, regex, gt, lt, exists
                  over the message&apos;s own fields (FortiGate: srcip, dstip, action, user) or the
                  canonical ones every vendor fills (event.src_ip, event.dst_ip, event.action).
                </p>
              </div>

              <RuleTestResultPanel result={testResultJson} />
            </div>
          </SlideOverDrawer>
        </div>
      )}

      {/* ===================================================================
       * SUB-TAB 3: NOTIFICATION PROFILES (Replaces 2,746px Modal with Drawer!)
       * =================================================================== */}
      {activeTab === 'notification-profiles' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-display text-sm font-bold text-text">
                Notification Profiles ({policies.length})
              </h2>
              <p className="text-xs text-text-faint">
                Define delivery channels, cooldowns, and alert-type routing without scrolling a 2,700px modal.
              </p>
            </div>
            <button
              type="button"
              {...operatorGate.props}
              onClick={() => openPolicyDrawer()}
              data-testid="new-notification-profile-btn"
              className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:bg-accent-hover disabled:opacity-40"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>New Profile</span>
            </button>
          </div>

          {policies.length === 0 && (
            <div className="rounded-lg border border-border bg-bg-card p-6 text-center text-xs text-text-faint">
              No notification profiles configured.
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {policies.map((pol) => {
              const activeChannels = [
                pol.notify_email && 'Email',
                pol.notify_slack && 'Slack',
                pol.notify_discord && 'Discord',
                pol.notify_teams && 'Teams',
                pol.notify_webhook && 'Webhook',
                pol.notify_pagerduty && 'PagerDuty',
                pol.notify_opsgenie && 'Opsgenie',
              ].filter(Boolean);
              const escalation = pol.escalation_enabled
                ? `${pol.escalation_minutes ?? 30}m (${pol.escalation_repeat ?? 3}x)`
                : 'Disabled';

              return (
                <div
                  key={pol.id}
                  className="rounded-lg border border-border bg-bg-card p-4 flex flex-col justify-between gap-4"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-display text-sm font-bold text-text">{pol.name}</span>
                      {pol.is_default && (
                        <span className="rounded bg-sig-ok/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sig-ok-text">
                          DEFAULT
                        </span>
                      )}
                    </div>
                    {pol.description && (
                      <p className="text-xs text-text-faint mt-1">{pol.description}</p>
                    )}

                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {activeChannels.length > 0 ? (
                        activeChannels.map((ch) => (
                          <span
                            key={String(ch)}
                            className="rounded border border-border bg-bg-panel px-2 py-0.5 font-mono text-[10px] text-text-dim"
                          >
                            {ch}
                          </span>
                        ))
                      ) : (
                        <span className="text-[11px] text-text-mute">No channels enabled</span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center justify-between border-t border-border pt-3">
                    <div className="font-mono text-[11px] text-text-faint">
                      <div>Cooldown: {pol.cooldown_minutes ?? 5}m</div>
                      <div>Rules: {pol.rules?.length ?? 0}</div>
                      <div>Escalate: {escalation}</div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={!canEditPolicies}
                        onClick={() => openPolicyDrawer(pol)}
                        data-testid={`edit-policy-${pol.id}`}
                        title={canEditPolicies ? undefined : roleRequirement('operator')}
                        className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1 text-xs font-medium text-text hover:border-accent disabled:opacity-40"
                      >
                        <Edit3 className="h-3 w-3 text-accent" />
                        Edit in Drawer
                      </button>
                      <button
                        type="button"
                        disabled={!canEditPolicies}
                        onClick={async () => {
                          try {
                            await apiFetch(`/admin/api/alert-policies/${pol.id}/clone`, {
                              method: 'POST',
                            });
                            toast.success(`Cloned "${pol.name}"`);
                            refetchPolicies();
                          } catch (err) {
                            toast.error(
                              'Clone failed',
                              err instanceof ApiError ? err.message : 'Error',
                            );
                          }
                        }}
                        title={canEditPolicies ? 'Clone profile' : roleRequirement('operator')}
                        aria-label={`Clone ${pol.name}`}
                        className="rounded border border-border bg-bg-panel p-1 text-text-faint hover:text-text disabled:opacity-40"
                      >
                        <Copy className="h-3.5 w-3.5" />
                      </button>
                      {!pol.is_default && (
                        <button
                          type="button"
                          disabled={!canEditPolicies}
                          onClick={() => setPolicyToDelete(pol)}
                          title={canEditPolicies ? 'Delete profile' : roleRequirement('operator')}
                          aria-label={`Delete ${pol.name}`}
                          className="rounded border border-border bg-bg-panel p-1 text-text-faint hover:text-sig-crit-text disabled:opacity-40"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Tabbed Slide-Over Drawer for Notification Profile (Pinned Header & Sticky Footer!) */}
          <SlideOverDrawer
            open={!!editingPolicy}
            onOpenChange={(open) => !open && setEditingPolicy(null)}
            title={
              editingPolicy?.id ? `Edit Profile: ${editingPolicy.name}` : 'New Notification Profile'
            }
            subtitle="Configure delivery channels, cooldown window, and alert routing with a permanently pinned save bar."
            size="xl"
            tabs={[
              { id: 'general', label: '1. General' },
              { id: 'channels', label: '2. Delivery Channels' },
              { id: 'escalation', label: '3. Escalation' },
              {
                id: 'rules',
                label: '4. Alert-Type Rules',
                badge: editingPolicy?.rules?.length || 0,
              },
            ]}
            activeTab={policyDrawerTab}
            onTabChange={(id) => setPolicyDrawerTab(id as any)}
            footer={
              <>
                <button
                  type="button"
                  onClick={() => setEditingPolicy(null)}
                  className="rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs font-medium text-text-dim hover:text-text"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleSavePolicy}
                  disabled={savingPolicy || !canEditPolicies}
                  title={operatorGate.reason}
                  data-testid="save-policy-drawer-btn"
                  className="inline-flex items-center gap-1.5 rounded-md bg-accent px-4 py-1.5 text-xs font-semibold text-on-accent hover:bg-accent-hover disabled:opacity-50"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>{savingPolicy ? 'Saving...' : 'Save Profile'}</span>
                </button>
              </>
            }
          >
            {policyDrawerTab === 'general' && (
              <div className="space-y-4">
                <div>
                  <label
                    htmlFor="pol-name"
                    className="block text-xs font-medium text-text-dim mb-1"
                  >
                    Profile Name
                  </label>
                  <Input
                    id="pol-name"
                    type="text"
                    value={policyDraft.name}
                    onChange={(e) => setDraft('name', e.target.value)}
                    placeholder="e.g. 24x7 NOC Critical Pager"
                   
                  />
                </div>
                <div>
                  <label
                    htmlFor="pol-desc"
                    className="block text-xs font-medium text-text-dim mb-1"
                  >
                    Description
                  </label>
                  <Input
                    id="pol-desc"
                    type="text"
                    value={policyDraft.description}
                    onChange={(e) => setDraft('description', e.target.value)}
                    placeholder="Optional notes on which sites/devices use this profile"
                   
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="pol-default"
                      className="block text-xs font-medium text-text-dim mb-1"
                    >
                      Default Policy
                    </label>
                    <Select
                      id="pol-default"
                      value={policyDraft.isDefault ? 'true' : 'false'}
                      onChange={(e) => setDraft('isDefault', e.target.value === 'true')}
                      aria-label="Default policy"
                      disabled={!!editingPolicy?.is_default}
                    >
                      <option value="false">No</option>
                      <option value="true">Yes</option>
                    </Select>
                    <p className="mt-1 text-[11px] text-text-faint">
                      {editingPolicy?.is_default
                        ? 'This is the default profile. To change the default, open another profile and make it the default — there must always be one.'
                        : 'Only one profile can be the default — saving this one as the default clears the flag on the others. The default is used when no device or site override exists.'}
                    </p>
                  </div>
                  <div>
                    <label
                      htmlFor="pol-cooldown"
                      className="block text-xs font-medium text-text-dim mb-1"
                    >
                      Repeat Notification Cooldown (Minutes)
                    </label>
                    <input
                      id="pol-cooldown"
                      type="number"
                      min={1}
                      max={1440}
                      value={policyDraft.cooldown}
                      onChange={(e) => setDraft('cooldown', e.target.value)}
                      className="w-40 rounded-md border border-border bg-bg-panel px-3 py-2 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
                    />
                    <p className="mt-1 text-[11px] text-text-faint">
                      How long the same alert stays quiet before it notifies again.
                    </p>
                  </div>
                </div>
              </div>
            )}

            {policyDrawerTab === 'channels' && (
              <div className="space-y-3">
                {[
                  {
                    id: 'email',
                    label: 'SMTP Email Notifications',
                    state: policyDraft.email,
                    set: (v: boolean) => setDraft('email', v),
                  },
                  {
                    id: 'slack',
                    label: 'Slack Incoming Webhook',
                    state: policyDraft.slack,
                    set: (v: boolean) => setDraft('slack', v),
                  },
                  {
                    id: 'discord',
                    label: 'Discord Webhook',
                    state: policyDraft.discord,
                    set: (v: boolean) => setDraft('discord', v),
                  },
                  {
                    id: 'teams',
                    label: 'Microsoft Teams Webhook',
                    state: policyDraft.teams,
                    set: (v: boolean) => setDraft('teams', v),
                  },
                  {
                    id: 'webhook',
                    label: 'Generic JSON Webhook (HMAC-SHA256)',
                    state: policyDraft.webhook,
                    set: (v: boolean) => setDraft('webhook', v),
                  },
                  {
                    id: 'pagerduty',
                    label: 'PagerDuty Events API v2',
                    state: policyDraft.pagerduty,
                    set: (v: boolean) => setDraft('pagerduty', v),
                  },
                  {
                    id: 'opsgenie',
                    label: 'Opsgenie Events API',
                    state: policyDraft.opsgenie ?? false,
                    set: (v: boolean) => setDraft('opsgenie', v),
                  },
                ].map((ch) => (
                  <label
                    key={ch.id}
                    className="flex items-center justify-between rounded-md border border-border bg-bg-panel/50 p-3 cursor-pointer"
                  >
                    <span className="text-xs font-medium text-text">{ch.label}</span>
                    <input
                      type="checkbox"
                      checked={ch.state}
                      onChange={(e) => ch.set(e.target.checked)}
                      className="h-4 w-4 rounded border-border"
                    />
                  </label>
                ))}

                {policyDraft.email && (
                  <div className="pt-2">
                    <label
                      htmlFor="pol-recipients"
                      className="block text-xs font-medium text-text-dim mb-1"
                    >
                      Override Email Recipients (comma-separated, blank = global SMTP To)
                    </label>
                    <Input mono
                      id="pol-recipients"
                      type="text"
                      value={policyDraft.recipients}
                      onChange={(e) => setDraft('recipients', e.target.value)}
                      placeholder="noc@example.com, oncall@example.com"
                     
                    />
                  </div>
                )}

                <div className="space-y-3 pt-2">
                  <p className="text-[11px] text-text-faint">
                    Per-policy webhook URL overrides. A stored URL comes back masked as
                    &ldquo;********&rdquo; — leave it unchanged to keep the stored URL, or clear
                    the field to remove the override. The global URL is used when a field is
                    blank.
                  </p>
                  {(
                    [
                      {
                        id: 'pol-slack-url',
                        label: 'Slack Webhook URL (override)',
                        value: policyDraft.slackUrl ?? '',
                        set: (v: string) => setDraft('slackUrl', v),
                      },
                      {
                        id: 'pol-discord-url',
                        label: 'Discord Webhook URL (override)',
                        value: policyDraft.discordUrl ?? '',
                        set: (v: string) => setDraft('discordUrl', v),
                      },
                      {
                        id: 'pol-webhook-url',
                        label: 'Generic Webhook URL (override)',
                        value: policyDraft.webhookUrl ?? '',
                        set: (v: string) => setDraft('webhookUrl', v),
                      },
                    ] as const
                  ).map((field) => (
                    <div key={field.id}>
                      <label
                        htmlFor={field.id}
                        className="block text-xs font-medium text-text-dim mb-1"
                      >
                        {field.label}
                      </label>
                      <Input mono
                        id={field.id}
                        type="text"
                        value={field.value}
                        onChange={(e) => field.set(e.target.value)}
                        placeholder="https://hooks.slack.com/services/..."
                       
                      />
                    </div>
                  ))}
                </div>
              </div>
            )}

            {policyDrawerTab === 'escalation' && (
              <div className="space-y-4">
                <label className="flex items-center gap-2 text-xs text-text">
                  <input
                    type="checkbox"
                    checked={policyDraft.escalationEnabled ?? false}
                    onChange={(e) => setDraft('escalationEnabled', e.target.checked)}
                    className="h-4 w-4 rounded border-border"
                  />
                  <span className="font-medium">Enable Escalation</span>
                </label>
                <p className="text-[11px] text-text-faint">
                  Automatically escalate an alert that is not acknowledged within the escalation
                  time.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="pol-escalation-minutes"
                      className="block text-xs font-medium text-text-dim mb-1"
                    >
                      Escalate After (Minutes)
                    </label>
                    <input
                      id="pol-escalation-minutes"
                      type="number"
                      min={1}
                      max={1440}
                      value={policyDraft.escalationMinutes ?? '30'}
                      onChange={(e) => setDraft('escalationMinutes', e.target.value)}
                      className="w-40 rounded-md border border-border bg-bg-panel px-3 py-2 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="pol-escalation-repeat"
                      className="block text-xs font-medium text-text-dim mb-1"
                    >
                      Max Escalation Repeats
                    </label>
                    <input
                      id="pol-escalation-repeat"
                      type="number"
                      min={1}
                      max={10}
                      value={policyDraft.escalationRepeat ?? '3'}
                      onChange={(e) => setDraft('escalationRepeat', e.target.value)}
                      className="w-40 rounded-md border border-border bg-bg-panel px-3 py-2 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
                    />
                  </div>
                </div>

                <div className="border-t border-border pt-4">
                  <h3 className="mb-2 font-display text-xs font-bold uppercase tracking-wider text-accent">
                    Escalation Steps (advanced)
                  </h3>
                  <EscalationStepsEditor
                    steps={policySteps}
                    onChange={setPolicySteps}
                  />
                </div>
              </div>
            )}

            {policyDrawerTab === 'rules' &&
              (alertTypesLoading ? (
                <p className="rounded-md border border-border bg-bg-panel/40 p-4 text-xs text-text-faint">
                  Loading the alert-type registry…
                </p>
              ) : (
                <div className="space-y-3">
                  {registryFailed && (
                    <div
                      role="alert"
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-sig-warn/40 bg-sig-warn/10 p-3 text-xs text-sig-warn-text"
                    >
                      <span>
                        The alert-type list did not load
                        {alertTypesQuery.error instanceof ApiError
                          ? ` (${alertTypesQuery.error.message})`
                          : ''}
                        , so only the types that already have a rule in this profile are shown.
                        They can be edited and saved; retry to add a rule for another type.
                      </span>
                      <button
                        type="button"
                        onClick={() => void alertTypesQuery.refetch()}
                        className="rounded border border-sig-warn/40 px-2 py-0.5 font-semibold"
                      >
                        Retry
                      </button>
                    </div>
                  )}
                  {registryFailed && policyRuleTypes.length === 0 ? (
                    <p className="rounded-md border border-border bg-bg-panel/40 p-4 text-xs text-text-faint">
                      This profile has no per-type rules. Every alert type uses the profile&rsquo;s
                      channels and cooldown.
                    </p>
                  ) : (
                    <PolicyRulesEditor
                      types={policyRuleTypes}
                      storedRules={editingPolicy?.rules ?? []}
                      rows={policyRules}
                      onChange={setPolicyRules}
                    />
                  )}
                </div>
              ))}
          </SlideOverDrawer>
        </div>
      )}

      {/* ===================================================================
       * SUB-TAB 4: EFFECTIVE POLICY SIMULATOR
       * =================================================================== */}
      {activeTab === 'effective' && (
        <section className="rounded-lg border border-border bg-bg-card p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-border pb-3">
            <div>
              <h2 className="font-display text-sm font-bold text-text">
                Effective Alert Policy Simulator (Global → Policy → Site → Device)
              </h2>
              <p className="text-xs text-text-faint mt-0.5">
                Select any monitored firewall to inspect the thresholds, firing model and notification channels that apply at runtime.
              </p>
            </div>
            <Select  className="rounded-md px-3 py-1.5"
              value={simDeviceId}
              onChange={(e) => setSimDeviceId(e.target.value)}
              aria-label="Select device to simulate effective policy"
              
            >
              <option value="">-- Select a Firewall Device --</option>
              {devices.map((d) => (
                <option key={d.id} value={String(d.id)}>
                  {d.name} (#{d.id})
                </option>
              ))}
            </Select>
            <Select  className="rounded-md px-3 py-1.5"
              value={simAlertType}
              onChange={(e) => setSimAlertType(e.target.value)}
              aria-label="Alert type to simulate"
              
            >
              <option value="CPU_HIGH">CPU high</option>
              <option value="MEMORY_HIGH">Memory high</option>
              <option value="DISK_HIGH">Disk high</option>
              <option value="SESSIONS_HIGH">Sessions high</option>
            </Select>
          </div>

          {!simDeviceId ? (
            <div className="p-6 text-center text-xs text-text-faint">
              Choose a firewall above to compute its resolved alert policy.
            </div>
          ) : simLoading ? (
            <p className="p-6 text-center text-xs text-text-dim">Resolving the effective policy…</p>
          ) : simError ? (
            <p className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text">
              Could not resolve this policy. The alert engine may still be starting; try again in a
              moment.
            </p>
          ) : (
            <div className="space-y-4">
              <div
                className={cn(
                  'rounded-lg border px-3 py-2 text-xs',
                  simState.tone === 'ok'
                    ? 'border-sig-ok/40 bg-sig-ok/10 text-sig-ok-text'
                    : simState.tone === 'warn'
                      ? 'border-sig-warn/40 bg-sig-warn/10 text-sig-warn-text'
                      : 'border-sig-crit/40 bg-sig-crit/10 text-sig-crit-text',
                )}
              >
                <span className="font-semibold">{simState.label}.</span>{' '}
                <span className="text-text-dim">{simState.detail}</span>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
                <PolicySimCell
                  label="Firing threshold"
                  value={simZScore ? `≥ ${simThreshold}` : simThreshold}
                  hint={
                    simZScore
                      ? `baseline + ${simEffective?.zscore_k ?? '?'}·σ; ${simThreshold} is the floor`
                      : simThresholdHint
                  }
                  tone={simZScore ? 'text-accent' : 'text-text'}
                />
                <PolicySimCell
                  label="Recovery"
                  value={simClear || 'At threshold'}
                  hint={
                    simClear
                      ? `Clears below ${simClear} (hysteresis)`
                      : 'No separate clear threshold set'
                  }
                />
                <PolicySimCell
                  label="Cooldown"
                  value={`${simEffective?.cooldown_minutes ?? 0} min`}
                  hint={`from ${provenanceLabel(simProvenance?.cooldown)}`}
                />
                <PolicySimCell
                  label="Severity"
                  value={<span className="uppercase">{simSeverity}</span>}
                  hint={
                    simEffective?.rule_matched
                      ? 'set by the matching event rule'
                      : 'resolved from the policy chain'
                  }
                  tone={simSeverityTone}
                />
                <PolicySimCell
                  label="Notification policy"
                  value={
                    simEffective?.policy_id ? `Policy #${simEffective.policy_id}` : 'Default chain'
                  }
                  hint="no webhook URLs or recipients are shown here"
                />
                <PolicySimCell
                  label="Storm digest"
                  value={
                    (simEffective?.storm_sources ?? 0) > 0
                      ? `${simEffective?.storm_sources} distinct sources`
                      : 'Off'
                  }
                  hint="cross-source digest threshold"
                />
                <PolicySimCell
                  label="Escalation"
                  value={
                    simEffective?.escalation_enabled
                      ? `after ${simEffective.escalation_minutes ?? 0} min`
                      : 'Not enabled'
                  }
                  hint={
                    simEffective?.escalation_enabled
                      ? `repeats every ${simEffective.escalation_repeat ?? 0} min`
                      : 'no repeat escalation'
                  }
                />
                <PolicySimCell
                  label="Enabled"
                  value={simEffective?.alert_enabled === false ? 'Off' : 'On'}
                  hint={simEffective?.in_maintenance ? 'maintenance window active' : 'scope switch'}
                  tone={
                    simEffective?.alert_enabled === false ? 'text-sig-crit-text' : 'text-sig-ok-text'
                  }
                />
              </div>

              <div className="rounded-lg border border-border bg-bg-card p-3">
                <div className="text-[10px] font-semibold uppercase tracking-wider text-text-faint">
                  Notification channels
                </div>
                {simChannels.length > 0 ? (
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {simChannels.map((channel) => (
                      <span
                        key={channel}
                        className="rounded bg-accent/15 px-2 py-0.5 text-[10px] font-semibold text-accent-text"
                      >
                        {channel}
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="mt-1 text-xs text-text-faint">
                    No channels enabled — the alert is recorded but not delivered.
                  </p>
                )}
              </div>

              <details className="rounded-lg border border-border bg-bg-card p-3">
                <summary className="cursor-pointer text-xs font-semibold text-text">
                  Raw response
                </summary>
                <pre className="mt-2 max-h-72 overflow-auto rounded border border-border bg-bg-panel p-2 font-mono text-[10px] text-text-dim">
                  {JSON.stringify(effectiveConfig ?? {}, null, 2)}
                </pre>
              </details>
            </div>
          )}
        </section>
      )}

      <SlideOverDrawer
        open={profileFormOpen}
        onOpenChange={setProfileFormOpen}
        title={profileForm.id ? `Edit profile: ${profileForm.name}` : 'New event-rule profile'}
        subtitle="Profiles layer rules and toggles (Default → Site → Device)."
        size="md"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => setProfileFormOpen(false)}
              
            >
              Cancel
            </Button>
            <Button
              type="button"
              disabled={!profileForm.name.trim() || profileBusy || !isAdmin}
              title={adminGate.reason}
              onClick={saveProfile}
            >
              {profileForm.id ? 'Save profile' : 'Create profile'}
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Name</span>
            <input
              type="text"
              value={profileForm.name}
              disabled={profileForm.isDefault}
              onChange={(e) => setProfileForm((f) => ({ ...f, name: e.target.value }))}
              maxLength={200}
              className="w-full rounded-md border border-border bg-bg-panel px-3 py-2 text-xs text-text disabled:opacity-60"
            />
            {profileForm.isDefault && (
              <span className="mt-1 block text-[11px] text-text-faint">
                The Default profile is the chain anchor and cannot be renamed; its description and
                matrix can still be edited.
              </span>
            )}
          </label>
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Description</span>
            <Textarea className="p-2.5"
              rows={3}
              value={profileForm.description}
              onChange={(e) => setProfileForm((f) => ({ ...f, description: e.target.value }))}
              maxLength={1000}
             
            />
          </label>
        </div>
      </SlideOverDrawer>

      <SlideOverDrawer
        open={!!cloneSource}
        onOpenChange={(open) => {
          if (!open) setCloneSource(null);
        }}
        title={`Clone profile: ${cloneSource?.name ?? ''}`}
        subtitle="Copies the profile's toggle matrix and its rules."
        size="md"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => setCloneSource(null)}
              
            >
              Cancel
            </Button>
            <Button
              type="button"
              disabled={!cloneName.trim() || profileBusy || !isAdmin}
              title={adminGate.reason}
              onClick={cloneProfile}
            >
              Clone profile
            </Button>
          </div>
        }
      >
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-text-dim">New profile name</span>
          <Input
            type="text"
            value={cloneName}
            onChange={(e) => setCloneName(e.target.value)}
            maxLength={200}
           
          />
        </label>
      </SlideOverDrawer>

      {overrideTarget && (
        <AlertConfigDrawer
          open
          onOpenChange={(open) => {
            if (!open) {
              setOverrideTarget(null);
              void queryClient.invalidateQueries({ queryKey: ['alert-config-overview'] });
            }
          }}
          scope={overrideTarget.scope}
          id={overrideTarget.id}
          name={overrideTarget.name}
          // The Event Profile is assigned through an admin-only endpoint.
          canAssignEventProfile={isAdmin}
        />
      )}

      <ProfileMatrixDrawer
        open={!!matrixProfile}
        onOpenChange={(open) => {
          if (!open) setMatrixProfile(null);
        }}
        profile={matrixProfile}
        types={alertTypes}
        typesError={alertTypesQuery.isError ? alertTypesQuery.error : null}
        onRetryTypes={() => void alertTypesQuery.refetch()}
        onSaved={refreshProfiles}
        onOpenRule={(alertType) =>
          matrixProfile && void openRuleForType(alertType, matrixProfile.id)
        }
      />

      <EffectiveCoverageDrawer
        open={effectiveOpen}
        onOpenChange={setEffectiveOpen}
        onOpenProfile={(profileId) => {
          const target = eventProfiles.find((p) => p.id === profileId);
          if (!target) return;
          setEffectiveOpen(false);
          setMatrixProfile({ id: target.id, name: target.name, is_default: target.is_default });
        }}
      />

      <ProfileAssignmentsDrawer
        open={!!assignmentsProfile}
        onOpenChange={(open) => {
          if (!open) setAssignmentsProfile(null);
        }}
        profile={assignmentsProfile}
        onSaved={refreshProfiles}
      />

      <ConfirmDialog
        open={!!profileToDelete}
        onOpenChange={(open) => {
          if (!open) setProfileToDelete(null);
        }}
        title={`Delete profile ${profileToDelete?.name ?? ''}?`}
        description="Devices and sites assigned to this profile fall back to their next layer, and its toggles are removed. Its rules are NOT deleted: they move to the Default profile, where they apply to every device the rule's own scope allows."
        confirmLabel="Delete profile"
        destructive
        pending={profileBusy}
        onConfirm={() => profileToDelete && void deleteProfile(profileToDelete)}
      />

      <ProfileRulesDrawer
        open={!!rulesProfile}
        onOpenChange={(open) => {
          if (!open) setRulesProfile(null);
        }}
        profile={rulesProfile}
        onAddRule={(profileId) => openRuleEditor(null, { profileId })}
        onEditRule={(rule) => openRuleEditor(rule)}
      />

      <EventRuleDrawer
        open={ruleDrawerOpen}
        onOpenChange={(open) => {
          setRuleDrawerOpen(open);
          if (!open) {
            setRulePresetProfileId(null);
            setRuleSeed(null);
            setRuleNotices([]);
          }
        }}
        rule={editingRule}
        presetProfileId={rulePresetProfileId}
        seed={ruleSeed}
        notices={ruleNotices}
        alertTypes={alertTypes}
        profiles={eventProfiles}
        devices={devices}
        sites={sites}
        policies={policies}
        onSaved={() => {
          // By prefix: the per-profile Rules drawer keeps its own
          // ['event-rules', id] list, and the profile cards show a rule count.
          void queryClient.invalidateQueries({ queryKey: ['event-rules'] });
          void queryClient.invalidateQueries({ queryKey: ['event-rule-profiles'] });
          setEditingRule(null);
        }}
      />

      <ConfirmDialog
        open={!!policyToDelete}
        onOpenChange={(open) => {
          if (!open) setPolicyToDelete(null);
        }}
        title={`Delete notification profile "${policyToDelete?.name ?? ''}"?`}
        description="The profile and its per-alert-type rules are removed permanently. Devices and sites that fall back to it lose its channels, escalation and rules."
        confirmLabel="Delete profile"
        destructive
        pending={deletingPolicy}
        onConfirm={() => policyToDelete && void deletePolicy(policyToDelete)}
      />

      <ConfirmDialog
        open={!!ruleToDelete}
        onOpenChange={(open) => {
          if (!open) setRuleToDelete(null);
        }}
        title={`Delete rule ${ruleToDelete?.name ?? ''}?`}
        description={
          (ruleToDelete?.seed_version ?? 0) > 0
            ? 'This is a shipped default rule and it will NOT be re-created on its own. Deleting it permanently removes this default; a fresh copy can be made from the toggle matrix (the Rule button of its alert type).'
            : 'The rule stops matching immediately and is removed permanently.'
        }
        confirmLabel="Delete rule"
        destructive
        onConfirm={() => ruleToDelete && void deleteRule(ruleToDelete)}
      />

      <ConfirmDialog
        open={!!ruleToDisable}
        onOpenChange={(open) => {
          if (!open) setRuleToDisable(null);
        }}
        title={`Disable shipped rule ${ruleToDisable?.name ?? ''}?`}
        description="This is a shipped default rule. Disabling it may stop baseline alerting for the events it covers."
        confirmLabel="Disable rule"
        destructive
        onConfirm={() => {
          if (!ruleToDisable) return;
          void setRuleEnabled(ruleToDisable, false);
          setRuleToDisable(null);
        }}
      />
    </div>
  );
}
