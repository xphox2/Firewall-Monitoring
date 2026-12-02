import { useEffect, useMemo, useState, type ReactNode } from 'react';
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
import { apiFetch, ApiError, type MeResponse } from '@/lib/api';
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
  overrides: Array<{
    scope: string;
    scope_id: number;
    scope_name: string;
    alert_type: string;
    kind?: string;
    value?: any;
    shadowed_by_rule?: boolean;
  }>;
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
}> = [
  { key: 'cpu_threshold', label: 'Firewall CPU High', unit: '%', category: 'alerts', group: 'Device Resource Thresholds' },
  { key: 'memory_threshold', label: 'Firewall Memory High', unit: '%', category: 'alerts', group: 'Device Resource Thresholds' },
  { key: 'disk_threshold', label: 'Firewall Disk High', unit: '%', category: 'alerts', group: 'Device Resource Thresholds' },
  { key: 'session_threshold', label: 'Concurrent Sessions High', unit: 'sessions', category: 'alerts', group: 'Device Resource Thresholds' },
  { key: 'telemetry_stale_minutes', label: 'Polled Telemetry Stale After', unit: 'minutes', category: 'alerts', group: 'Server & Collector Health' },
  { key: 'server_disk_threshold', label: 'Monitoring Server Disk High', unit: '%', category: 'alerts', group: 'Server & Collector Health' },
  { key: 'server_disk_free_floor_gb', label: 'Server Disk Free Floor', unit: 'GiB', category: 'alerts', group: 'Server & Collector Health' },
  { key: 'flow_summary_stall_alert_minutes', label: 'Flow Summary Stalled After', unit: 'minutes (0 = off, else 30–1440)', category: 'alerts', group: 'Server & Collector Health' },
  { key: 'spike_stddev_threshold', label: 'Traffic Spike StdDev Multiplier', unit: 'σ (1–10)', category: 'spike', group: 'Bandwidth Spike Detector', step: '0.1' },
  { key: 'spike_min_duration_minutes', label: 'Spike Sustained Duration', unit: 'minutes', category: 'spike', group: 'Bandwidth Spike Detector' },
  { key: 'spike_min_throughput_mbps', label: 'Spike Minimum Throughput Floor', unit: 'Mbps', category: 'spike', group: 'Bandwidth Spike Detector' },
  { key: 'archive_lag_alert_hours_syslog', label: 'Archive Syslog Lag Alert', unit: 'hours late', category: 'alerts', group: 'Raw Archive Health Alerts' },
  { key: 'archive_lag_alert_hours_flows', label: 'Archive Flows Lag Alert', unit: 'hours late', category: 'alerts', group: 'Raw Archive Health Alerts' },
  { key: 'archive_lag_alert_hours_counters', label: 'Archive Counters Lag Alert', unit: 'hours late', category: 'alerts', group: 'Raw Archive Health Alerts' },
  { key: 'archive_seal_overdue_alert_days', label: 'Monthly Seal Overdue Alert', unit: 'days', category: 'alerts', group: 'Raw Archive Health Alerts' },
  { key: 'retention_held_alert_hours', label: 'Retention Gate Held Alert', unit: 'hours', category: 'alerts', group: 'Raw Archive Health Alerts' },
  { key: 'archive_unsettled_alert_hours', label: 'Unsettled Chunk Alert', unit: 'hours', category: 'alerts', group: 'Raw Archive Health Alerts' },
];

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

/**
 * The scoped overrides.
 *
 * Read-only, so the columns are at module level. The table used to be a raw
 * `<table>` in a horizontal scroller, which meant a phone got a sideways
 * scroll for a table with four columns — and no keyboard sorting.
 */
const scopeOverrideColumns: ColumnDef<any, any>[] = [
  {
    accessorKey: 'scope',
    header: 'Scope',
    cell: ({ row }) => (
      <span className="font-mono uppercase text-[11px] text-text-faint">{row.original.scope}</span>
    ),
  },
  {
    accessorKey: 'scope_name',
    header: 'Target Name',
    cell: ({ row }) => <span className="font-semibold text-text">{row.original.scope_name}</span>,
  },
  {
    id: 'alert',
    header: 'Alert / Metric',
    cell: ({ row }) => (
      <span className="font-mono text-text-dim">
        {row.original.kind === 'disabled'
          ? `${row.original.alert_type || 'All alerts'} (Disabled)`
          : row.original.alert_type}
      </span>
    ),
  },
  {
    id: 'value',
    header: 'Override Value',
    cell: ({ row }) => (
      <span className="font-mono text-accent">
        {row.original.value !== undefined && row.original.value !== null
          ? String(row.original.value)
          : 'Off'}
      </span>
    ),
  },
];

export function AlertingWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab = ((searchParams.get('tab') as AlertingTab) || 'thresholds') as AlertingTab;
  const setTab = (tab: AlertingTab) => setSearchParams({ tab }, { replace: true });

  const queryClient = useQueryClient();
  const toast = useToast();

  const { data: me } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });

  // --- Queries ---
  const { data: overview } = useQuery({
    queryKey: ['alert-config-overview'],
    queryFn: () => apiFetch<AlertOverviewResponse>('/admin/api/alert-config/overview'),
  });

  const { data: allSettings = [] } = useQuery({
    queryKey: ['settings-all'],
    queryFn: () => apiFetch<SystemSettingRow[]>('/admin/api/settings'),
  });

  const { data: policies = [], refetch: refetchPolicies } = useQuery({
    queryKey: ['alert-policies'],
    queryFn: () => apiFetch<AlertPolicy[]>('/admin/api/alert-policies'),
    enabled:
      activeTab === 'notification-profiles' ||
      activeTab === 'effective' ||
      activeTab === 'event-rules',
  });

  const { data: eventProfiles = [] } = useQuery({
    queryKey: ['event-rule-profiles'],
    queryFn: () => apiFetch<EventRuleProfile[]>('/admin/api/event-rule-profiles'),
    enabled: activeTab === 'event-rules' || activeTab === 'effective',
  });

  const {
    data: alertTypes = [],
    isLoading: alertTypesLoading,
    isError: alertTypesError,
  } = useQuery({
    queryKey: ['alert-types'],
    queryFn: () => apiFetch<AlertTypeInfo[]>('/admin/api/alert-types'),
    // The notification-profile rules table is built from the registry too.
    enabled: activeTab === 'event-rules' || activeTab === 'notification-profiles',
  });

  const { data: eventRules = [], refetch: refetchEventRules } = useQuery({
    queryKey: ['event-rules'],
    queryFn: () => apiFetch<EventRule[]>('/admin/api/event-rules'),
    enabled: activeTab === 'event-rules',
  });

  const { data: devices = [] } = useQuery({
    queryKey: ['devices-list'],
    queryFn: () =>
      apiFetch<Array<{ id: number; name: string; site_id?: number; retired_at?: string | null }>>(
        '/admin/api/devices',
      ),
    enabled: activeTab === 'effective' || activeTab === 'event-rules',
  });

  const { data: sites = [] } = useQuery({
    queryKey: ['sites-list'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }>>('/admin/api/sites'),
    enabled: activeTab === 'event-rules',
  });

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
  const [matrixProfile, setMatrixProfile] = useState<{ id: number; name: string } | null>(null);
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
        await apiFetch('/admin/api/event-rule-profiles', {
          method: 'POST',
          body: { name: profileForm.name.trim(), description: profileForm.description.trim() },
        });
        toast.success('Profile created');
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
      await apiFetch(`/admin/api/event-rule-profiles/${cloneSource.id}/clone`, {
        method: 'POST',
        body: { name: cloneName.trim() },
      });
      toast.success('Profile cloned');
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

  // The types the rules table shows. The registry is admin-only on the
  // server while the policy routes are operator-level, so an operator's
  // request is refused: the table then falls back to the types that already
  // have a stored rule, which the policy itself names.
  const registryRefused = alertTypes.length === 0 && alertTypesError;
  const policyRuleTypes = useMemo(
    () =>
      alertTypes.length > 0
        ? alertTypes
        : registryRefused
          ? typesFromStoredRules(editingPolicy?.rules)
          : [],
    [alertTypes, registryRefused, editingPolicy],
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
    // How far the save got, so a failure is reported as what it is: the
    // steps are separate requests and the earlier ones are not undone.
    let profileSaved = false;
    let demoteFailed = false;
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
       * The default flag is decided on FRESH data.
       *
       * The list on screen can be stale: another tab may have made a
       * different profile the default while this drawer was open. The
       * profile list is therefore fetched again before the save decides,
       * and a profile whose flag the operator did NOT touch keeps the
       * value the server has. A stale tab must not un-default a profile
       * (that would drop every device without an override back to the
       * global channels) and must not steal the default back either.
       */
      const freshPolicies =
        (await apiFetch<AlertPolicy[] | null>('/admin/api/alert-policies')) ?? [];
      const freshPolicy = policyId
        ? freshPolicies.find((p) => p.id === policyId)
        : undefined;
      const flagChanged = policyDraft.isDefault !== editingPolicy.is_default;
      const wantsDefault = flagChanged
        ? policyDraft.isDefault
        : (freshPolicy?.is_default ?? editingPolicy.is_default ?? false);

      /*
       * One default profile.
       *
       * The server does not enforce it, so the console demotes the others
       * when a profile is made the default. The order is what makes the
       * failure mode harmless:
       *
       *   1. the target is promoted (its own save carries the flag),
       *   2. the other defaults are demoted right away,
       *   3. the rules are saved.
       *
       * The rules are the LAST step on purpose. They live behind a
       * separate endpoint, so they can fail after the profile was already
       * promoted — and if the demotion came after them, a failed rules
       * save would leave the target AND the old default both marked
       * default. Demoting before the rules keeps exactly one default
       * whatever the rules do.
       */
      const demoteOthers = async (keepId: number) => {
        for (const other of freshPolicies) {
          if (other.id === keepId || !other.is_default) continue;
          await apiFetch(`/admin/api/alert-policies/${other.id}`, {
            method: 'PUT',
            body: {
              ...buildAlertPolicyBody(other, draftFromPolicy(other)),
              is_default: false,
            },
          });
        }
      };

      if (policyId === 0) {
        // CreateAlertPolicy zeroes is_default (the server owns that flag on
        // create), so a new profile is created plain and then updated.
        const created = await apiFetch<AlertPolicy>('/admin/api/alert-policies', {
          method: 'POST',
          body: { ...body, is_default: false },
        });
        policyId = created.id;
        // From here on the profile exists: if a later step fails, a second
        // Save must update it, not try to create it again.
        setEditingPolicy({ ...created, rules: [] });
        if (wantsDefault) {
          try {
            await apiFetch(`/admin/api/alert-policies/${policyId}`, {
              method: 'PUT',
              body: { ...body, is_default: true },
            });
          } catch (err) {
            /*
             * The profile EXISTS; only the promotion failed.
             *
             * "Failed to save profile" would hide the profile the operator
             * now owns, and the drawer would look like nothing happened.
             * The drawer stays on the profile that was created, so the
             * promotion can simply be saved again.
             */
            toast.error(
              'Profile created, but it could not be made the default',
              `${err instanceof ApiError ? err.message : 'Error'} — save again to retry.`,
            );
            refetchPolicies();
            return;
          }
        }
      } else {
        // `body` already carries is_default from the draft; the freshly
        // fetched value replaces it when the operator did not touch it.
        await apiFetch(`/admin/api/alert-policies/${policyId}`, {
          method: 'PUT',
          body: { ...body, is_default: wantsDefault },
        });
      }

      profileSaved = true;

      // The demotion comes BEFORE the rules: a failed rules save must not
      // leave two profiles marked as the default.
      if (wantsDefault) {
        try {
          await demoteOthers(policyId);
        } catch {
          demoteFailed = true;
        }
      }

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

      if (demoteFailed) {
        toast.error(
          'Profile saved as the default, but another profile is still marked default',
          'Save this profile again to clear the flag on the other one.',
        );
        // The drawer stays OPEN: the message tells the operator to save
        // this profile again, and that needs the drawer.
      } else {
        toast.success(
          wasNew ? 'Notification profile created' : 'Notification profile updated',
        );
        setEditingPolicy(null);
      }
      refetchPolicies();
    } catch (err) {
      const detail = err instanceof ApiError ? err.message : 'Error';
      if (profileSaved) {
        // Only the rules request can fail after this point. The drawer
        // stays open, and a second Save repeats the demotion as well.
        toast.error(
          demoteFailed
            ? 'Profile saved, but its rules were not — and another profile is still marked default'
            : 'Profile saved, but its rules were not',
          `${detail} — save again to retry.`,
        );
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

  const isAdmin = me?.role === 'admin';
  // The alert-policy routes are NOT in the server's adminOnlyRoutes, so
  // RequireRole lets an OPERATOR create and edit a notification profile
  // (V1's policy page was operator-level too). Only the event-rule routes
  // are admin-only.
  const canEditPolicies = me?.role === 'admin' || me?.role === 'operator';

  // The Default profile's real id. The server folds the 0-sentinel into it, so
  // an unstamped rule belongs to the Default layer.
  const defaultEventProfileId = eventProfiles.find((p) => p.is_default)?.id ?? 0;

  // The profile filter of the all-rules table.
  const filteredEventRules = useMemo(() => {
    if (ruleProfileFilter === 'all') return eventRules;
    const target = Number(ruleProfileFilter);
    if (target === defaultEventProfileId) {
      return eventRules.filter(
        (rule) => !rule.profile_id || rule.profile_id === defaultEventProfileId,
      );
    }
    return eventRules.filter((rule) => rule.profile_id === target);
  }, [eventRules, ruleProfileFilter, defaultEventProfileId]);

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
        cell: ({ row }) => <span className="font-semibold text-text">{row.original.name}</span>,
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
            title={isAdmin ? 'Toggle this rule' : 'Admin role required'}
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
              onClick={() => {
                setEditingRule(row.original);
                setRuleDrawerOpen(true);
              }}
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
                          disabled={!isAdmin}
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
                              disabled={!isAdmin}
                              step={item.step || '1'}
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
                  Leave any numeric threshold blank to inherit the built-in default. Toggle switches control detector activation live.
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
                          // In DB: "" or "1" = enabled (when defaultVal is '1'), "0" = disabled
                          const isChecked = rawVal === '' ? k.defaultVal === '1' : rawVal !== '0';
                          return (
                            <div
                              key={k.key}
                              className="flex items-start justify-between gap-3 rounded-md border border-border/70 bg-bg-card p-2.5"
                            >
                              <div>
                                <label
                                  htmlFor={`det-${k.key}`}
                                  className="text-xs font-semibold text-text cursor-pointer"
                                >
                                  {k.label}
                                </label>
                                <div className="text-[11px] text-text-faint mt-0.5">{k.hint}</div>
                              </div>
                              <input
                                id={`det-${k.key}`}
                                type="checkbox"
                                disabled={!isAdmin}
                                checked={isChecked}
                                onChange={(e) =>
                                  setEdits((prev) => ({
                                    ...prev,
                                    [k.key]: e.target.checked ? '1' : '0',
                                  }))
                                }
                                className="mt-1 h-4 w-4 rounded border-border text-accent"
                              />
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
                                disabled={!isAdmin}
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
                Active Scoped Overrides ({overview?.overrides?.length || 0})
              </h2>
              <p className="text-xs text-text-faint mt-0.5">
                Sites, Devices, Notification Profiles, and Event Profiles that override global defaults.
              </p>
            </div>
            <ResponsiveDataView
              data={overview?.overrides ?? []}
              columns={scopeOverrideColumns}
              emptyTitle="No scoped overrides"
              emptyDescription="Global defaults apply across the entire fleet."
              getRowId={(row, index) => `${row.scope}-${row.scope_name}-${index}`}
              renderMobileCard={(ov) => (
                <div className="space-y-1">
                  <div className="text-xs font-semibold text-text">{ov.scope_name}</div>
                  <div className="font-mono text-[11px] uppercase text-text-faint">{ov.scope}</div>
                  <div className="font-mono text-[11px] text-text-dim">
                    {ov.kind === 'disabled'
                      ? `${ov.alert_type || 'All alerts'} (Disabled)`
                      : ov.alert_type}
                  </div>
                  <div className="font-mono text-[11px] text-accent">
                    {ov.value !== undefined && ov.value !== null ? String(ov.value) : 'Off'}
                  </div>
                </div>
              )}
            />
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
      {activeTab === 'event-rules' && (
        <div className="space-y-6">
          {/* Event Rule Profiles */}
          <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
            <div className="border-b border-border bg-bg-panel/50 px-4 py-3 flex items-center justify-between">
              <div>
                <h2 className="font-display text-sm font-bold text-text">
                  Event Rule Profiles (Default → Site → Device Toggle Chain)
                </h2>
                <p className="text-xs text-text-faint mt-0.5">
                  Enable or mute built-in alert types across sites or devices without writing regex rules.
                </p>
              </div>
              {isAdmin && (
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
              )}
            </div>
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
                        <span className="rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-accent-text">
                          DEFAULT
                        </span>
                      )}
                    </div>
                    {prof.description && (
                      <p className="text-xs text-text-faint mt-1">{prof.description}</p>
                    )}
                  </div>
                  <div className="space-y-2 border-t border-border pt-2.5">
                    <div className="flex items-center justify-between text-[11px] font-mono text-text-faint">
                      <span>{prof.counts?.toggle_off_count ?? 0} muted types</span>
                      <span>
                        {prof.counts?.site_count ?? 0} sites · {prof.counts?.device_count ?? 0}{' '}
                        devices
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <button
                        type="button"
                        disabled={!isAdmin}
                        onClick={() =>
                          setMatrixProfile({ id: prof.id, name: prof.name })
                        }
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-accent hover:border-accent disabled:opacity-40"
                      >
                        Matrix
                      </button>
                      <button
                        type="button"
                        disabled={!isAdmin}
                        onClick={() => setRulesProfile({ id: prof.id, name: prof.name })}
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-accent hover:border-accent disabled:opacity-40"
                      >
                        Rules
                      </button>
                      <button
                        type="button"
                        disabled={!isAdmin}
                        onClick={() => setAssignmentsProfile({ id: prof.id, name: prof.name })}
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-text-dim hover:text-text disabled:opacity-40"
                      >
                        Assignments
                      </button>
                      <button
                        type="button"
                        disabled={!isAdmin}
                        onClick={() => {
                          setProfileForm({
                            id: prof.id,
                            name: prof.name,
                            description: prof.description ?? '',
                            isDefault: prof.is_default,
                          });
                          setProfileFormOpen(true);
                        }}
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-text-dim hover:text-text disabled:opacity-40"
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        disabled={!isAdmin}
                        onClick={() => {
                          setCloneSource(prof);
                          setCloneName(`${prof.name} copy`);
                        }}
                        className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-text-dim hover:text-text disabled:opacity-40"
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
          </section>

          {/* Custom Event Rules Table + Tester Trigger */}
          <section className="rounded-lg border border-border bg-bg-card overflow-hidden">
            <div className="border-b border-border bg-bg-panel/50 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-sm font-bold text-text">
                  Custom Syslog & Flow Event Rules ({eventRules.length})
                </h2>
                <p className="text-xs text-text-faint mt-0.5">
                  Vendor-aware suppress, alert, and severity customization rules evaluated in priority order.
                </p>
              </div>
              <div className="flex items-center gap-2">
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
                {isAdmin && (
                  <button
                    type="button"
                    onClick={() => {
                      setEditingRule(null);
                      setRulePresetProfileId(null);
                      setRuleDrawerOpen(true);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    New Rule
                  </button>
                )}
              </div>
            </div>

            {eventRules.length === 0 ? (
              <div className="p-6 text-center text-xs text-text-faint">
                No custom event rules configured.
              </div>
            ) : filteredEventRules.length === 0 ? (
              <div className="p-6 text-center text-xs text-text-faint">
                No rules in this profile.
              </div>
            ) : (
              <ResponsiveDataView
                data={filteredEventRules}
                columns={eventRuleColumns}
                getRowId={(row) => String(row.id)}
                renderMobileCard={(r) => (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-text">{r.name}</span>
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
                      #{r.priority} · {r.vendor_scope || 'any'} ·{' '}
                      {eventProfiles.find(
                        (p) => p.id === (r.profile_id || defaultEventProfileId),
                      )?.name ?? 'Default'}{' '}
                      · {r.hit_count ?? 0} hits
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={!isAdmin}
                        title={isAdmin ? 'Toggle this rule' : 'Admin role required'}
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
                        disabled={!isAdmin}
                        onClick={() => {
                          setEditingRule(r);
                          setRuleDrawerOpen(true);
                        }}
                        aria-label={`Edit ${r.name}`}
                        className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text disabled:opacity-40"
                      >
                        <Edit3 className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={!isAdmin}
                        onClick={() => setRuleToDelete(r)}
                        aria-label={`Delete ${r.name}`}
                        className="rounded border border-sig-crit/30 bg-sig-crit/10 p-1 text-sig-crit-text disabled:opacity-40"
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
                  placeholder='{"op":"contains","field":"src_ip","value":"198.51.100."}'
                  className="w-full rounded-md border border-border bg-bg-panel p-2.5 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
                />
                <p className="mt-1 text-[11px] text-text-faint">
                  Operators: and, or, in, regex, gt, lt over extracted fields such as src_ip,
                  dst_ip, user, action, device, interface.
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
            {canEditPolicies && (
              <button
                type="button"
                onClick={() => openPolicyDrawer()}
                data-testid="new-notification-profile-btn"
                className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:bg-accent-hover"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>New Profile</span>
              </button>
            )}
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
                      <div>Cooldown: {pol.cooldown_minutes ?? 15}m</div>
                      <div>Rules: {pol.rules?.length ?? 0}</div>
                      <div>Escalate: {escalation}</div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={!canEditPolicies}
                        onClick={() => openPolicyDrawer(pol)}
                        data-testid={`edit-policy-${pol.id}`}
                        title={canEditPolicies ? undefined : 'Operator role required'}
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
                        title="Clone profile"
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
                          title="Delete profile"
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
                  disabled={savingPolicy}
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
                      min={0}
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
                  {registryRefused && (
                    <p
                      role="status"
                      className="rounded-md border border-sig-warn/40 bg-sig-warn/10 p-3 text-xs text-sig-warn-text"
                    >
                      The full alert-type list could not be loaded (it needs the admin role), so
                      only the types that already have a rule in this profile are shown. They can
                      be edited and saved; adding a rule for another type needs an admin.
                    </p>
                  )}
                  {registryRefused && policyRuleTypes.length === 0 ? (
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
              disabled={!profileForm.name.trim() || profileBusy}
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
              disabled={!cloneName.trim() || profileBusy}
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

      <ProfileMatrixDrawer
        open={!!matrixProfile}
        onOpenChange={(open) => {
          if (!open) setMatrixProfile(null);
        }}
        profile={matrixProfile}
        types={alertTypes}
        onSaved={refreshProfiles}
      />

      <EffectiveCoverageDrawer open={effectiveOpen} onOpenChange={setEffectiveOpen} />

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
        description="Devices and sites assigned to this profile fall back to their next layer. Rules bound to it are not deleted."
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
        onAddRule={(profileId) => {
          setEditingRule(null);
          setRulePresetProfileId(profileId);
          setRuleDrawerOpen(true);
        }}
        onEditRule={(rule) => {
          setEditingRule(rule);
          setRulePresetProfileId(null);
          setRuleDrawerOpen(true);
        }}
      />

      <EventRuleDrawer
        open={ruleDrawerOpen}
        onOpenChange={(open) => {
          setRuleDrawerOpen(open);
          if (!open) setRulePresetProfileId(null);
        }}
        rule={editingRule}
        presetProfileId={rulePresetProfileId}
        profiles={eventProfiles as Array<{ id: number; name: string }>}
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
        description="The rule stops matching immediately and is removed permanently."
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
