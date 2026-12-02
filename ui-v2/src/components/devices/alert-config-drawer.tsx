import { useEffect, useState } from 'react';
import { useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { RotateCcw, Save } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn } from '@/lib/utils';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { useToast } from '@/components/ui/toast';
import {
  alertConfigUrl,
  buildAlertConfigBody,
  buildEventProfileBody,
  isValidAlertConfig,
  thresholdField,
} from '@/lib/alert-config';
import { Input, Select } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { roleGate, useSession } from '@/lib/role-gate';
import type { EffectiveAlertConfig } from '@/lib/effective-policy';
import {
  INHERITANCE_ALERT_TYPES,
  INHERITANCE_FIELD,
  effectiveConfigQuery,
  inheritanceHint,
  type InheritanceAlertType,
} from '@/lib/alert-inheritance';

/** The device-level override. `null` means "inherit". */
export interface DeviceAlertConfig {
  device_id: number;
  policy_id?: number | null;
  event_profile_id?: number | null;
  cpu_threshold: number;
  memory_threshold: number;
  disk_threshold: number;
  session_threshold: number;
  cooldown_minutes: number;
  alerts_enabled: boolean;
}

/** The site-level override. `storm_sources` is tri-state: null = inherit. */
export interface SiteAlertConfig {
  site_id: number;
  policy_id?: number | null;
  event_profile_id?: number | null;
  cpu_threshold: number;
  memory_threshold: number;
  disk_threshold: number;
  session_threshold: number;
  cooldown_minutes: number;
  storm_sources?: number | null;
}

interface PolicyOption {
  id: number;
  name: string;
}

interface ProfileOption {
  id: number;
  name: string;
}

export interface AlertConfigDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** "device" or "site" — the endpoints and the fields differ. */
  scope: 'device' | 'site';
  /** The device or site id. */
  id: number;
  /** The name, for the drawer title. */
  name: string;
  /**
   * Whether the operator may assign an Event Profile.
   *
   * The Event Profile is assigned through its own endpoint, which is
   * ADMIN-ONLY. Offering the picker to an operator means a save that commits
   * the alert-config and then answers 403 on the profile - a partial write
   * and a misleading "could not save".
   */
  canAssignEventProfile?: boolean;
}

interface FormState {
  policy_id: string;
  event_profile_id: string;
  cpu_threshold: string;
  memory_threshold: string;
  disk_threshold: string;
  session_threshold: string;
  cooldown_minutes: string;
  alerts_enabled: boolean;
  storm_sources: string;
}

const EMPTY: FormState = {
  policy_id: '',
  event_profile_id: '',
  cpu_threshold: '',
  memory_threshold: '',
  disk_threshold: '',
  session_threshold: '',
  cooldown_minutes: '',
  alerts_enabled: true,
  storm_sources: '',
};

/**
 * The per-device / per-site alert override.
 *
 * The console had only the GLOBAL settings and the notification policies, so
 * a noisy device or site could not be given its own thresholds — every device
 * in the fleet raised on the same numbers.
 *
 * The server's contract, which the form follows exactly:
 *
 * - The PUT BINDS ONTO the existing row. The form is seeded from that row and
 *   sends the whole override back, so a blanked field is really cleared — a
 *   threshold of 0 and a null pointer both mean "inherit" (lib/alert-config).
 * - `policy_id` and `event_profile_id` are pointers: null means "inherit".
 * - The Event Profile rides in the SAME body. V1 assigned it through a
 *   second, admin-only endpoint, and the server caches the resolution. Two
 *   requests meant a failure between them left HALF an override applied with
 *   a save that reported failure; the server writes both in one
 *   transaction now.
 * - `storm_sources` is a site-only tri-state: blank inherits, 0 disables the
 *   digest for that site, and a positive number sets the threshold.
 */
export function AlertConfigDrawer({
  open,
  onOpenChange,
  scope,
  id,
  name,
  canAssignEventProfile = true,
}: AlertConfigDrawerProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [form, setForm] = useState<FormState>(EMPTY);
  const [resetOpen, setResetOpen] = useState(false);
  const [resetPending, setResetPending] = useState(false);
  // Saving and resetting an override are OPERATOR actions on the server (the
  // PUT and DELETE are not in the admin-only list, so the default applies:
  // a mutation needs the operator role). A viewer may read the override.
  const { data: session } = useSession();
  const editGate = roleGate(session?.role, 'operator');

  const configKey = scope === 'device' ? 'device-alert-config' : 'site-alert-config';
  const url = alertConfigUrl(scope, id);

  const { data: config, isLoading } = useQuery({
    queryKey: [configKey, id],
    queryFn: () => apiFetch<DeviceAlertConfig | SiteAlertConfig>(url),
    enabled: open,
    retry: false,
  });

  const { data: policies } = useQuery({
    queryKey: ['alert-policies'],
    queryFn: () => apiFetch<PolicyOption[]>('/admin/api/alert-policies'),
    enabled: open,
  });

  const { data: profiles } = useQuery({
    queryKey: ['event-rule-profiles'],
    queryFn: () => apiFetch<ProfileOption[]>('/admin/api/event-rule-profiles'),
    enabled: open && canAssignEventProfile,
  });

  /**
   * The value that will actually FIRE, per threshold.
   *
   * One small request per metric alert type, as V1 made
   * (GET /admin/api/alert-config/effective). The answer describes the SAVED
   * state, so it is re-asked after a save or a reset.
   */
  const effectiveQueries = useQueries({
    queries: INHERITANCE_ALERT_TYPES.map((alertType) => ({
      queryKey: ['alert-config-effective', scope, id, alertType],
      queryFn: () =>
        apiFetch<EffectiveAlertConfig>(
          `/admin/api/alert-config/effective?${effectiveConfigQuery(scope, id, alertType)}`,
        ),
      enabled: open,
      retry: false,
      staleTime: 30_000,
    })),
  });
  const effectiveByType = new Map<InheritanceAlertType, (typeof effectiveQueries)[number]>();
  INHERITANCE_ALERT_TYPES.forEach((alertType, idx) => {
    effectiveByType.set(alertType, effectiveQueries[idx]!);
  });

  useEffect(() => {
    if (!open || !config) return;
    const device = scope === 'device' ? (config as DeviceAlertConfig) : null;
    const site = scope === 'site' ? (config as SiteAlertConfig) : null;
    setForm({
      policy_id: config.policy_id ? String(config.policy_id) : '',
      event_profile_id: config.event_profile_id ? String(config.event_profile_id) : '',
      cpu_threshold: thresholdField(config.cpu_threshold),
      memory_threshold: thresholdField(config.memory_threshold),
      disk_threshold: thresholdField(config.disk_threshold),
      session_threshold: thresholdField(config.session_threshold),
      cooldown_minutes: thresholdField(config.cooldown_minutes),
      alerts_enabled: device ? device.alerts_enabled !== false : true,
      storm_sources:
        site && site.storm_sources != null ? String(site.storm_sources) : '',
    });
  }, [open, config, scope]);

  const set = <K extends keyof FormState>(key: K, value: FormState[K]) =>
    setForm((prev) => ({ ...prev, [key]: value }));

  const valid = isValidAlertConfig(form);

  const save = async () => {
    if (!valid) return;
    const body = buildAlertConfigBody(form, scope);

    // The Event Profile rides along in the SAME request.
    //
    // It used to be a second request, and a failure between the two left
    // HALF an override applied with a save that reported failure. The
    // server writes both in one transaction now.
    //
    // The profile is only sent when it CHANGED: the server treats an
    // absent profile as "leave it alone", and sending it every time would
    // make a non-admin's save fail (assigning a profile is admin-only).
    const profileBody = canAssignEventProfile
      ? buildEventProfileBody(config?.event_profile_id, form.event_profile_id)
      : null;
    if (profileBody) {
      body.event_profile_id = profileBody.event_profile_id;
    }

    try {
      await apiFetch(url, { method: 'PUT', body });
      toast({
        title: scope === 'device' ? 'Device alert override saved' : 'Site alert override saved',
        variant: 'success',
      });
      queryClient.invalidateQueries({ queryKey: [configKey, id] });
      queryClient.invalidateQueries({ queryKey: ['alert-config-overview'] });
      queryClient.invalidateQueries({ queryKey: ['alert-config-effective', scope, id] });
      onOpenChange(false);
    } catch (err) {
      toast({
        title: 'Could not save the override',
        description: err instanceof Error ? err.message : 'request failed',
        variant: 'error',
      });
    }
  };

  const reset = async () => {
    setResetPending(true);
    try {
      await apiFetch(url, { method: 'DELETE' });
      toast({ title: 'Override reset to the global defaults', variant: 'info' });
      queryClient.invalidateQueries({ queryKey: [configKey, id] });
      queryClient.invalidateQueries({ queryKey: ['alert-config-overview'] });
      queryClient.invalidateQueries({ queryKey: ['alert-config-effective', scope, id] });
      setResetOpen(false);
      onOpenChange(false);
    } catch (err) {
      toast({
        title: 'Could not reset the override',
        description: err instanceof Error ? err.message : 'request failed',
        variant: 'error',
      });
    } finally {
      setResetPending(false);
    }
  };

  /** The line under a threshold: the value that fires now, and where from. */
  const effectiveHint = (
    key: 'cpu_threshold' | 'memory_threshold' | 'disk_threshold' | 'session_threshold',
  ) => {
    const alertType = INHERITANCE_FIELD[key];
    const query = effectiveByType.get(alertType);
    if (!query) return null;
    if (query.isLoading) {
      return <span className="mt-1 block text-[10px] text-text-faint">…</span>;
    }
    if (query.error) {
      // Not an empty hint: "nothing here" would read as "nothing inherited".
      return (
        <span className="mt-1 block text-[10px] text-sig-warn-text">
          The effective value could not be loaded.
        </span>
      );
    }
    const hint = inheritanceHint(query.data, scope, alertType);
    if (!hint) return null;
    return (
      <span
        data-testid={`alert-effective-${key}`}
        className={cn(
          'mt-1 block text-[10px]',
          hint.tone === 'plain' && 'text-text-faint',
          hint.tone === 'override' && 'text-accent-text',
          hint.tone === 'rule' && 'text-sig-warn-text',
          hint.tone === 'disabled' && 'text-sig-crit-text',
        )}
      >
        {hint.text}
      </span>
    );
  };

  const numberField = (
    label: string,
    key: 'cpu_threshold' | 'memory_threshold' | 'disk_threshold' | 'session_threshold' | 'cooldown_minutes',
    max?: number,
  ) => {
    const hintId = `alert-effective-${scope}-${id}-${key}`;
    const hint = key !== 'cooldown_minutes' ? effectiveHint(key) : null;
    return (
      <div>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-text-dim">{label}</span>
          <input
            type="number"
            min={0}
            max={max}
            value={form[key]}
            onChange={(e) => set(key, e.target.value)}
            placeholder="Inherit"
            // The hint DESCRIBES the field; inside the label it would be
            // folded into the field's name.
            aria-describedby={hint ? hintId : undefined}
            className={cn(
              'w-full rounded-md border border-border bg-bg-panel px-3 py-2 text-xs font-mono text-text',
              max != null && !isValidAlertConfig({ ...form, [key]: form[key] }) && 'border-sig-crit',
            )}
          />
          {max != null && !isValidAlertConfig({ ...form, [key]: form[key] }) ? (
            <span className="mt-1 block text-[10px] text-sig-crit-text">Must be between 0 and 100.</span>
          ) : null}
        </label>
        {hint ? <div id={hintId}>{hint}</div> : null}
      </div>
    );
  };

  return (
    <SlideOverDrawer
      open={open}
      onOpenChange={onOpenChange}
      title={`Alert overrides — ${name}`}
      subtitle="Per-object thresholds and routing. Leave a field blank to inherit it: a blank threshold is saved as 'inherit', not kept. The line under each threshold is the value that fires now, as saved. 'Reset to defaults' removes the whole override."
      size="lg"
      footer={
        <>
          <Button
            variant="secondary"
            type="button"
            onClick={() => setResetOpen(true)}
            disabled={!editGate.allowed || isLoading || !config}
            title={editGate.reason}
          >
            <RotateCcw className="inline h-3.5 w-3.5" />
            Reset to defaults
          </Button>
          <Button
            type="button"
            onClick={save}
            // The body is the WHOLE override, seeded from the loaded row, so
            // a save before the row arrived (or after its load failed) would
            // write the empty form over the stored override.
            disabled={!valid || isLoading || !config || !editGate.allowed}
            title={editGate.reason}
          >
            <Save className="inline h-3.5 w-3.5" />
            Save override
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {scope === 'device' ? (
          <label className="flex items-center gap-2 text-xs text-text">
            <input
              type="checkbox"
              checked={form.alerts_enabled}
              onChange={(e) => set('alerts_enabled', e.target.checked)}
              className="h-4 w-4 rounded accent-accent"
            />
            Alerts enabled for this device
          </label>
        ) : null}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">
              Notification profile
            </span>
            <Select
              value={form.policy_id}
              onChange={(e) => set('policy_id', e.target.value)}
             
            >
              <option value="">Inherit</option>
              {(policies ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </Select>
          </label>

          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">
              Event profile
              {!canAssignEventProfile ? (
                <span className="ml-1 text-[10px] font-normal text-text-faint">Admin only</span>
              ) : null}
            </span>
            <select
              value={form.event_profile_id}
              disabled={!canAssignEventProfile}
              onChange={(e) => set('event_profile_id', e.target.value)}
              className="w-full rounded-md border border-border bg-bg-panel px-3 py-2 text-xs text-text disabled:opacity-60"
            >
              <option value="">Inherit</option>
              {(profiles ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
          {numberField('CPU threshold (%)', 'cpu_threshold', 100)}
          {numberField('Memory threshold (%)', 'memory_threshold', 100)}
          {numberField('Disk threshold (%)', 'disk_threshold', 100)}
          {numberField('Session threshold', 'session_threshold')}
          {numberField('Cooldown (minutes)', 'cooldown_minutes')}
        </div>

        {scope === 'site' ? (
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">
              Storm digest threshold (distinct sources)
            </span>
            <Input mono
              type="number"
              min={0}
              value={form.storm_sources}
              onChange={(e) => set('storm_sources', e.target.value)}
              placeholder="Inherit"
            />
            <span className="mt-1 block text-[10px] text-text-faint">
              Blank inherits the global threshold. 0 disables the digest for
              this site.
            </span>
          </label>
        ) : null}
      </div>

      <ConfirmDialog
        open={resetOpen}
        onOpenChange={setResetOpen}
        title={`Reset the alert overrides of ${name}?`}
        description={
          scope === 'device'
            ? 'Every threshold, the cooldown, the notification profile and the alerts-enabled switch of this device go back to what it inherits. The values entered here are discarded.'
            : 'Every threshold, the cooldown, the notification profile and the storm threshold of this site go back to what it inherits. The values entered here are discarded.'
        }
        confirmLabel="Reset overrides"
        destructive
        pending={resetPending}
        onConfirm={() => void reset()}
      />
    </SlideOverDrawer>
  );
}
