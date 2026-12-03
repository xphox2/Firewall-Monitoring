import { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '@/lib/api';
import { formatDateTime } from '@/lib/utils';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { useToast } from '@/components/ui/toast';
import { FlaskConical, Plus, Trash2 } from 'lucide-react';
import {
  EMPTY_DRAFT,
  buildDampen,
  buildMatch,
  buildRulePayload,
  draftError,
  draftFromRule,
  emptyMatchError,
  parseMatch,
  type Draft,
  type EventRuleRecord,
} from '@/lib/event-rule';
import {
  RULE_PREVIEW_LIMIT,
  RULE_PREVIEW_SAMPLE_LIMIT,
  VENDOR_OPTIONS,
  fieldHintsForSource,
  previewUnavailableNote,
} from '@/lib/event-rule-fields';
import { draftFromSeed, type RuleSeed } from '@/lib/event-rule-seed';
import type { AlertTypeInfo } from '@/lib/event-profiles';
import { Input, Select } from '@/components/ui/input';
import { Textarea } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { deviceOptionLabel } from '@/lib/device-label';
import { useRouteGate } from '@/lib/role-gate';

/** Re-exported so pages can type their lists from one place. */
export type { EventRuleRecord } from '@/lib/event-rule';

interface Option {
  id: number;
  name: string;
}

interface ProfileOption extends Option {
  is_default?: boolean;
  counts?: { site_count?: number; device_count?: number };
}

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  rule: EventRuleRecord | null;
  profiles: ProfileOption[];
  devices: Array<{ id: number; name: string; site_id?: number; retired_at?: string | null }>;
  sites: Option[];
  policies: Option[];
  onSaved: () => void;
  /**
   * The profile a NEW rule is created in.
   *
   * A rule lives in exactly one profile (its layer), so "+ Add rule" on a
   * profile's Rules tab must land there and not in the Default layer.
   */
  presetProfileId?: number | null;
  /**
   * A NEW rule to open the editor with: a rule suggested from an alert, or a
   * shipped default re-created from its template. Nothing is saved until the
   * operator presses Create.
   */
  seed?: RuleSeed | null;
  /** Caveats shown above the form (e.g. the suggester's layering note). */
  notices?: string[];
  /** The alert-type registry (GET /admin/api/alert-types). */
  alertTypes?: AlertTypeInfo[];
}

type Tab = 'basics' | 'match' | 'dampen' | 'preview';

const SOURCES = [
  ['syslog', 'Syslog (raw message)'],
  ['flow', 'Flow (sFlow / NetFlow)'],
  ['flow_security', 'Flow security'],
  ['state', 'Device / interface / VPN state'],
  ['metric', 'Metric threshold'],
  ['spike', 'Traffic spike'],
  ['trap', 'SNMP trap'],
  ['device', 'Device health (offline / telemetry / config / probe)'],
  ['any', 'Any source'],
] as const;

const OPS = [
  ['eq', 'equals'],
  ['neq', 'not equals'],
  ['contains', 'contains'],
  ['not_contains', 'does not contain'],
  ['regex', 'regex'],
  ['in', 'in list'],
  ['gt', 'greater than'],
  ['lt', 'less than'],
  ['exists', 'field exists'],
] as const;

const SEVERITIES = [
  ['', 'Default'],
  ['info', 'Info'],
  ['warning', 'Warning'],
  ['critical', 'Critical'],
] as const;

export function EventRuleDrawer({
  open,
  onOpenChange,
  rule,
  profiles,
  devices,
  sites,
  policies,
  onSaved,
  presetProfileId,
  seed,
  notices,
  alertTypes,
}: Props) {
  const { toast } = useToast();
  // Rule CRUD and the tester are admin-only on the server.
  const saveGate = useRouteGate('POST', '/admin/api/event-rules');
  const previewGate = useRouteGate('POST', '/admin/api/event-rules/test');
  const [tab, setTab] = useState<Tab>('basics');
  const [draft, setDraft] = useState<Draft>(EMPTY_DRAFT);
  const [saving, setSaving] = useState(false);
  const [preview, setPreview] = useState<any>(null);
  const [previewing, setPreviewing] = useState(false);
  const [initialisedFor, setInitialisedFor] = useState<number | 'new' | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [confirmSuppress, setConfirmSuppress] = useState(false);

  const defaultProfileId = useMemo(() => {
    if (presetProfileId) return String(presetProfileId);
    const def = profiles.find((p) => p.is_default);
    return def ? String(def.id) : profiles[0] ? String(profiles[0].id) : '';
  }, [profiles, presetProfileId]);

  // Initialise once per open/rule change. Profiles load asynchronously, so the
  // guard (not the effect deps) is what prevents a late profile list from
  // clobbering edits the operator has already started.
  const key = rule ? rule.id : 'new';
  useEffect(() => {
    if (!open) {
      setInitialisedFor(null);
      return;
    }
    if (initialisedFor === key) return;
    setInitialisedFor(key);
    setDraft(
      !rule && seed ? draftFromSeed(seed, defaultProfileId) : draftFromRule(rule, defaultProfileId),
    );
    setTab('basics');
    setPreview(null);
    // A refusal from the previous rule must not greet the next one.
    setFormError(null);
    setConfirmSuppress(false);
  }, [open, key, rule, seed, initialisedFor, defaultProfileId]);

  const set = <K extends keyof Draft>(field: K, value: Draft[K]) =>
    setDraft((d) => ({ ...d, [field]: value }));

  const matchJson = buildMatch(draft);
  const isAlert = draft.action !== 'suppress';
  // A suppress rule mutes: there is nothing to dampen or to set a threshold on.
  const showDampen = isAlert && ['state', 'metric', 'spike'].includes(draft.source);
  const chosenProfile = profiles.find((p) => String(p.id) === draft.profileId);
  const typeFamilies = useMemo(() => {
    const map = new Map<string, AlertTypeInfo[]>();
    for (const info of alertTypes ?? []) {
      const family = info.family || 'Other';
      const list = map.get(family) ?? [];
      list.push(info);
      map.set(family, list);
    }
    return Array.from(map.entries());
  }, [alertTypes]);
  const alertTypeListed = (alertTypes ?? []).some((info) => info.type === draft.alertType);
  const fieldHints = useMemo(() => fieldHintsForSource(draft.source), [draft.source]);
  const previewNote = previewUnavailableNote(draft.source);
  // Re-checked on every render once a save was refused, so the message goes
  // away (or changes) as the operator fixes the draft.
  const shownError = formError ? (draftError(draft) ?? emptyMatchError(draft)) : null;

  const runPreview = async () => {
    setPreviewing(true);
    try {
      const res = await apiFetch<any>('/admin/api/event-rules/test', {
        method: 'POST',
        body: {
          match_json: matchJson,
          vendor_scope: draft.vendor || '',
          // The server clamps the limit to [1, 5000] and reads the last 24 h,
          // so this is the same window V1 scanned.
          limit: RULE_PREVIEW_LIMIT,
        },
      });
      setPreview(res);
    } catch (err) {
      toast({
        title: 'Preview failed',
        description: err instanceof Error ? err.message : 'Could not test this rule',
        variant: 'error',
      });
    } finally {
      setPreviewing(false);
    }
  };

  const persist = async () => {
    setSaving(true);
    try {
      const body = buildRulePayload(draft);
      if (rule) {
        await apiFetch(`/admin/api/event-rules/${rule.id}`, { method: 'PUT', body });
        toast({ title: 'Event rule updated', variant: 'success' });
      } else {
        await apiFetch('/admin/api/event-rules', { method: 'POST', body });
        toast({ title: 'Event rule created', variant: 'success' });
        // A suppress rule only drops the source from the next cycle, so the
        // alert it was built from is acknowledged now. Best effort: the rule
        // is saved either way, and the alert can be acknowledged by hand.
        if (seed?.ack_alert_id) {
          try {
            await apiFetch(`/admin/api/alerts/${seed.ack_alert_id}/acknowledge`, {
              method: 'POST',
              body: { notes: 'Suppressed via Event Rule' },
            });
          } catch {
            toast({
              title: 'The rule was created, but the alert was not acknowledged',
              description: 'Acknowledge it from the Alerts page.',
              variant: 'error',
            });
          }
        }
      }
      setFormError(null);
      setConfirmSuppress(false);
      onSaved();
      onOpenChange(false);
    } catch (err) {
      toast({
        title: 'Save failed',
        description: err instanceof Error ? err.message : 'Could not save the rule',
        variant: 'error',
      });
    } finally {
      setSaving(false);
    }
  };

  const save = async () => {
    const problem = draftError(draft) ?? emptyMatchError(draft);
    if (problem) {
      // Inline, not only a toast: the operator has to see WHY the rule was
      // refused while the drawer is still open.
      setFormError(problem);
      toast({ title: problem, variant: 'error' });
      return;
    }
    setFormError(null);
    // A suppress rule silences every matching alert — say so before it goes
    // live, exactly as V1 did.
    if (draft.action === 'suppress') {
      setConfirmSuppress(true);
      return;
    }
    await persist();
  };

  return (
    <SlideOverDrawer
      open={open}
      onOpenChange={onOpenChange}
      title={
        rule
          ? `Edit Event Rule: ${rule.name}`
          : seed
            ? 'New Event Rule (review before saving)'
            : 'Create Event Rule'
      }
      subtitle="Rules are evaluated in priority order (lower first). The first matching suppress rule drops the event; the first matching alert rule fires and stops."
      size="xl"
      tabs={[
        { id: 'basics', label: 'Basics & Scope' },
        { id: 'match', label: 'Conditions' },
        {
          id: 'dampen',
          label: showDampen ? 'Dampening' : 'Dampening (n/a)',
          badge: showDampen ? undefined : '—',
        },
        { id: 'preview', label: 'Preview' },
      ]}
      activeTab={tab}
      onTabChange={(id) => setTab(id as Tab)}
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <div className="min-w-0">
            {shownError ? (
              <p role="alert" className="text-[11px] font-medium text-sig-crit-text">
                {shownError}
              </p>
            ) : (
              <span className="text-[11px] text-text-faint">
                {draft.action === 'suppress'
                  ? 'Suppress rules silence every matching event.'
                  : 'Alert rules fire when the conditions match.'}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => onOpenChange(false)}
              
            >
              Cancel
            </Button>
            <Button  className="px-4"
              type="button"
              disabled={saving || !saveGate.allowed}
              title={saveGate.reason}
              onClick={save}
              
            >
              {saving ? 'Saving…' : rule ? 'Save changes' : 'Create rule'}
            </Button>
          </div>
        </div>
      }
    >
      {/* One list for the condition fields and the group-by field, on every tab. */}
      <datalist id="event-rule-fields">
        {fieldHints.map((f) => (
          <option key={f} value={f} />
        ))}
      </datalist>

      {tab === 'basics' && (
        <div className="space-y-4">
          {(notices?.length ?? 0) > 0 && (
            <div
              role="status"
              className="space-y-1 rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-xs text-sig-warn-text"
            >
              {(notices ?? []).map((notice) => (
                <p key={notice}>{notice}</p>
              ))}
            </div>
          )}
          {!rule && seed?.ack_alert_id ? (
            <p className="rounded-lg border border-border bg-bg-panel/40 px-3 py-2 text-[11px] text-text-dim">
              Built from alert #{seed.ack_alert_id}. Nothing is saved until you create the rule;
              the alert is acknowledged when you do.
            </p>
          ) : null}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Rule name</span>
              <Input
                type="text"
                value={draft.name}
                onChange={(e) => set('name', e.target.value)}
                placeholder="Suppress FortiGate admin login failures"
               
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Priority (lower first)</span>
              <Input mono
                type="number"
                min={0}
                max={10000}
                value={draft.priority}
                onChange={(e) => set('priority', e.target.value)}
               
              />
              <span className="mt-1 block text-[11px] text-text-faint">
                Lower runs first within this profile&apos;s layer; device-profile rules always run
                before site, before Default.
              </span>
            </label>
          </div>

          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Description</span>
            <Textarea className="p-2.5"
              rows={2}
              value={draft.description}
              onChange={(e) => set('description', e.target.value)}
             
            />
          </label>

          {rule && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-border bg-bg-panel/40 px-3 py-2 text-[11px] text-text-dim">
              <span className="font-mono">
                Hits: <span className="text-text">{rule.hit_count ?? 0}</span>
              </span>
              <span className="font-mono">
                Last hit:{' '}
                <span className="text-text">
                  {rule.last_hit_at ? formatDateTime(rule.last_hit_at) : 'never'}
                </span>
              </span>
              <span className="text-text-faint">
                A hit is the rule matching an event — the only evidence a suppress rule works.
              </span>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Action</span>
              <Select
                value={draft.action}
                onChange={(e) => set('action', e.target.value as 'alert' | 'suppress')}
               
              >
                <option value="alert">Alert (fire)</option>
                <option value="suppress">Suppress (mute)</option>
              </Select>
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Source</span>
              <Select
                value={draft.source}
                onChange={(e) => set('source', e.target.value)}
               
              >
                {SOURCES.map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </Select>
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Enabled</span>
              <Select
                value={draft.enabled ? 'yes' : 'no'}
                onChange={(e) => set('enabled', e.target.value === 'yes')}
               
              >
                <option value="yes">Enabled</option>
                <option value="no">Disabled</option>
              </Select>
            </label>
          </div>

          <div className="rounded-lg border border-border bg-bg-panel/40 p-3 space-y-3">
            <div className="text-xs font-semibold text-text">Scope & layering</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-text-dim">Profile (layer)</span>
                <Select
                  value={draft.profileId}
                  onChange={(e) => set('profileId', e.target.value)}
                 
                >
                  {profiles.length === 0 && <option value="">Default</option>}
                  {/* The rule's own layer must stay selected even when the list
                      does not carry it, or a save would silently re-home it. */}
                  {draft.profileId !== '' && profiles.length > 0 && !chosenProfile && (
                    <option value={draft.profileId}>Profile #{draft.profileId}</option>
                  )}
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                      {p.is_default ? ' (Default)' : ''}
                    </option>
                  ))}
                </Select>
                <span className="mt-1 block text-[11px] text-text-faint">
                  {chosenProfile && !chosenProfile.is_default
                    ? `“${chosenProfile.name}” is assigned to ${chosenProfile.counts?.site_count ?? 0} site(s) and ${chosenProfile.counts?.device_count ?? 0} device(s); its rules run before lower layers.`
                    : 'Default-layer rules run last: any device/site profile rule can out-rank them.'}
                </span>
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-text-dim">Vendor</span>
                <Select
                  value={draft.vendor}
                  onChange={(e) => set('vendor', e.target.value)}
                 
                >
                  {VENDOR_OPTIONS.map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </Select>
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-text-dim">Device</span>
                <Select
                  value={draft.deviceId}
                  onChange={(e) => set('deviceId', e.target.value)}
                 
                >
                  <option value="">Any device</option>
                  {devices
                    .filter(
                      (d) =>
                        !d.retired_at ||
                        (rule?.device_id != null && String(rule.device_id) === String(d.id)),
                    )
                    .map((d) => (
                      <option key={d.id} value={d.id}>
                        {deviceOptionLabel(d)}
                      </option>
                    ))}
                </Select>
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-text-dim">Site</span>
                <Select
                  value={draft.siteId}
                  onChange={(e) => set('siteId', e.target.value)}
                 
                >
                  <option value="">Any site</option>
                  {sites.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </Select>
              </label>
            </div>
            <p className="text-[11px] leading-relaxed text-text-faint">
              Profile decides the layer (Default &lt; Site &lt; Device). Vendor/device/site narrow the
              rule within that layer.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">
                Temporary rule (hours, blank = permanent)
              </span>
              <Input mono
                type="number"
                min={1}
                max={8760}
                value={draft.expiresHours}
                onChange={(e) => set('expiresHours', e.target.value)}
                placeholder="e.g. 24"
               
              />
              <span className="mt-1 block text-[11px] text-text-faint">
                The rule lifts by itself after this many hours.
              </span>
            </label>
            {!isAlert && (
              <p className="self-center text-[11px] leading-relaxed text-text-faint">
                A suppress rule only mutes: alert type, severity, grouping, cooldown and the
                notification policy do not apply to it.
              </p>
            )}
            {isAlert && (
              <>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-text-dim">
                    Notification policy
                  </span>
                  <Select
                    value={draft.policyId}
                    onChange={(e) => set('policyId', e.target.value)}
                  >
                    <option value="">Device&apos;s resolved policy</option>
                    {policies.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </Select>
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-text-dim">Alert type</span>
                  {typeFamilies.length > 0 ? (
                    <Select
                      value={draft.alertType}
                      onChange={(e) => set('alertType', e.target.value)}
                    >
                      <option value="">Default (LOG_RULE_MATCH / FLOW_RULE_MATCH by source)</option>
                      {/* A stored type the registry does not list stays selected:
                          dropping it would blank alert_type on the next save. */}
                      {draft.alertType !== '' && !alertTypeListed && (
                        <option value={draft.alertType}>{draft.alertType}</option>
                      )}
                      {typeFamilies.map(([family, types]) => (
                        <optgroup key={family} label={family}>
                          {types.map((info) => (
                            <option key={info.type} value={info.type}>
                              {info.type}
                            </option>
                          ))}
                        </optgroup>
                      ))}
                    </Select>
                  ) : (
                    // The registry did not load: a typed name is better than
                    // no way to set the type at all.
                    <Input mono
                      type="text"
                      value={draft.alertType}
                      onChange={(e) => set('alertType', e.target.value)}
                      placeholder="LOG_RULE_MATCH (default)"
                    />
                  )}
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-text-dim">Severity</span>
                  <Select
                    value={draft.severity}
                    onChange={(e) => set('severity', e.target.value)}
                  >
                    {SEVERITIES.map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </Select>
                </label>
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-text-dim">
                    Group by field
                  </span>
                  <Input mono
                    type="text"
                    list="event-rule-fields"
                    value={draft.groupBy}
                    onChange={(e) => set('groupBy', e.target.value)}
                    placeholder="srcip (rate-limit per source)"
                  />
                </label>
                {/* The spike detector paces its own episodes and ignores a
                    per-rule cooldown, so the field would be a dead knob there. */}
                {draft.source !== 'spike' && (
                  <label className="block">
                    <span className="mb-1 block text-xs font-medium text-text-dim">
                      Cooldown (minutes)
                    </span>
                    <Input mono
                      type="number"
                      min={0}
                      value={draft.cooldown}
                      onChange={(e) => set('cooldown', e.target.value)}
                      placeholder="inherit"
                    />
                  </label>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {tab === 'match' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-xs font-semibold text-text">Match conditions</div>
              <p className="text-[11px] text-text-faint">
                An empty condition list matches everything — unusual for an alert rule.
              </p>
            </div>
            <label className="inline-flex items-center gap-2 text-[11px] text-text-dim">
              <input
                type="checkbox"
                checked={draft.advanced}
                onChange={(e) => {
                  const advanced = e.target.checked;
                  if (advanced) {
                    setDraft((d) => ({ ...d, advanced: true, rawMatch: buildMatch(d) }));
                  } else {
                    const parsed = parseMatch(draft.rawMatch);
                    setDraft((d) => ({
                      ...d,
                      advanced: false,
                      joiner: parsed.joiner,
                      rows: parsed.rows.length
                        ? parsed.rows
                        : [{ field: '', op: 'contains', value: '' }],
                    }));
                  }
                }}
              />
              Advanced raw JSON
            </label>
          </div>

          {draft.advanced ? (
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">
                Match expression (JSON)
              </span>
              <Textarea  className="p-3 font-mono text-[11px]"
                rows={12}
                value={draft.rawMatch}
                onChange={(e) => set('rawMatch', e.target.value)}
                spellCheck={false}
                
                placeholder='{"op":"and","conditions":[{"op":"eq","field":"src_ip","value":"198.51.100.9"}]}'
              />
              <span className="mt-1 block text-[11px] text-text-faint">
                Ops: and, or, eq, neq, contains, not_contains, regex, in, gt, lt, exists.
              </span>
            </label>
          ) : (
            <>
              <div className="flex items-center gap-2 text-[11px] text-text-dim">
                {/*
                  The select had a `<span>Match</span>` beside it, which is
                  not a label: the control had no accessible name at all.
                  The text and the control are now wrapped together, so the
                  association is implicit.
                */}
                <label className="inline-flex items-center gap-2">
                  <span>Match</span>
                  <select
                    value={draft.joiner}
                    onChange={(e) => set('joiner', e.target.value as 'and' | 'or')}
                    className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-offset-2 focus-visible:outline-accent"
                  >
                    <option value="and">ALL of</option>
                    <option value="or">ANY of</option>
                  </select>
                </label>
                <span>the following conditions</span>
              </div>

              <div className="space-y-2">
                {draft.rows.map((row, idx) => (
                  <div
                    key={idx}
                    className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_1.4fr_auto] gap-2 rounded-lg border border-border bg-bg-panel/40 p-2"
                  >
                    <input
                      list="event-rule-fields"
                      value={row.field}
                      onChange={(e) =>
                        setDraft((d) => ({
                          ...d,
                          rows: d.rows.map((r, i) =>
                            i === idx ? { ...r, field: e.target.value } : r,
                          ),
                        }))
                      }
                      aria-label={`Condition ${idx + 1} field`}
                      placeholder="field (srcip…)"
                      className="rounded border border-border bg-bg-panel px-2 py-1.5 font-mono text-[11px] text-text"
                    />
                    <select
                      value={row.op}
                      aria-label={`Condition ${idx + 1} operator`}
                      onChange={(e) =>
                        setDraft((d) => ({
                          ...d,
                          rows: d.rows.map((r, i) =>
                            i === idx ? { ...r, op: e.target.value } : r,
                          ),
                        }))
                      }
                      className="rounded border border-border bg-bg-panel px-2 py-1.5 text-[11px] text-text"
                    >
                      {OPS.map(([value, label]) => (
                        <option key={value} value={value}>
                          {label}
                        </option>
                      ))}
                    </select>
                    <input
                      value={row.value}
                      aria-label={`Condition ${idx + 1} value`}
                      disabled={row.op === 'exists'}
                      onChange={(e) =>
                        setDraft((d) => ({
                          ...d,
                          rows: d.rows.map((r, i) =>
                            i === idx ? { ...r, value: e.target.value, values: undefined } : r,
                          ),
                        }))
                      }
                      placeholder={row.op === 'in' ? 'a, b, c' : 'value'}
                      className="rounded border border-border bg-bg-panel px-2 py-1.5 font-mono text-[11px] text-text disabled:opacity-40"
                    />
                    <button
                      type="button"
                      aria-label="Remove condition"
                      disabled={draft.rows.length === 1}
                      onClick={() =>
                        setDraft((d) => ({
                          ...d,
                          rows:
                            d.rows.length === 1
                              ? d.rows
                              : d.rows.filter((_, i) => i !== idx),
                        }))
                      }
                      className="rounded border border-border bg-bg-panel p-1.5 text-text-dim hover:text-sig-crit-text disabled:opacity-40"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>

              <button
                type="button"
                onClick={() =>
                  setDraft((d) => ({
                    ...d,
                    rows: [...d.rows, { field: '', op: 'contains', value: '' }],
                  }))
                }
                className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
              >
                <Plus className="h-3.5 w-3.5" />
                Add condition
              </button>

              <pre className="overflow-x-auto rounded-lg border border-border bg-bg-panel p-3 font-mono text-[10px] text-text-dim">
                {matchJson || '(matches every event)'}
              </pre>
            </>
          )}
        </div>
      )}

      {tab === 'dampen' && (
        <div className="space-y-4">
          {!showDampen && (
            <div className="rounded-lg border border-border bg-bg-panel/40 p-3 text-xs text-text-dim">
              {isAlert ? (
                <>
                  Dampening applies to state, metric and spike rules. A{' '}
                  <span className="font-mono">{draft.source}</span> rule carries no per-source
                  dampening — scope it with conditions and a cooldown instead.
                </>
              ) : (
                'A suppress rule mutes its matches, so there is nothing to dampen.'
              )}
            </div>
          )}

          {showDampen && draft.source === 'state' && (
            <p className="text-[11px] leading-relaxed text-text-dim">
              State alerts fire <span className="font-semibold">once per outage</span> and stay
              silent while the link is down — even after you acknowledge — until it recovers and
              drops again. These settings control re-alerting when a link flaps up and down.
            </p>
          )}
          {showDampen && draft.source === 'state' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-text-dim">
                  Alert immediately if up for at least (minutes)
                </span>
                <Input mono
                  type="number"
                  value={draft.minUpMinutes}
                  onChange={(e) => set('minUpMinutes', e.target.value)}
                  placeholder="60 (default)"
                 
                />
                <span className="mt-1 block text-[11px] text-text-faint">
                  A link that was healthy this long before dropping is a genuine new outage —
                  alert right away, bypassing the daily cap. Blank uses the default (60).
                </span>
              </label>
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-text-dim">
                  Max alerts per day while flapping
                </span>
                <Input mono
                  type="number"
                  value={draft.dailyCap}
                  onChange={(e) => set('dailyCap', e.target.value)}
                  placeholder="1"
                 
                />
                <span className="mt-1 block text-[11px] text-text-faint">
                  Rapid up/down cycles collapse to at most this many alerts per 24 h. 0 = no cap
                  (alert every outage). Blank uses the default (1).
                </span>
              </label>
            </div>
          )}

          {showDampen && draft.source === 'metric' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-text-dim">Mode</span>
                <Select
                  value={draft.metricMode}
                  onChange={(e) => set('metricMode', e.target.value)}
                 
                >
                  <option value="static">Static threshold</option>
                  <option value="zscore">Z-score vs own baseline</option>
                </Select>
              </label>
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-text-dim">
                  Threshold (blank = inherit)
                </span>
                <Input mono
                  type="number"
                  value={draft.threshold}
                  onChange={(e) => set('threshold', e.target.value)}
                 
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-text-dim">
                  Clear threshold (hysteresis)
                </span>
                <Input mono
                  type="number"
                  value={draft.clearThreshold}
                  onChange={(e) => set('clearThreshold', e.target.value)}
                 
                />
              </label>
              {draft.metricMode === 'zscore' && (
                <label className="block">
                  <span className="mb-1 block text-xs font-medium text-text-dim">Z-score K</span>
                  <Input mono
                    type="number"
                    value={draft.zscoreK}
                    onChange={(e) => set('zscoreK', e.target.value)}
                    placeholder="3"
                  />
                </label>
              )}
            </div>
          )}

          {showDampen && draft.source === 'spike' && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-text-dim">Std-dev K</span>
                <Input mono
                  type="number"
                  value={draft.stddevK}
                  onChange={(e) => set('stddevK', e.target.value)}
                  placeholder="3"
                 
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-text-dim">
                  Sustain (minutes)
                </span>
                <Input mono
                  type="number"
                  value={draft.minDuration}
                  onChange={(e) => set('minDuration', e.target.value)}
                  placeholder="15"
                 
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-xs font-medium text-text-dim">
                  Floor (Mbps, 0 disables)
                </span>
                <Input mono
                  type="number"
                  value={draft.minThroughput}
                  onChange={(e) => set('minThroughput', e.target.value)}
                 
                />
              </label>
            </div>
          )}

          <pre className="overflow-x-auto rounded-lg border border-border bg-bg-panel p-3 font-mono text-[10px] text-text-dim">
            {buildDampen(draft) || '(no dampening)'}
          </pre>
        </div>
      )}

      {tab === 'preview' && (
        <div className="space-y-4">
          {previewNote ? (
            <div className="rounded-lg border border-border bg-bg-panel/40 p-3 text-xs leading-relaxed text-text-dim">
              {previewNote}
            </div>
          ) : (
            <>
              <p className="text-xs text-text-dim">
                Tests the match expression against up to {RULE_PREVIEW_LIMIT} recent syslog
                messages (the last 24 h) using the device vendor the live engine would use. Nothing
                is saved.
              </p>
              {!matchJson.trim() && (
                <p className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-xs text-sig-warn-text">
                  Add at least one condition first — a rule with no conditions matches every
                  message.
                </p>
              )}
              <button
                type="button"
                disabled={previewing || !matchJson.trim() || !previewGate.allowed}
                title={previewGate.reason}
                onClick={runPreview}
                className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3.5 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:opacity-50"
              >
                <FlaskConical className="h-3.5 w-3.5" />
                {previewing ? 'Scanning…' : 'Run preview'}
              </button>
            </>
          )}

          {/* A result scanned for a syslog rule says nothing about a live-only source. */}
          {preview && !previewNote && (
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-2">
                <div className="rounded-lg border border-border bg-bg-panel p-3">
                  <div className="text-[10px] uppercase text-text-faint">Scanned</div>
                  <div className="font-mono text-sm text-text">{preview.scanned ?? 0}</div>
                </div>
                <div className="rounded-lg border border-border bg-bg-panel p-3">
                  <div className="text-[10px] uppercase text-text-faint">Matched</div>
                  <div className="font-mono text-sm text-accent">{preview.matched ?? 0}</div>
                </div>
                <div className="rounded-lg border border-border bg-bg-panel p-3">
                  <div className="text-[10px] uppercase text-text-faint">Rate</div>
                  <div className="font-mono text-sm text-sig-warn-text">
                    {((Number(preview.rate) || 0) * 100).toFixed(1)}%
                  </div>
                </div>
              </div>
              {Array.isArray(preview.samples) && preview.samples.length > 0 && (
                <div>
                  <div className="mb-1 text-xs font-semibold text-text">Sample matches</div>
                  <ul className="space-y-1">
                    {preview.samples.slice(0, RULE_PREVIEW_SAMPLE_LIMIT).map((s: string, i: number) => (
                      <li
                        key={i}
                        className="truncate rounded border border-border bg-bg-panel px-2 py-1 font-mono text-[10px] text-text-dim"
                        title={s}
                      >
                        {s}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {typeof preview.note === 'string' && preview.note && (
                <p className="text-[11px] text-text-faint">{preview.note}</p>
              )}
            </div>
          )}
        </div>
      )}

      <ConfirmDialog
        open={confirmSuppress}
        onOpenChange={(open) => !open && setConfirmSuppress(false)}
        title={rule ? 'Save this suppress rule?' : 'Create this suppress rule?'}
        description="A suppress rule silences every matching alert in its scope. Run the preview first to confirm the scope."
        confirmLabel={rule ? 'Save suppress rule' : 'Create suppress rule'}
        destructive
        pending={saving}
        onConfirm={() => void persist()}
      />
    </SlideOverDrawer>
  );
}
