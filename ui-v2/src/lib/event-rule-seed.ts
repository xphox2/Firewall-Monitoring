/**
 * Opening the event-rule editor on a NEW rule that is already filled in.
 *
 * Two things hand the editor a rule to review before it is saved:
 *
 *  - the Alerts page, which stashes a suggested suppress / customize rule in
 *    sessionStorage (`fwmon_rule_prefill`, see lib/rule-prefill.ts);
 *  - the toggle matrix, which re-creates a deleted shipped default rule from
 *    `GET /admin/api/event-rules/template?alert_type=`.
 *
 * Both are "a rule without an id". Nothing is saved until the operator
 * presses Create in the editor.
 */

import { draftFromRule, type Draft, type EventRuleRecord } from '@/lib/event-rule';

/** A rule to open the editor with. Every field is optional. */
export interface RuleSeed {
  name?: string;
  suggested_name?: string;
  description?: string;
  enabled?: boolean;
  source?: string;
  action?: string;
  alert_type?: string;
  device_id?: number | null;
  site_id?: number | null;
  vendor_scope?: string;
  priority?: number;
  match_json?: string;
  dampen_json?: string;
  severity?: string;
  group_by?: string;
  cooldown_minutes?: number | null;
  policy_id?: number | null;
  profile_id?: number;
  /** A temporary rule: how long it lives, counted from the save. */
  expires_hours?: number;
  /** The alert to acknowledge once the rule is created. */
  ack_alert_id?: number;
}

/** The stash the Alerts page leaves (the legacy console's shape). */
export interface RuleHandoff {
  action?: string;
  rule?: RuleSeed | null;
  editId?: number;
  scope_warning?: string;
}

/**
 * The seed for a hand-off from the Alerts page.
 *
 * The hand-off's own `action` wins over the suggestion's, the rule starts
 * enabled, and the suggested name is used. The suggester always names its
 * rule "Suppress …", so the customize path renames it.
 */
export function seedFromHandoff(handoff: RuleHandoff): RuleSeed {
  const seed: RuleSeed = { ...(handoff.rule ?? {}) };
  seed.action = handoff.action === 'alert' ? 'alert' : 'suppress';
  seed.enabled = true;
  let name = seed.suggested_name || seed.name || '';
  if (seed.action === 'alert' && name.startsWith('Suppress ')) {
    name = `Customize ${name.slice('Suppress '.length)}`;
  }
  seed.name = name;
  return seed;
}

/** The editor draft for a seed. */
export function draftFromSeed(seed: RuleSeed, defaultProfileId: string): Draft {
  const asRule: EventRuleRecord = {
    id: 0,
    name: seed.name ?? seed.suggested_name ?? '',
    description: seed.description ?? '',
    enabled: seed.enabled ?? true,
    priority: seed.priority ?? 100,
    source: seed.source || 'syslog',
    vendor_scope: seed.vendor_scope ?? '',
    device_id: seed.device_id ?? null,
    site_id: seed.site_id ?? null,
    match_json: seed.match_json ?? '',
    action: seed.action === 'suppress' ? 'suppress' : 'alert',
    alert_type: seed.alert_type ?? '',
    severity: seed.severity ?? '',
    group_by: seed.group_by ?? '',
    cooldown_minutes: seed.cooldown_minutes ?? null,
    policy_id: seed.policy_id ?? null,
    profile_id: seed.profile_id || undefined,
    dampen_json: seed.dampen_json ?? '',
  };
  const draft = draftFromRule(asRule, defaultProfileId);
  const hours = Number(seed.expires_hours);
  if (Number.isFinite(hours) && hours > 0) draft.expiresHours = String(hours);
  return draft;
}

interface ScopeLists {
  /** The devices the editor's Device select offers (active ones). */
  devices: Array<{ id: number; retired_at?: string | null }>;
  sites: Array<{ id: number }>;
  profiles: Array<{ id: number }>;
}

/**
 * What the editor could not pre-select.
 *
 * A select whose value has no matching option shows its first option, so a
 * seed scoped to a device the list does not offer would LOOK like "any
 * device". The scope is dropped from the draft instead (see `clearUnknownScope`)
 * and the operator is told to set it by hand.
 */
export function seedScopeProblems(seed: RuleSeed, lists: ScopeLists): string[] {
  const problems: string[] = [];
  if (seed.device_id && !lists.devices.some((d) => d.id === seed.device_id && !d.retired_at)) {
    problems.push(
      'Could not pre-select the device for this rule — set the scope manually before saving.',
    );
  } else if (seed.site_id && !lists.sites.some((s) => s.id === seed.site_id)) {
    problems.push(
      'Could not pre-select the site for this rule — set the scope manually before saving.',
    );
  }
  if (seed.profile_id && !lists.profiles.some((p) => p.id === seed.profile_id)) {
    problems.push(
      'Could not pre-select the suggested profile — pick the layer manually before saving.',
    );
  }
  return problems;
}

/** The seed with every scope the lists do not offer removed. */
export function clearUnknownScope(seed: RuleSeed, lists: ScopeLists): RuleSeed {
  const next: RuleSeed = { ...seed };
  if (next.device_id && !lists.devices.some((d) => d.id === next.device_id && !d.retired_at)) {
    next.device_id = null;
  }
  if (next.site_id && !lists.sites.some((s) => s.id === next.site_id)) next.site_id = null;
  if (next.profile_id && !lists.profiles.some((p) => p.id === next.profile_id)) {
    next.profile_id = undefined;
  }
  return next;
}
