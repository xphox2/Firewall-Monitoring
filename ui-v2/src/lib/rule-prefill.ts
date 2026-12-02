/**
 * The one-shot hand-off from the Alerts page to the Event Rules editor.
 *
 * The legacy console built a rule from an alert in two steps: the Alerts page
 * asked the server for a suggestion and then STASHED it in `sessionStorage`
 * under `fwmon_rule_prefill`, and the Event Rules page picked it up on open
 * and opened the editor pre-filled (cmd/api/static/js/admin-main.js:2251-2275
 * writes it, cmd/api/static/js/admin-event-rules.js:94-130 reads it).
 *
 * The editor is the REVIEW step: the operator sees the rule - its matcher,
 * its scope, the layer it lands in - and decides whether to save it. The V2
 * console posted the suggestion straight to `POST /admin/api/event-rules`,
 * so a rule was created from a button, with no review and no explanation of
 * what it would silence.
 *
 * The stash shape is the legacy one, so the consumer knows what to expect:
 *
 *   {
 *     action: 'suppress' | 'alert',
 *     rule?:  { ...the rule the editor opens with },
 *     editId?: the id of the rule that fired, for the "customize" path,
 *     scope_warning?: the layering caveat the server reported,
 *   }
 *
 * `ack_alert_id` rides on the rule: a suppress rule drops the source only
 * from the next cycle, so the alert is acknowledged when the rule is saved
 * (F3). The legacy console did the same.
 */

/** The sessionStorage key the legacy console used. */
export const RULE_PREFILL_KEY = 'fwmon_rule_prefill';

/** What the editor should do with the stashed rule. */
export type RulePrefillAction = 'suppress' | 'alert';

/**
 * A rule the editor can open with.
 *
 * The fields mirror the EventRule create payload the editor POSTs; the
 * extra ones (`suggested_name`, `expires_hours`, `ack_alert_id`) are the
 * hand-off's own.
 */
export interface RulePrefillRule {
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
  suggested_name?: string;
  expires_hours?: number;
  profile_id?: number;
  profile_name?: string;
  /** The alert to acknowledge once the rule is saved. */
  ack_alert_id?: number;
}

/** The stash the Alerts page leaves for the Event Rules editor. */
export interface RulePrefill {
  action: RulePrefillAction;
  /** The rule the editor opens with, for the "new rule" paths. */
  rule?: RulePrefillRule;
  /** The id of the rule that fired, for the "customize" path. */
  editId?: number;
  /** The layering caveat the server reported, shown by the editor. */
  scope_warning?: string;
}

/** The server's answer to `GET /admin/api/alerts/:id/suggested-rule`. */
export interface SuggestedRuleResult {
  supported: boolean;
  rule?: RulePrefillRule | null;
  reason?: string;
  alternative?: string;
  effect?: string;
  existing_rule_id?: number | null;
  scope_warning?: string;
}

/**
 * Write the stash.
 *
 * Returns false when the browser refuses the write (a private-mode quota,
 * a full storage) - the caller then has to fall back to something else
 * rather than pretend the hand-off worked.
 */
export function storeRulePrefill(prefill: RulePrefill): boolean {
  try {
    window.sessionStorage.setItem(RULE_PREFILL_KEY, JSON.stringify(prefill));
    return true;
  } catch {
    return false;
  }
}

/**
 * Read the stash and clear it.
 *
 * The stash is ONE-SHOT: the editor consumes it, so a reload does not open
 * the editor again with a stale rule.
 */
export function takeRulePrefill(): RulePrefill | null {
  try {
    const raw = window.sessionStorage.getItem(RULE_PREFILL_KEY);
    if (!raw) return null;
    window.sessionStorage.removeItem(RULE_PREFILL_KEY);
    const parsed = JSON.parse(raw) as RulePrefill;
    if (!parsed || typeof parsed !== 'object') return null;
    if (parsed.action !== 'suppress' && parsed.action !== 'alert') return null;
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Put the stash back.
 *
 * The editor keeps it when its own lookup failed, so the next visit opens
 * the pre-filled editor instead of silently dropping the hand-off.
 */
export function keepRulePrefill(prefill: RulePrefill): boolean {
  return storeRulePrefill(prefill);
}

/**
 * The stash for "Suppress with a rule".
 *
 * The suggestion is copied as it stands and the alert id rides along: the
 * suppress rule only takes effect from the next cycle, so the open alert is
 * acknowledged when the rule is saved.
 */
export function buildSuppressPrefill(
  alertId: number,
  suggestion: SuggestedRuleResult,
): RulePrefill {
  const prefill: RulePrefill = { action: 'suppress' };
  if (suggestion.rule) {
    prefill.rule = { ...suggestion.rule, ack_alert_id: alertId };
  }
  if (suggestion.scope_warning) prefill.scope_warning = suggestion.scope_warning;
  return prefill;
}

/**
 * The stash for "Customize with a rule".
 *
 * When the alert was fired by a rule, that rule is opened - not a
 * near-duplicate of it. The suggestion still carries the matcher, so the
 * editor can show what would change.
 */
export function buildCustomizePrefill(
  alertId: number,
  suggestion: SuggestedRuleResult,
): RulePrefill {
  const prefill: RulePrefill = { action: 'alert' };
  if (suggestion.existing_rule_id) {
    prefill.editId = suggestion.existing_rule_id;
  } else if (suggestion.rule) {
    prefill.rule = { ...suggestion.rule };
  }
  if (suggestion.scope_warning) prefill.scope_warning = suggestion.scope_warning;
  void alertId;
  return prefill;
}

/**
 * The stash for "Suppress source".
 *
 * A temporary (24 h) flow-security rule that matches exactly this source
 * address. A per-source alert is acknowledged when the rule is saved; a
 * STORM digest is not, because acknowledging it would drop the digest's
 * OTHER offenders off the open queue.
 */
export function buildSuppressSourcePrefill(
  alertId: number | null,
  source: string,
  isDigest: boolean,
): RulePrefill {
  const rule: RulePrefillRule = {
    source: 'flow_security',
    action: 'suppress',
    match_json: JSON.stringify({ op: 'eq', field: 'source_ip', value: source }),
    suggested_name: `Suppress ${source}`,
    expires_hours: 24,
  };
  if (!isDigest && alertId !== null) rule.ack_alert_id = alertId;
  return { action: 'suppress', rule };
}

/**
 * Whether an alert type carries a per-source offender list.
 *
 * Only the consolidated sFlow security alerts do: a digest groups many
 * offenders under one alert, and the others name one source.
 */
export function isSuppressibleAlertType(alertType: string | undefined | null): boolean {
  return alertType === 'SFLOW_SECURITY' || alertType === 'SFLOW_SECURITY_DIGEST';
}

/**
 * Whether an alert type is a storm digest.
 *
 * A digest groups many sources, so it is never acknowledged as a whole.
 */
export function isDigestAlertType(alertType: string | undefined | null): boolean {
  return alertType === 'SFLOW_SECURITY_DIGEST';
}
