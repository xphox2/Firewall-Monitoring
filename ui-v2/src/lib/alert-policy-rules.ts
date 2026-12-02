/**
 * The per-alert-type rules table of a notification profile.
 *
 * The server stores one `alert_rules` row per (policy, alert type) and
 * `PUT /admin/api/alert-policies/:id/rules` is a FULL REPLACE: it deletes
 * every rule of the policy and inserts the payload (internal/database/alerts.go
 * BatchUpsertAlertRules). Two consequences drive everything in this file:
 *
 *  1. the payload must carry every rule the policy is to keep — a rule whose
 *     alert type the registry no longer lists has to be carried through
 *     unchanged or a save silently deletes it;
 *  2. a field the table does not expose must be echoed back from the stored
 *     row, or the replace zeroes it.
 *
 * The wire shape is `models.AlertRule` exactly (internal/models/models.go):
 * threshold/clear_threshold/mode/zscore_k are plain numbers, while
 * notify_* / cooldown_minutes / storm_sources are POINTERS — a null there
 * means "inherit", and for storm_sources a non-null 0 means "disable"
 * (the opposite of cooldown_minutes, whose 0 also means inherit).
 */

import type { AlertTypeInfo } from '@/lib/event-profiles';

export type TriState = 'inherit' | 'on' | 'off';

export interface StoredAlertRule {
  alert_type: string;
  enabled?: boolean;
  severity?: string;
  threshold?: number | null;
  clear_threshold?: number | null;
  mode?: string | null;
  zscore_k?: number | null;
  notify_email?: boolean | null;
  notify_slack?: boolean | null;
  notify_discord?: boolean | null;
  notify_webhook?: boolean | null;
  cooldown_minutes?: number | null;
  storm_sources?: number | null;
}

/** One editable row of the rules table. */
export interface AlertRuleRow {
  alert_type: string;
  severity: string;
  threshold: string;
  clearThreshold: string;
  mode: string;
  zscoreK: string;
  notifyEmail: TriState;
  notifySlack: TriState;
  notifyDiscord: TriState;
  notifyWebhook: TriState;
  cooldown: string;
  stormSources: string;
  /**
   * The stored rule of this type is deleted by the next save.
   *
   * Blanking every cell is not the same thing: a stored row with nothing set
   * is still written back, and the alert engine reads a row's mere existence
   * (see buildAlertRulesPayload).
   */
  removed?: boolean;
}

/**
 * The alert types that carry a threshold.
 *
 * Only these have a meaningful "fire at" number: the server's global
 * threshold defaults exist for exactly the four metric types
 * (alerts.globalThresholdForType) and the z-score firing mode is defined
 * over the same family (alerts.IsMetricAlertType). Every other type is a
 * state (offline, link down, HA failover) or a count (archive lag, probe
 * lag), so a threshold cell for them would be a dead knob.
 *
 * A type that already carries a stored threshold keeps its cells even when it
 * is not one of these, so an existing value stays visible and editable.
 */
export const THRESHOLD_ALERT_TYPES = [
  'CPU_HIGH',
  'MEMORY_HIGH',
  'DISK_HIGH',
  'SESSIONS_HIGH',
  'TRAFFIC_SPIKE',
] as const;

/** The one type that carries the cross-source storm digest threshold. */
export const STORM_SOURCES_ALERT_TYPE = 'SFLOW_SECURITY_DIGEST';

export function hasThresholdFields(type: string, stored?: StoredAlertRule | null): boolean {
  if ((THRESHOLD_ALERT_TYPES as readonly string[]).includes(type)) return true;
  // A rule that already carries a threshold keeps its cells: the operator must
  // be able to see and change the value that is in effect.
  if (!stored) return false;
  return (
    (stored.threshold ?? 0) > 0 ||
    (stored.clear_threshold ?? 0) > 0 ||
    (stored.zscore_k ?? 0) > 0 ||
    (stored.mode ?? '') === 'zscore'
  );
}

export function hasStormSources(type: string): boolean {
  return type === STORM_SOURCES_ALERT_TYPE;
}

export function triFrom(value: boolean | null | undefined): TriState {
  if (value === true) return 'on';
  if (value === false) return 'off';
  return 'inherit';
}

export function triValue(state: TriState): boolean | null {
  if (state === 'on') return true;
  if (state === 'off') return false;
  return null;
}

/** A blank or unparsable number is 0 — the model stores a plain float. */
function numOrZero(raw: string): number {
  const value = Number(raw.trim());
  return Number.isFinite(value) ? value : 0;
}

/** A blank number is null — the model stores a POINTER there ("inherit"). */
function intOrNull(raw: string): number | null {
  const trimmed = raw.trim();
  if (trimmed === '') return null;
  const value = Number(trimmed);
  if (!Number.isFinite(value)) return null;
  return Math.trunc(value);
}

export function emptyAlertRuleRow(type: string): AlertRuleRow {
  return {
    alert_type: type,
    severity: '',
    threshold: '',
    clearThreshold: '',
    mode: 'static',
    zscoreK: '',
    notifyEmail: 'inherit',
    notifySlack: 'inherit',
    notifyDiscord: 'inherit',
    notifyWebhook: 'inherit',
    cooldown: '',
    stormSources: '',
  };
}

export function alertRuleRowFromStored(
  type: string,
  stored?: StoredAlertRule | null,
): AlertRuleRow {
  const row = emptyAlertRuleRow(type);
  if (!stored) return row;
  row.severity = stored.severity ?? '';
  row.threshold = stored.threshold ? String(stored.threshold) : '';
  row.clearThreshold = stored.clear_threshold ? String(stored.clear_threshold) : '';
  row.mode = stored.mode || 'static';
  row.zscoreK = stored.zscore_k ? String(stored.zscore_k) : '';
  row.notifyEmail = triFrom(stored.notify_email);
  row.notifySlack = triFrom(stored.notify_slack);
  row.notifyDiscord = triFrom(stored.notify_discord);
  row.notifyWebhook = triFrom(stored.notify_webhook);
  row.cooldown = stored.cooldown_minutes != null ? String(stored.cooldown_minutes) : '';
  row.stormSources = stored.storm_sources != null ? String(stored.storm_sources) : '';
  return row;
}

/** One row per registry alert type, seeded from the policy's stored rules. */
export function draftRowsFromRules(
  types: AlertTypeInfo[],
  stored: StoredAlertRule[] | null | undefined,
): AlertRuleRow[] {
  const byType = new Map((stored ?? []).map((rule) => [rule.alert_type, rule]));
  return (types ?? []).map((info) => alertRuleRowFromStored(info.type, byType.get(info.type)));
}

/**
 * The rule payload for one row.
 *
 * Fields the table does not expose for this type are echoed from the stored
 * row: the server's PUT is a full replace, so dropping them would zero a
 * value that is in effect.
 */
export function alertRulePayload(
  row: AlertRuleRow,
  previous?: StoredAlertRule | null,
): StoredAlertRule {
  const thresholdApplies = hasThresholdFields(row.alert_type, previous);
  return {
    alert_type: row.alert_type,
    // `enabled` is retired: per-type on/off authority moved to the event
    // profile toggles and the server force-trues the column on every write.
    enabled: true,
    severity: row.severity.trim(),
    threshold: thresholdApplies
      ? numOrZero(row.threshold)
      : (previous?.threshold ?? 0),
    clear_threshold: thresholdApplies
      ? numOrZero(row.clearThreshold)
      : (previous?.clear_threshold ?? 0),
    mode: thresholdApplies ? row.mode || 'static' : previous?.mode || 'static',
    zscore_k: thresholdApplies ? numOrZero(row.zscoreK) : (previous?.zscore_k ?? 0),
    notify_email: triValue(row.notifyEmail),
    notify_slack: triValue(row.notifySlack),
    notify_discord: triValue(row.notifyDiscord),
    notify_webhook: triValue(row.notifyWebhook),
    cooldown_minutes: intOrNull(row.cooldown),
    storm_sources: hasStormSources(row.alert_type)
      ? intOrNull(row.stormSources)
      : (previous?.storm_sources ?? null),
  };
}

/**
 * The full payload for `PUT /admin/api/alert-policies/:id/rules`.
 *
 * Rules whose alert type the registry does not list are invisible in the
 * table, but the server deletes every rule of the policy before inserting
 * the payload — so they are carried through unchanged instead of being
 * destroyed by a save.
 */
export function buildAlertRulesPayload(
  rows: AlertRuleRow[],
  stored: StoredAlertRule[] | null | undefined,
): StoredAlertRule[] {
  const byType = new Map((stored ?? []).map((rule) => [rule.alert_type, rule]));
  const rendered = new Set(rows.map((row) => row.alert_type));
  const payload: StoredAlertRule[] = [];
  for (const row of rows) {
    const previous = byType.get(row.alert_type);
    // A type with no stored rule and nothing set gets NO row. A row's mere
    // existence is read by the alert engine: ProcessTrap lets an info/notice
    // trap through when the policy has a rule for its type
    // (internal/alerts/alerts.go, `resolved.RuleMatched`). Writing a blank
    // row for every registry type on a save would opt the whole profile in.
    if (!previous && isBlankAlertRuleRow(row)) continue;
    // The operator removed the stored rule: the full replace drops it.
    if (row.removed) continue;
    payload.push(alertRulePayload(row, previous));
  }
  for (const rule of stored ?? []) {
    if (!rendered.has(rule.alert_type)) payload.push({ ...rule });
  }
  return payload;
}

/** True when the row sets nothing: every cell is blank / static / inherit. */
export function isBlankAlertRuleRow(row: AlertRuleRow): boolean {
  return (
    row.severity.trim() === '' &&
    numOrZero(row.threshold) === 0 &&
    numOrZero(row.clearThreshold) === 0 &&
    (row.mode || 'static') === 'static' &&
    numOrZero(row.zscoreK) === 0 &&
    row.notifyEmail === 'inherit' &&
    row.notifySlack === 'inherit' &&
    row.notifyDiscord === 'inherit' &&
    row.notifyWebhook === 'inherit' &&
    row.cooldown.trim() === '' &&
    row.stormSources.trim() === ''
  );
}

/** The fields the engine reads, in one canonical form, for comparison. */
function canonicalRule(rule: StoredAlertRule): string {
  return JSON.stringify([
    rule.alert_type,
    rule.severity ?? '',
    rule.threshold ?? 0,
    rule.clear_threshold ?? 0,
    rule.mode || 'static',
    rule.zscore_k ?? 0,
    rule.notify_email ?? null,
    rule.notify_slack ?? null,
    rule.notify_discord ?? null,
    rule.notify_webhook ?? null,
    rule.cooldown_minutes ?? null,
    rule.storm_sources ?? null,
  ]);
}

/**
 * Whether the payload differs from the stored rules.
 *
 * The PUT is a delete-all-then-insert, so an unchanged table is not sent at
 * all: opening a profile and saving it must leave its rules exactly as stored.
 */
export function alertRulesChanged(
  payload: StoredAlertRule[],
  stored: StoredAlertRule[] | null | undefined,
): boolean {
  const before = (stored ?? []).map(canonicalRule).sort();
  const after = payload.map(canonicalRule).sort();
  return before.length !== after.length || before.some((rule, i) => rule !== after[i]);
}

/**
 * The rows for a type list, keeping the rows already being edited.
 *
 * The registry can arrive after the drawer opened; rows the operator has
 * touched must survive that, and types that appear get a row from the store.
 */
export function mergeDraftRows(
  types: AlertTypeInfo[],
  stored: StoredAlertRule[] | null | undefined,
  rows: AlertRuleRow[],
): AlertRuleRow[] {
  const byType = new Map((stored ?? []).map((rule) => [rule.alert_type, rule]));
  const current = new Map(rows.map((row) => [row.alert_type, row]));
  return (types ?? []).map(
    (info) => current.get(info.type) ?? alertRuleRowFromStored(info.type, byType.get(info.type)),
  );
}

/**
 * The type list to edit when the registry request failed.
 *
 * The registry is readable by every role, so this is a network or server
 * error, not a permission. The types that already have a rule are known from
 * the policy itself and stay editable until a retry succeeds.
 */
export function typesFromStoredRules(
  stored: StoredAlertRule[] | null | undefined,
): AlertTypeInfo[] {
  return (stored ?? []).map((rule) => ({
    type: rule.alert_type,
    family: 'Types with a stored rule',
    description: '',
  }));
}

/** The rules of a policy that the registry does not list. */
export function unrenderedRules(
  types: AlertTypeInfo[],
  stored: StoredAlertRule[] | null | undefined,
): StoredAlertRule[] {
  const known = new Set((types ?? []).map((info) => info.type));
  return (stored ?? []).filter((rule) => !known.has(rule.alert_type));
}
