/**
 * The inheritance hint under each threshold of a device or site alert
 * override.
 *
 * An override form shows what the operator TYPED; it does not show what will
 * actually fire. A blank threshold inherits from the site, the notification
 * profile or the global settings, an event rule can set or suppress the
 * metric altogether, and a maintenance window silences it for now. V1 wrote
 * that under every threshold from `GET /admin/api/alert-config/effective`
 * (cmd/api/static/js/admin-common.js — renderAlertInheritanceHints), and V2
 * showed a bare "Inherit" placeholder.
 *
 * The response shape is the server's
 * (internal/api/handlers/handlers_alert_policies.go —
 * effectiveAlertConfigPayload): `effective.threshold`, `effective.mode`,
 * `effective.in_maintenance`, and `provenance.threshold` (the layer the
 * value came from), `provenance.alerts_disabled`,
 * `provenance.suppressed_by_rule`, `provenance.rule_name`.
 */

import {
  formatAlertThreshold,
  type EffectiveAlertConfig,
} from './effective-policy';

/** The four metric alert types the effective endpoint resolves. */
export const INHERITANCE_ALERT_TYPES = [
  'CPU_HIGH',
  'MEMORY_HIGH',
  'DISK_HIGH',
  'SESSIONS_HIGH',
] as const;

export type InheritanceAlertType = (typeof INHERITANCE_ALERT_TYPES)[number];

/** The override field each alert type belongs to. */
export const INHERITANCE_FIELD: Record<
  'cpu_threshold' | 'memory_threshold' | 'disk_threshold' | 'session_threshold',
  InheritanceAlertType
> = {
  cpu_threshold: 'CPU_HIGH',
  memory_threshold: 'MEMORY_HIGH',
  disk_threshold: 'DISK_HIGH',
  session_threshold: 'SESSIONS_HIGH',
};

const LAYER_NAMES: Record<string, string> = {
  global: 'Global',
  policy: 'Policy',
  site: 'Site',
  device: 'Device',
};

export interface InheritanceHint {
  text: string;
  /** How the hint is styled: a plain note, an override, a rule, or silenced. */
  tone: 'plain' | 'override' | 'rule' | 'disabled';
}

/** The query string of the effective-config request for one alert type. */
export function effectiveConfigQuery(
  scope: 'device' | 'site',
  id: number,
  alertType: InheritanceAlertType,
): string {
  return `alert_type=${encodeURIComponent(alertType)}&${scope === 'device' ? 'device_id' : 'site_id'}=${id}`;
}

/**
 * The hint for one threshold.
 *
 * `thisLayer` is the layer the form edits ('device' or 'site'), so a value
 * that comes from that layer reads "Overridden here". The order of the
 * checks is V1's: a disabled scope, a maintenance window and a suppressing
 * rule each mean NOTHING fires, whatever the threshold says.
 */
export function inheritanceHint(
  config: EffectiveAlertConfig | null | undefined,
  thisLayer: 'device' | 'site',
  alertType: InheritanceAlertType,
): InheritanceHint | null {
  // Only an answer in the server's shape: anything else (an empty list from
  // a proxy, say) is not "no threshold set".
  if (!config || typeof config !== 'object' || Array.isArray(config)) return null;
  if (!config.effective && !config.provenance) return null;
  const eff = config.effective ?? {};
  const prov = config.provenance ?? {};

  if (prov.alerts_disabled) {
    return { text: 'Alerts disabled for this scope', tone: 'disabled' };
  }
  if (eff.in_maintenance) {
    return { text: 'In a maintenance window — alerts suppressed now', tone: 'disabled' };
  }
  if (prov.suppressed_by_rule) {
    return { text: `Suppressed by rule “${prov.rule_name || 'rule'}”`, tone: 'rule' };
  }

  // In zscore mode the fire point is baseline + K·σ with this value as a
  // floor, so the static number alone is not "the value that fires".
  const zscore = eff.mode === 'zscore';
  const suffix = zscore ? ' · zscore (floor)' : '';
  const value = formatAlertThreshold(alertType, eff.threshold);

  if (prov.threshold === 'rule') {
    return { text: `Set by rule “${prov.rule_name || 'rule'}”: ${value}${suffix}`, tone: 'rule' };
  }
  if (!eff.threshold && !zscore) {
    // A static threshold of 0 never fires; "inherits 0%" would read as a
    // configured value.
    return { text: 'No threshold set — won’t fire', tone: 'plain' };
  }
  if (prov.threshold === thisLayer) {
    return { text: `Overridden here: ${value}${suffix}`, tone: 'override' };
  }
  const layer = LAYER_NAMES[prov.threshold ?? ''] || prov.threshold || 'default';
  return { text: `Inherits ${value} from ${layer}${suffix}`, tone: 'plain' };
}
