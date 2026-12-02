/**
 * Pure helpers for the event-rules table: the one-line match summary, the
 * temporary-rule countdown, the filter chips, and picking the rule a toggle
 * matrix row points at.
 */

import type { EventRuleRecord } from '@/lib/event-rule';

interface MatchNode {
  op?: string;
  field?: string;
  value?: unknown;
  values?: unknown[];
  conditions?: MatchNode[];
}

function summarizeNode(node: MatchNode | null | undefined): string {
  if (!node || !node.op) return '';
  if (node.op === 'and' || node.op === 'or') {
    const parts = (node.conditions ?? []).map(summarizeNode);
    return `(${parts.join(` ${node.op.toUpperCase()} `)})`;
  }
  if (node.op === 'exists') return `${node.field} exists`;
  if (node.op === 'in') return `${node.field} in [${(node.values ?? []).join(',')}]`;
  return `${node.field} ${node.op} ${node.value == null ? '' : String(node.value)}`;
}

/** A rule's match expression on one line: "any", "invalid", or the tree. */
export function matchSummary(matchJson: string | undefined | null): string {
  if (!matchJson || !matchJson.trim()) return 'any';
  try {
    return summarizeNode(JSON.parse(matchJson) as MatchNode);
  } catch {
    return 'invalid';
  }
}

export type RuleExpiry =
  | { kind: 'permanent' }
  | { kind: 'expired' }
  | { kind: 'in'; label: string };

/** A temporary rule's remaining window ("3h", "2d", "12m"). */
export function ruleExpiry(expiresAt: string | null | undefined, now: number): RuleExpiry {
  if (!expiresAt) return { kind: 'permanent' };
  const ms = new Date(expiresAt).getTime() - now;
  if (!Number.isFinite(ms)) return { kind: 'permanent' };
  if (ms <= 0) return { kind: 'expired' };
  const hours = Math.round(ms / 3_600_000);
  if (hours >= 48) return { kind: 'in', label: `${Math.round(hours / 24)}d` };
  if (hours >= 1) return { kind: 'in', label: `${hours}h` };
  return { kind: 'in', label: `${Math.max(1, Math.round(ms / 60_000))}m` };
}

export type RuleFilter = 'all' | 'alert' | 'suppress' | 'temp' | 'disabled';

export const RULE_FILTERS: Array<[RuleFilter, string]> = [
  ['all', 'All'],
  ['alert', 'Alert'],
  ['suppress', 'Suppress'],
  ['temp', 'Temporary'],
  ['disabled', 'Disabled'],
];

export function ruleMatchesFilter(rule: EventRuleRecord, filter: RuleFilter): boolean {
  switch (filter) {
    case 'alert':
      return rule.action !== 'suppress';
    case 'suppress':
      return rule.action === 'suppress';
    case 'temp':
      return !!rule.expires_at;
    case 'disabled':
      return !rule.enabled;
    default:
      return true;
  }
}

/** The label of a rule source, as the editor names it. */
export const RULE_SOURCE_LABELS: Record<string, string> = {
  syslog: 'Syslog',
  flow: 'Flow',
  flow_security: 'Flow security',
  state: 'State',
  metric: 'Metric',
  spike: 'Traffic spike',
  trap: 'SNMP trap',
  device: 'Device health',
  any: 'Any source',
};

/**
 * The rule a toggle-matrix row's "Rule" shortcut opens.
 *
 * The CURRENT profile's own rule for the type comes first: it out-ranks the
 * Default layer, so editing the Default rule from inside a site or device
 * profile would change nothing there. Otherwise the Default profile's rule.
 * Within a profile: a shipped default first, then an alert rule, then the
 * lowest priority and id. Null means the shipped default was deleted.
 */
export function pickRuleForType(
  rules: EventRuleRecord[] | null | undefined,
  alertType: string,
  currentProfileId: number,
  defaultProfileId: number,
): EventRuleRecord | null {
  const pick = (profileId: number): EventRuleRecord | null => {
    const candidates = (rules ?? []).filter(
      (rule) =>
        (rule.profile_id || defaultProfileId) === profileId && rule.alert_type === alertType,
    );
    candidates.sort((a, b) => {
      const seed = ((b.seed_version ?? 0) > 0 ? 1 : 0) - ((a.seed_version ?? 0) > 0 ? 1 : 0);
      if (seed) return seed;
      const action = (b.action === 'alert' ? 1 : 0) - (a.action === 'alert' ? 1 : 0);
      if (action) return action;
      return a.priority - b.priority || a.id - b.id;
    });
    return candidates[0] ?? null;
  };
  const own =
    currentProfileId && currentProfileId !== defaultProfileId ? pick(currentProfileId) : null;
  return own ?? pick(defaultProfileId);
}
