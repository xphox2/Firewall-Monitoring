import { describe, expect, it } from 'vitest';
import { matchSummary, pickRuleForType, ruleExpiry, ruleMatchesFilter } from './event-rule-list';
import type { EventRuleRecord } from './event-rule';

const rule = (over: Partial<EventRuleRecord>): EventRuleRecord => ({
  id: 1,
  name: 'r',
  enabled: true,
  priority: 100,
  source: 'syslog',
  action: 'alert',
  ...over,
});

describe('matchSummary', () => {
  it('reads an empty expression as "any" and broken JSON as "invalid"', () => {
    expect(matchSummary('')).toBe('any');
    expect(matchSummary(undefined)).toBe('any');
    expect(matchSummary('{not json')).toBe('invalid');
  });

  it('summarizes leaves and groups', () => {
    expect(matchSummary('{"op":"eq","field":"srcip","value":"198.51.100.9"}')).toBe(
      'srcip eq 198.51.100.9',
    );
    expect(matchSummary('{"op":"exists","field":"user"}')).toBe('user exists');
    expect(matchSummary('{"op":"in","field":"level","values":["alert","crit"]}')).toBe(
      'level in [alert,crit]',
    );
    expect(
      matchSummary(
        '{"op":"and","conditions":[{"op":"eq","field":"a","value":1},{"op":"or","conditions":[{"op":"exists","field":"b"},{"op":"lt","field":"c","value":2}]}]}',
      ),
    ).toBe('(a eq 1 AND (b exists OR c lt 2))');
  });
});

describe('ruleExpiry', () => {
  const now = Date.parse('2026-01-10T00:00:00Z');
  it('is permanent without an expiry', () => {
    expect(ruleExpiry(null, now)).toEqual({ kind: 'permanent' });
  });
  it('is expired at or after the expiry', () => {
    expect(ruleExpiry('2026-01-09T23:00:00Z', now)).toEqual({ kind: 'expired' });
  });
  it('counts minutes, hours and days', () => {
    expect(ruleExpiry('2026-01-10T00:12:00Z', now)).toEqual({ kind: 'in', label: '12m' });
    expect(ruleExpiry('2026-01-10T03:00:00Z', now)).toEqual({ kind: 'in', label: '3h' });
    expect(ruleExpiry('2026-01-13T00:00:00Z', now)).toEqual({ kind: 'in', label: '3d' });
  });
});

describe('ruleMatchesFilter', () => {
  it('applies each chip', () => {
    const suppress = rule({ action: 'suppress' });
    const temp = rule({ expires_at: '2026-01-10T00:00:00Z' });
    const off = rule({ enabled: false });
    expect(ruleMatchesFilter(suppress, 'suppress')).toBe(true);
    expect(ruleMatchesFilter(suppress, 'alert')).toBe(false);
    expect(ruleMatchesFilter(temp, 'temp')).toBe(true);
    expect(ruleMatchesFilter(rule({}), 'temp')).toBe(false);
    expect(ruleMatchesFilter(off, 'disabled')).toBe(true);
    expect(ruleMatchesFilter(off, 'all')).toBe(true);
  });
});

describe('pickRuleForType', () => {
  const rules = [
    rule({ id: 1, alert_type: 'CPU_HIGH', profile_id: 0, seed_version: 2, priority: 900 }),
    rule({ id: 2, alert_type: 'CPU_HIGH', profile_id: 1, priority: 10 }),
    rule({ id: 3, alert_type: 'CPU_HIGH', profile_id: 5, action: 'suppress', priority: 1 }),
    rule({ id: 4, alert_type: 'CPU_HIGH', profile_id: 5, priority: 50 }),
    rule({ id: 5, alert_type: 'DISK_HIGH', profile_id: 1 }),
  ];

  it("prefers the current profile's own rule, an alert rule before a suppress rule", () => {
    expect(pickRuleForType(rules, 'CPU_HIGH', 5, 1)?.id).toBe(4);
  });

  it('falls back to the Default layer, shipped default first, unstamped rows included', () => {
    expect(pickRuleForType(rules, 'CPU_HIGH', 7, 1)?.id).toBe(1);
    expect(pickRuleForType(rules, 'CPU_HIGH', 1, 1)?.id).toBe(1);
  });

  it('returns null when no rule carries the type, and tolerates a null list', () => {
    expect(pickRuleForType(rules, 'MEMORY_HIGH', 5, 1)).toBeNull();
    expect(pickRuleForType(null, 'CPU_HIGH', 5, 1)).toBeNull();
  });
});
