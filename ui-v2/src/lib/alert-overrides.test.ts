import { describe, expect, it } from 'vitest';
import {
  overrideMetric,
  overrideScopeLabel,
  overrideShadowed,
  overrideValue,
  sortOverrides,
  type AlertOverrideRow,
} from './alert-overrides';

const row = (over: Partial<AlertOverrideRow>): AlertOverrideRow => ({
  scope: 'device',
  scope_id: 1,
  scope_name: 'fw-01',
  alert_type: 'CPU_HIGH',
  kind: 'threshold',
  value: 90,
  ...over,
});

describe('override labels', () => {
  it('names the scopes', () => {
    expect(overrideScopeLabel('policy')).toBe('Profile');
    expect(overrideScopeLabel('rule')).toBe('Event Rule');
    expect(overrideScopeLabel('event_profile')).toBe('Event Profile');
    expect(overrideScopeLabel('other')).toBe('other');
  });

  it('names the metric, the off-switches and a custom rule', () => {
    expect(overrideMetric(row({}))).toEqual({ text: 'CPU', disabled: false });
    expect(overrideMetric(row({ kind: 'disabled', alert_type: '' }))).toEqual({
      text: 'All alerts disabled',
      disabled: true,
    });
    expect(
      overrideMetric(row({ kind: 'disabled', scope: 'event_profile', alert_type: 'VPN_DOWN' })),
    ).toEqual({ text: 'VPN_DOWN toggled off', disabled: true });
    expect(overrideMetric(row({ kind: 'custom', scope: 'rule' })).text).toBe('Custom metric rule');
  });
});

describe('overrideValue', () => {
  it('adds % to the percentage metrics and groups session counts', () => {
    expect(overrideValue(row({ value: 87.456 }))).toBe('87.46%');
    expect(overrideValue(row({ alert_type: 'SESSIONS_HIGH', value: 1250000 }))).toBe('1,250,000');
  });
  it('shows a custom value bare and a disabled row as a dash', () => {
    expect(overrideValue(row({ kind: 'custom', value: 12.5 }))).toBe('12.5');
    expect(overrideValue(row({ kind: 'disabled', value: null }))).toBe('—');
  });
  it('is blank without a value', () => {
    expect(overrideValue(row({ value: null }))).toBe('');
  });
});

describe('overrideShadowed', () => {
  it('flags only a threshold row an event rule out-ranks', () => {
    expect(overrideShadowed(row({ shadowed_by_rule: true }))).toBe(true);
    expect(overrideShadowed(row({}))).toBe(false);
    expect(overrideShadowed(row({ kind: 'disabled', shadowed_by_rule: true }))).toBe(false);
  });
});

describe('sortOverrides', () => {
  it('orders by scope, then name, and tolerates a null list', () => {
    const sorted = sortOverrides([
      row({ scope: 'rule', scope_name: 'a' }),
      row({ scope: 'event_profile', scope_name: 'a' }),
      row({ scope: 'device', scope_name: 'b' }),
      row({ scope: 'device', scope_name: 'a' }),
      row({ scope: 'site', scope_name: 'z' }),
    ]);
    expect(sorted.map((r) => `${r.scope}:${r.scope_name}`)).toEqual([
      'device:a',
      'device:b',
      'site:z',
      'rule:a',
      'event_profile:a',
    ]);
    expect(sortOverrides(null)).toEqual([]);
  });
});
