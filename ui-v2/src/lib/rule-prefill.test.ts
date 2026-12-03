import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import {
  RULE_PREFILL_KEY,
  buildCustomizePrefill,
  buildSuppressPrefill,
  buildSuppressSourcePrefill,
  isDigestAlertType,
  isSuppressibleAlertType,
  keepRulePrefill,
  takeRulePrefill,
  storeRulePrefill,
} from './rule-prefill';

/*
 * The tests run without a DOM, so the browser's sessionStorage is stood in
 * for by a map with the same four methods the module uses.
 */
function installSessionStorage() {
  const store = new Map<string, string>();
  (globalThis as unknown as { window: unknown }).window = {
    sessionStorage: {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => void store.set(key, String(value)),
      removeItem: (key: string) => void store.delete(key),
      clear: () => store.clear(),
    },
  };
}

describe('the rule prefill hand-off', () => {
  beforeEach(() => {
    installSessionStorage();
  });

  afterAll(() => {
    delete (globalThis as unknown as { window?: unknown }).window;
  });

  it('keeps the stash under a fixed key', () => {
    // The Alerts page writes it and the Event Rules page reads it, so the
    // name is a contract between the two.
    expect(RULE_PREFILL_KEY).toBe('fwmon_rule_prefill');
  });

  it('stores and takes the stash exactly once', () => {
    expect(storeRulePrefill({ action: 'suppress', rule: { source: 'syslog' } })).toBe(true);
    expect(window.sessionStorage.getItem(RULE_PREFILL_KEY)).not.toBeNull();
    const taken = takeRulePrefill();
    expect(taken?.action).toBe('suppress');
    expect(taken?.rule?.source).toBe('syslog');
    // One-shot: the editor consumed it.
    expect(takeRulePrefill()).toBeNull();
  });

  it('keeps the stash when the editor could not use it', () => {
    keepRulePrefill({ action: 'alert', editId: 9 });
    expect(takeRulePrefill()?.editId).toBe(9);
  });

  it('ignores a stash with an unknown action', () => {
    window.sessionStorage.setItem(RULE_PREFILL_KEY, JSON.stringify({ action: 'nope' }));
    expect(takeRulePrefill()).toBeNull();
  });
});

describe('buildSuppressPrefill', () => {
  it('carries the suggested rule and acknowledges the alert', () => {
    const prefill = buildSuppressPrefill(42, {
      supported: true,
      rule: { source: 'syslog', match_json: '{"op":"eq"}', suggested_name: 'Suppress it' },
    });
    expect(prefill.action).toBe('suppress');
    expect(prefill.rule?.ack_alert_id).toBe(42);
    expect(prefill.rule?.match_json).toBe('{"op":"eq"}');
  });

  it('carries the layering caveat', () => {
    const prefill = buildSuppressPrefill(42, {
      supported: true,
      rule: { source: 'syslog' },
      scope_warning: 'A profile out-layers this.',
    });
    expect(prefill.scope_warning).toBe('A profile out-layers this.');
  });
});

describe('buildCustomizePrefill', () => {
  it('opens the rule that fired', () => {
    const prefill = buildCustomizePrefill(42, {
      supported: true,
      existing_rule_id: 9,
      rule: { source: 'syslog' },
    });
    expect(prefill.action).toBe('alert');
    expect(prefill.editId).toBe(9);
    expect(prefill.rule).toBeUndefined();
  });

  it('falls back to the suggested rule when no rule fired', () => {
    const prefill = buildCustomizePrefill(42, {
      supported: true,
      rule: { source: 'metric' },
    });
    expect(prefill.action).toBe('alert');
    expect(prefill.editId).toBeUndefined();
    expect(prefill.rule?.source).toBe('metric');
  });
});

describe('buildSuppressSourcePrefill', () => {
  it('builds a temporary 24h flow-security rule for the source', () => {
    const prefill = buildSuppressSourcePrefill(42, '203.0.113.5', false);
    expect(prefill.action).toBe('suppress');
    expect(prefill.rule?.source).toBe('flow_security');
    expect(prefill.rule?.expires_hours).toBe(24);
    expect(prefill.rule?.suggested_name).toBe('Suppress 203.0.113.5');
    expect(JSON.parse(prefill.rule?.match_json ?? '{}')).toEqual({
      op: 'eq',
      field: 'source_ip',
      value: '203.0.113.5',
    });
    expect(prefill.rule?.ack_alert_id).toBe(42);
  });

  it('does not acknowledge a storm digest', () => {
    const prefill = buildSuppressSourcePrefill(42, '203.0.113.5', true);
    expect(prefill.rule?.ack_alert_id).toBeUndefined();
  });
});

describe('the alert types that carry offenders', () => {
  it('knows the consolidated security alerts', () => {
    expect(isSuppressibleAlertType('SFLOW_SECURITY')).toBe(true);
    expect(isSuppressibleAlertType('SFLOW_SECURITY_DIGEST')).toBe(true);
    expect(isSuppressibleAlertType('CPU_HIGH')).toBe(false);
  });

  it('knows the storm digest', () => {
    expect(isDigestAlertType('SFLOW_SECURITY_DIGEST')).toBe(true);
    expect(isDigestAlertType('SFLOW_SECURITY')).toBe(false);
  });
});
