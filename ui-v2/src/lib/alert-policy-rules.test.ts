import { describe, expect, it } from 'vitest';
import {
  alertRulesChanged,
  buildAlertRulesPayload,
  mergeDraftRows,
  typesFromStoredRules,
  draftRowsFromRules,
  hasStormSources,
  hasThresholdFields,
  triFrom,
  triValue,
  unrenderedRules,
  type AlertRuleRow,
  type StoredAlertRule,
} from './alert-policy-rules';

const TYPES = [
  { type: 'CPU_HIGH', family: 'Metrics', description: 'CPU usage above threshold' },
  { type: 'SFLOW_SECURITY_DIGEST', family: 'Flow Security', description: 'Storm rollup' },
  { type: 'HA_MEMBER_DOWN', family: 'High Availability', description: 'Member down' },
];

function row(overrides: Partial<AlertRuleRow> = {}): AlertRuleRow {
  return {
    alert_type: 'CPU_HIGH',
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
    ...overrides,
  };
}

describe('tri-state channels', () => {
  it('maps the stored pointer to the three states', () => {
    expect(triFrom(true)).toBe('on');
    expect(triFrom(false)).toBe('off');
    expect(triFrom(null)).toBe('inherit');
    expect(triFrom(undefined)).toBe('inherit');
  });

  it('maps the three states back to the pointer', () => {
    expect(triValue('on')).toBe(true);
    expect(triValue('off')).toBe(false);
    expect(triValue('inherit')).toBeNull();
  });
});

describe('which fields apply', () => {
  it('gives the threshold cells to the metric types', () => {
    expect(hasThresholdFields('CPU_HIGH')).toBe(true);
    expect(hasThresholdFields('SESSIONS_HIGH')).toBe(true);
    expect(hasThresholdFields('HA_MEMBER_DOWN')).toBe(false);
  });

  it('keeps the threshold cells for a type that already carries one', () => {
    expect(hasThresholdFields('INTERFACE_ERRORS', { alert_type: 'INTERFACE_ERRORS', threshold: 12 })).toBe(
      true,
    );
    expect(
      hasThresholdFields('INTERFACE_ERRORS', { alert_type: 'INTERFACE_ERRORS', clear_threshold: 8 }),
    ).toBe(true);
  });

  it('gives storm_sources to the digest type only', () => {
    expect(hasStormSources('SFLOW_SECURITY_DIGEST')).toBe(true);
    expect(hasStormSources('SFLOW_SECURITY')).toBe(false);
  });
});

describe('draftRowsFromRules', () => {
  it('seeds one row per registry type, in registry order', () => {
    const rows = draftRowsFromRules(TYPES, []);
    expect(rows.map((r) => r.alert_type)).toEqual([
      'CPU_HIGH',
      'SFLOW_SECURITY_DIGEST',
      'HA_MEMBER_DOWN',
    ]);
  });

  it('reads the stored values, including a zero storm_sources', () => {
    const stored: StoredAlertRule[] = [
      {
        alert_type: 'SFLOW_SECURITY_DIGEST',
        severity: 'warning',
        storm_sources: 0,
        cooldown_minutes: 30,
        notify_slack: false,
      },
    ];
    const rows = draftRowsFromRules(TYPES, stored);
    const digest = rows[1];
    expect(digest.severity).toBe('warning');
    // 0 is a real value here (disable the digest), not "blank".
    expect(digest.stormSources).toBe('0');
    expect(digest.cooldown).toBe('30');
    expect(digest.notifySlack).toBe('off');
  });
});

describe('buildAlertRulesPayload', () => {
  it('sends the handler field names', () => {
    const payload = buildAlertRulesPayload(
      [
        row({
          severity: 'critical',
          threshold: '90',
          clearThreshold: '80',
          zscoreK: '3',
          notifyEmail: 'on',
          notifySlack: 'off',
          cooldown: '15',
        }),
      ],
      [],
    );
    expect(payload[0]).toMatchObject({
      alert_type: 'CPU_HIGH',
      enabled: true,
      severity: 'critical',
      threshold: 90,
      clear_threshold: 80,
      mode: 'static',
      zscore_k: 3,
      notify_email: true,
      notify_slack: false,
      notify_discord: null,
      notify_webhook: null,
      cooldown_minutes: 15,
      storm_sources: null,
    });
  });

  it('leaves a blank cooldown inheriting and a blank threshold at zero', () => {
    // Severity set, so the row is written; the other cells stay blank.
    const payload = buildAlertRulesPayload([row({ severity: 'warning' })], []);
    expect(payload[0].cooldown_minutes).toBeNull();
    expect(payload[0].threshold).toBe(0);
    expect(payload[0].clear_threshold).toBe(0);
    expect(payload[0].zscore_k).toBe(0);
  });

  it('keeps a storm_sources of 0 (disable) instead of turning it into inherit', () => {
    const payload = buildAlertRulesPayload(
      [row({ alert_type: 'SFLOW_SECURITY_DIGEST', stormSources: '0' })],
      [],
    );
    expect(payload[0].storm_sources).toBe(0);
  });

  it('carries a stored threshold through an untouched save', () => {
    // The cells are shown for a type that already carries a threshold, so the
    // draft is seeded with it and the payload sends it back unchanged.
    const stored: StoredAlertRule[] = [
      { alert_type: 'INTERFACE_ERRORS', threshold: 12, clear_threshold: 8, mode: 'zscore', zscore_k: 4 },
    ];
    const rows = draftRowsFromRules(
      [{ type: 'INTERFACE_ERRORS', family: 'Interfaces & VPN', description: '' }],
      stored,
    );
    const payload = buildAlertRulesPayload(rows, stored);
    expect(payload[0]).toMatchObject({
      threshold: 12,
      clear_threshold: 8,
      mode: 'zscore',
      zscore_k: 4,
    });
  });

  it('carries a rule whose alert type the registry no longer lists through the save', () => {
    const stored: StoredAlertRule[] = [
      { alert_type: 'LEGACY_TYPE', severity: 'warning', threshold: 5 },
    ];
    const payload = buildAlertRulesPayload([row({ severity: 'critical' })], stored);
    expect(payload).toHaveLength(2);
    expect(payload[1]).toMatchObject({ alert_type: 'LEGACY_TYPE', severity: 'warning' });
    // The blank CPU_HIGH row adds nothing; the unlisted rule still survives.
    expect(buildAlertRulesPayload([row()], stored)).toEqual([
      { alert_type: 'LEGACY_TYPE', severity: 'warning', threshold: 5 },
    ]);
  });
});

describe('unrenderedRules', () => {
  it('lists the rules the table cannot show', () => {
    const stored: StoredAlertRule[] = [
      { alert_type: 'CPU_HIGH' },
      { alert_type: 'LEGACY_TYPE' },
    ];
    expect(unrenderedRules(TYPES, stored).map((r) => r.alert_type)).toEqual(['LEGACY_TYPE']);
  });
});

describe('an untouched save changes nothing', () => {
  const stored: StoredAlertRule[] = [
    {
      alert_type: 'CPU_HIGH',
      enabled: true,
      severity: 'critical',
      threshold: 85,
      clear_threshold: 0,
      mode: 'static',
      zscore_k: 0,
      notify_email: null,
      notify_slack: false,
      notify_discord: null,
      notify_webhook: null,
      cooldown_minutes: 0,
      storm_sources: null,
    },
    // A row with nothing set still exists for the engine (RuleMatched).
    { alert_type: 'HA_MEMBER_DOWN', enabled: true, severity: '', mode: 'static' },
  ];

  it('writes no row for a type the policy has no rule for', () => {
    const payload = buildAlertRulesPayload(draftRowsFromRules(TYPES, []), []);
    expect(payload).toEqual([]);
    expect(alertRulesChanged(payload, [])).toBe(false);
    expect(alertRulesChanged(payload, null)).toBe(false);
  });

  it('round-trips the stored rows and adds none', () => {
    const payload = buildAlertRulesPayload(draftRowsFromRules(TYPES, stored), stored);
    expect(payload.map((rule) => rule.alert_type).sort()).toEqual(['CPU_HIGH', 'HA_MEMBER_DOWN']);
    expect(alertRulesChanged(payload, stored)).toBe(false);
  });

  it('keeps a stored row that has nothing set instead of deleting it', () => {
    const payload = buildAlertRulesPayload(draftRowsFromRules(TYPES, stored), stored);
    expect(payload.find((rule) => rule.alert_type === 'HA_MEMBER_DOWN')).toBeDefined();
  });

  it('drops a stored rule the operator removed, and only that one', () => {
    const rows = draftRowsFromRules(TYPES, stored).map((r) =>
      r.alert_type === 'HA_MEMBER_DOWN' ? { ...r, removed: true } : r,
    );
    const payload = buildAlertRulesPayload(rows, stored);
    expect(payload.map((rule) => rule.alert_type)).toEqual(['CPU_HIGH']);
    expect(alertRulesChanged(payload, stored)).toBe(true);
  });

  it('keeps the removal mark when the type list arrives late', () => {
    const rows = draftRowsFromRules(TYPES, stored).map((r) =>
      r.alert_type === 'CPU_HIGH' ? { ...r, removed: true } : r,
    );
    const merged = mergeDraftRows(TYPES, stored, rows);
    expect(merged.find((r) => r.alert_type === 'CPU_HIGH')?.removed).toBe(true);
  });

  it('sees an edit, a new row and a carried-through row', () => {
    const rows = draftRowsFromRules(TYPES, stored).map((r) =>
      r.alert_type === 'CPU_HIGH' ? { ...r, threshold: '90' } : r,
    );
    expect(alertRulesChanged(buildAlertRulesPayload(rows, stored), stored)).toBe(true);

    const added = draftRowsFromRules(TYPES, stored).map((r) =>
      r.alert_type === 'SFLOW_SECURITY_DIGEST' ? { ...r, stormSources: '0' } : r,
    );
    const addedPayload = buildAlertRulesPayload(added, stored);
    expect(addedPayload).toHaveLength(3);
    expect(alertRulesChanged(addedPayload, stored)).toBe(true);

    // No rows rendered at all (registry missing): everything is carried through.
    const carried = buildAlertRulesPayload([], stored);
    expect(alertRulesChanged(carried, stored)).toBe(false);
  });
});

describe('rows when the type list changes', () => {
  it('keeps an edited row and adds rows for types that appear', () => {
    const edited = [row({ alert_type: 'CPU_HIGH', threshold: '77' })];
    const merged = mergeDraftRows(TYPES, [{ alert_type: 'HA_MEMBER_DOWN', severity: 'info' }], edited);
    expect(merged.map((r) => r.alert_type)).toEqual(TYPES.map((t) => t.type));
    expect(merged[0].threshold).toBe('77');
    expect(merged[2].severity).toBe('info');
  });

  it('falls back to the types that already have a rule', () => {
    expect(typesFromStoredRules(null)).toEqual([]);
    expect(typesFromStoredRules([{ alert_type: 'CPU_HIGH' }]).map((t) => t.type)).toEqual([
      'CPU_HIGH',
    ]);
  });
});
