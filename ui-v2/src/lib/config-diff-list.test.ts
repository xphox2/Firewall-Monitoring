import { describe, expect, it } from 'vitest';
import {
  SMALL_CHANGE_SET,
  changeOpenByDefault,
  changedByCell,
  compareHint,
  defaultCompareSelection,
  lastVerifiedAt,
  lineDiffWithheld,
  qualityTone,
  severityCounts,
  sortObjectChanges,
  volatileLegend,
  withheldReason,
  type ConfigDiffData,
  type ObjectChange,
  type RevisionMeta,
} from './config-diff';

const change = (overrides: Partial<ObjectChange> = {}): ObjectChange => ({
  path: 'firewall/policy/10',
  kind: 'policy',
  name: 'Allow web',
  op: 'modified',
  attrs: [],
  risk: { severity: 'info' },
  ...overrides,
});

const diff = (lineDiff: ConfigDiffData['line_diff'], extra: Partial<ConfigDiffData> = {}): ConfigDiffData => ({
  from: { id: 1, timestamp: '2026-10-01T00:00:00Z' },
  to: { id: 2, timestamp: '2026-10-02T00:00:00Z' },
  vendor: 'fortigate',
  summary: { added: 0, removed: 0, modified: 0, max_severity: '' },
  object_changes: [],
  line_diff: lineDiff,
  ...extra,
});

describe('sortObjectChanges', () => {
  it('puts the worst severity first, then orders by kind and name', () => {
    const input = [
      change({ name: 'b', kind: 'policy', risk: { severity: 'info' } }),
      change({ name: 'z', kind: 'admin', risk: { severity: 'critical' } }),
      change({ name: 'a', kind: 'policy', risk: { severity: 'info' } }),
      change({ name: 'm', kind: 'address', risk: { severity: 'info' } }),
      change({ name: 'h', kind: 'vpn', risk: { severity: 'high' } }),
      change({ name: 'q', kind: 'vpn', risk: { severity: 'medium' } }),
    ];
    expect(sortObjectChanges(input).map((c) => c.name)).toEqual(['z', 'h', 'q', 'm', 'a', 'b']);
  });

  it('does not reorder the list it was given', () => {
    const input = [change({ name: 'b' }), change({ name: 'a' })];
    sortObjectChanges(input);
    expect(input.map((c) => c.name)).toEqual(['b', 'a']);
  });

  it('reads a null list (a Go nil slice) as empty', () => {
    expect(sortObjectChanges(null)).toEqual([]);
  });

  it('sorts a change with no classification last', () => {
    const unclassified = change({ name: 'u', risk: undefined as unknown as ObjectChange['risk'] });
    const high = change({ name: 'h', risk: { severity: 'high' } });
    expect(sortObjectChanges([unclassified, high]).map((c) => c.name)).toEqual(['h', 'u']);
  });
});

describe('changeOpenByDefault', () => {
  const long = [1, 2, 3, 4].map((i) => ({ key: `k${i}`, old: 'a', new: 'b' }));

  it('opens every change of a small set', () => {
    expect(changeOpenByDefault(change({ attrs: long }), SMALL_CHANGE_SET)).toBe(true);
  });

  it('opens a security-relevant change in a large set', () => {
    for (const severity of ['critical', 'high', 'medium']) {
      expect(changeOpenByDefault(change({ attrs: long, risk: { severity } }), 500)).toBe(true);
    }
  });

  it('keeps a long cosmetic change closed in a large set', () => {
    expect(changeOpenByDefault(change({ attrs: long }), 500)).toBe(false);
  });

  it('opens a short change even in a large set', () => {
    expect(changeOpenByDefault(change({ attrs: long.slice(0, 3) }), 500)).toBe(true);
  });
});

describe('severityCounts', () => {
  it('counts per severity and files the unknown ones under info', () => {
    expect(
      severityCounts([
        change({ risk: { severity: 'critical' } }),
        change({ risk: { severity: 'critical' } }),
        change({ risk: { severity: 'medium' } }),
        change({ risk: { severity: 'weird' } }),
        change(),
      ]),
    ).toEqual({ critical: 2, high: 0, medium: 1, info: 2 });
  });
});

describe('lineDiffWithheld', () => {
  it('is true for zero rows with the truncated flag', () => {
    const withheld = diff({ rows: [], added: 0, removed: 0, truncated: true, note: 'Masking unverified.' });
    expect(lineDiffWithheld(withheld)).toBe(true);
    expect(withheldReason(withheld)).toBe('Masking unverified.');
  });

  it('is true when the server sent null rows (a Go nil slice)', () => {
    const withheld = diff({
      rows: null as unknown as ConfigDiffData['line_diff']['rows'],
      added: 0,
      removed: 0,
      truncated: true,
    });
    expect(lineDiffWithheld(withheld)).toBe(true);
    // No note: the console still explains itself rather than staying silent.
    expect(withheldReason(withheld)).toMatch(/withheld/);
  });

  it('is false for a real empty diff: that one may say "no differences"', () => {
    expect(lineDiffWithheld(diff({ rows: [], added: 0, removed: 0 }))).toBe(false);
  });

  it('is false for a diff that was cut short but still has rows', () => {
    expect(
      lineDiffWithheld(
        diff({ rows: [{ op: 'insert', text: 'x', a: 0, b: 1 }], added: 1, removed: 0, truncated: true }),
      ),
    ).toBe(false);
  });
});

describe('volatileLegend', () => {
  const patterns = [
    { name: 'enc-iv', description: 'Encrypted values are re-salted on every backup', regex: 'ENC .*' },
    { name: '', description: 'nameless' },
  ];

  it('names the patterns only when a line was really suppressed', () => {
    const quiet = diff({ rows: [{ op: 'equal', text: 'x', a: 1, b: 1 }], added: 0, removed: 0 }, {
      volatile_patterns: patterns,
    });
    expect(volatileLegend(quiet)).toEqual([]);

    const noisy = diff(
      { rows: [{ op: 'volatile', text: 'set password ENC abc', a: 0, b: 4, vname: 'enc-iv' }], added: 0, removed: 0 },
      { volatile_patterns: patterns },
    );
    expect(volatileLegend(noisy).map((p) => p.name)).toEqual(['enc-iv']);
  });

  it('survives a null pattern list', () => {
    const noisy = diff(
      { rows: [{ op: 'volatile', text: 'x', a: 0, b: 1 }], added: 0, removed: 0 },
      { volatile_patterns: null },
    );
    expect(volatileLegend(noisy)).toEqual([]);
  });
});

describe('qualityTone', () => {
  it('makes a masked or suspect backup stand out', () => {
    expect(qualityTone('masked')).toBe('crit');
    expect(qualityTone('suspect')).toBe('crit');
    expect(qualityTone('unknown')).toBe('muted');
    expect(qualityTone('full')).toBe('ok');
    expect(qualityTone(undefined)).toBe('ok');
  });
});

describe('lastVerifiedAt', () => {
  it('uses the verification time when the revision has one', () => {
    expect(
      lastVerifiedAt({ timestamp: '2026-10-01T00:00:00Z', last_verified_at: '2026-10-05T00:00:00Z' }),
    ).toBe('2026-10-05T00:00:00Z');
  });

  it("falls back to the revision's own time for an empty or unset (Go zero) value", () => {
    expect(lastVerifiedAt({ timestamp: '2026-10-01T00:00:00Z' })).toBe('2026-10-01T00:00:00Z');
    expect(
      lastVerifiedAt({ timestamp: '2026-10-01T00:00:00Z', last_verified_at: '0001-01-01T00:00:00Z' }),
    ).toBe('2026-10-01T00:00:00Z');
  });
});

describe('changedByCell', () => {
  const base: RevisionMeta = { id: 1, timestamp: '2026-10-01T00:00:00Z' };

  it('shows the admin and the method', () => {
    expect(changedByCell({ ...base, changed_by: 'alice', change_method: 'GUI' })).toEqual({
      text: 'alice',
      method: 'GUI',
      outOfBand: false,
    });
  });

  it('warns only when attribution was checked and matched nobody', () => {
    expect(changedByCell({ ...base, attribution_checked: true, attributed: false }).outOfBand).toBe(true);
    // Checked and matched, but the name is missing: not a warning.
    expect(changedByCell({ ...base, attribution_checked: true, attributed: true }).outOfBand).toBe(false);
    // Never checked: not a warning.
    expect(changedByCell(base)).toEqual({ text: '—', outOfBand: false });
  });
});

describe('compareHint', () => {
  const rev = (id: number, hash?: string): RevisionMeta => ({
    id,
    timestamp: '2026-10-01T00:00:00Z',
    normalized_checksum: hash,
  });

  it('asks for two revisions', () => {
    expect(compareHint(null, null)).toMatch(/Pick two revisions/);
    expect(compareHint(rev(1), null)).toMatch(/Pick two revisions/);
  });

  it('says so when both ends are the same revision', () => {
    expect(compareHint(rev(4), rev(4))).toMatch(/the same/);
  });

  it('names the two revisions', () => {
    expect(compareHint(rev(3, 'aa'), rev(5, 'bb'))).toBe('Comparing rev #3 → rev #5');
  });

  it('warns up-front when the two share a normalized hash', () => {
    expect(compareHint(rev(3, 'aa'), rev(5, 'aa'))).toMatch(/same normalized hash/);
    // Two revisions with NO hash are not "the same".
    expect(compareHint(rev(3), rev(5))).toBe('Comparing rev #3 → rev #5');
  });
});

describe('defaultCompareSelection', () => {
  it('compares the newest revision against the one before it', () => {
    const list = [9, 7, 4].map((id) => ({ id, timestamp: '2026-10-01T00:00:00Z' }));
    expect(defaultCompareSelection(list)).toEqual({ from: 7, to: 9 });
  });

  it('has nothing to select with fewer than two revisions', () => {
    expect(defaultCompareSelection([{ id: 1, timestamp: '2026-10-01T00:00:00Z' }])).toBeNull();
    expect(defaultCompareSelection(null)).toBeNull();
  });
});
