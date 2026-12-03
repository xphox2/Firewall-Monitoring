import { describe, expect, it } from 'vitest';
import {
  foldDiff,
  groupObjectChanges,
  lineFoldKind,
  pairFoldKind,
  pairSplitRows,
  unifiedWordHighlights,
  volatileChipText,
  wordDiff,
  type LineRow,
  type ObjectChange,
} from './config-diff';

const change = (kind: string, severity: string, name: string): ObjectChange => ({
  path: `${kind}/${name}`,
  kind,
  name,
  op: 'modified',
  risk: { severity },
});

describe('groupObjectChanges', () => {
  const changes = [
    change('firewall.policy', 'critical', 'a'),
    change('system.admin', 'high', 'b'),
    change('firewall.policy', 'info', 'c'),
  ];

  it('groups by kind, tinted to the worst severity, in arrival order', () => {
    const groups = groupObjectChanges(changes, 'kind');
    expect(groups.map((g) => [g.label, g.worst, g.changes.length])).toEqual([
      ['firewall › policy', 'critical', 2],
      ['system › admin', 'high', 1],
    ]);
  });

  it('groups by severity', () => {
    const groups = groupObjectChanges(changes, 'severity');
    expect(groups.map((g) => [g.key, g.changes.length])).toEqual([
      ['critical', 1],
      ['high', 1],
      ['info', 1],
    ]);
  });

  it('keeps the case of a dotted kind', () => {
    const [group] = groupObjectChanges([change('OPNsense.Swanctl.Connection', 'info', 'x')], 'kind');
    expect(group!.label).toBe('OPNsense › Swanctl › Connection');
  });
});

describe('wordDiff', () => {
  it('marks only the changed words', () => {
    const pair = wordDiff('set srcaddr "lan" "dmz"', 'set srcaddr "lan" "wan"');
    expect(pair?.old.filter((t) => t.changed).map((t) => t.text)).toEqual(['dmz']);
    expect(pair?.new.filter((t) => t.changed).map((t) => t.text)).toEqual(['wan']);
    // The tokens put back together are the line.
    expect(pair?.new.map((t) => t.text).join('')).toBe('set srcaddr "lan" "wan"');
  });

  it('draws different lines plain', () => {
    expect(wordDiff('config system global', 'end')).toBeNull();
    expect(wordDiff('', 'x')).toBeNull();
    expect(wordDiff('x'.repeat(600), 'y'.repeat(600))).toBeNull();
    expect(wordDiff('same line', 'same line')).toBeNull();
  });
});

const row = (op: LineRow['op'], text: string, vname?: string): LineRow => ({ op, text, a: 0, b: 0, vname });

describe('unifiedWordHighlights', () => {
  it('pairs a delete run with the insert run after it', () => {
    const rows = [row('equal', 'edit 1'), row('delete', 'set action deny'), row('insert', 'set action accept')];
    const marks = unifiedWordHighlights(rows);
    expect([...marks.keys()]).toEqual([1, 2]);
    expect(marks.get(2)!.filter((t) => t.changed).map((t) => t.text)).toEqual(['accept']);
  });
});

describe('foldDiff', () => {
  const equal = (n: number) => Array.from({ length: n }, (_, i) => row('equal', `same ${i}`));

  it('keeps two context lines on each side and folds the middle', () => {
    const rows = [row('delete', 'x'), ...equal(10), row('insert', 'y')];
    const out = foldDiff(rows, lineFoldKind, (r) => r.vname, true);
    expect(out.map((o) => o.type)).toEqual(['item', 'item', 'item', 'fold', 'item', 'item', 'item']);
    const fold = out[3];
    expect(fold?.type === 'fold' && fold.items.length).toBe(6);
  });

  it('draws a short run whole, and everything when not hiding', () => {
    const rows = [row('delete', 'x'), ...equal(4), row('insert', 'y')];
    expect(foldDiff(rows, lineFoldKind, (r) => r.vname, true).every((o) => o.type === 'item')).toBe(true);
    const long = [row('delete', 'x'), ...equal(10)];
    expect(foldDiff(long, lineFoldKind, (r) => r.vname, false)).toHaveLength(11);
  });

  it('needs no context before a change at the start of the file', () => {
    const rows = [...equal(6), row('insert', 'y')];
    const out = foldDiff(rows, lineFoldKind, (r) => r.vname, true);
    expect(out.map((o) => o.type)).toEqual(['fold', 'item', 'item', 'item']);
  });

  it('collapses a volatile-only run into one chip naming the patterns', () => {
    const rows = [
      row('insert', 'y'),
      row('volatile', 'set iv 1', 'iv'),
      row('volatile', 'set iv 2', 'iv'),
      row('volatile', 'saved 3', 'saved-at'),
      row('insert', 'z'),
    ];
    const out = foldDiff(rows, lineFoldKind, (r) => r.vname, false);
    expect(out.map((o) => o.type)).toEqual(['item', 'volatile', 'item']);
    const chip = out[1];
    expect(chip?.type === 'volatile' && volatileChipText(chip.items.length, chip.names)).toBe(
      '3 volatile lines suppressed (iv, saved-at)',
    );
  });

  it('folds split pairs the same way', () => {
    const pairs = pairSplitRows([row('delete', 'x'), row('insert', 'y'), ...equal(8)]);
    const out = foldDiff(pairs, pairFoldKind, (p) => p.vname, true);
    expect(out.map((o) => o.type)).toEqual(['item', 'item', 'item', 'fold']);
  });
});
