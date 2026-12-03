export type DiffSeverity = 'info' | 'medium' | 'high' | 'critical';

export interface RevisionMeta {
  id: number;
  timestamp: string;
  checksum?: string;
  normalized_checksum?: string;
  trigger_source?: string;
  backup_quality?: string;
  changed_by?: string;
  change_method?: string;
  attributed?: boolean;
  attribution_checked?: boolean;
  /** When this configuration state was first captured. */
  first_seen_at?: string;
  /** The last poll or syslog event that confirmed the device still holds it. */
  last_verified_at?: string;
  /** How many polls / syslog events confirmed this state. */
  verify_count?: number;
  /** The size of the stored config text, in bytes. */
  length?: number;
}

export interface AttrDelta {
  key: string;
  old: string;
  new: string;
}

export interface ObjectChange {
  path: string;
  kind: string;
  name: string;
  op: 'added' | 'removed' | 'modified' | string;
  attrs?: AttrDelta[];
  risk: {
    severity: DiffSeverity | string;
    category?: string;
    summary?: string;
    compliance_tags?: string[];
  };
}

export interface VolatilePattern {
  name: string;
  description?: string;
  regex?: string;
}

export type LineOp = 'equal' | 'delete' | 'insert' | 'volatile';

export interface LineRow {
  op: LineOp;
  text: string;
  a: number;
  b: number;
  vname?: string;
}

export interface ConfigDiffData {
  from: RevisionMeta;
  to: RevisionMeta;
  vendor: string;
  /**
   * The patterns the vendor's normalizer treats as noise
   * (internal/configdiff/normalize.go — VolatilePattern: name, description,
   * regex). The server sends OBJECTS, not names.
   */
  volatile_patterns?: VolatilePattern[] | null;
  object_changes?: ObjectChange[];
  summary: {
    added: number;
    removed: number;
    modified: number;
    max_severity: DiffSeverity | string;
    impact?: string;
  };
  line_diff: {
    rows: LineRow[];
    added: number;
    removed: number;
    truncated?: boolean;
    note?: string;
  };
}

export const DIFF_SEVERITIES: DiffSeverity[] = ['critical', 'high', 'medium', 'info'];

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  info: 3,
};

export function severityRank(severity: string | undefined): number {
  return SEVERITY_ORDER[severity ?? ''] ?? 4;
}

export function changeCount(diff: ConfigDiffData): number {
  return diff.summary.added + diff.summary.removed + diff.summary.modified;
}

export interface DiffVerdict {
  tone: 'ok' | 'info' | 'warn' | 'crit';
  label: string;
  detail: string;
}

/** Human verdict for the diff header. Never claims "no changes" from counts alone. */
export function diffVerdict(diff: ConfigDiffData): DiffVerdict {
  const objects = changeCount(diff);
  const lines = diff.line_diff.added + diff.line_diff.removed;
  // The server fails CLOSED when it cannot verify secret masking: it withholds
  // the rows but reports zero counts. Never render that as "No changes".
  const withheld = Boolean(diff.line_diff.truncated) && lines === 0;
  const withheldNote =
    diff.line_diff.note ||
    'The server withheld the diff (truncated or masking could not be verified).';
  if (withheld && objects === 0) {
    return { tone: 'warn', label: 'Diff incomplete', detail: withheldNote };
  }
  if (objects === 0) {
    if (lines === 0) {
      return {
        tone: 'ok',
        label: 'No changes',
        detail: 'The two revisions are equivalent after normalization.',
      };
    }
    return {
      tone: 'info',
      label: 'No object-level changes',
      detail: `${lines} line${lines === 1 ? '' : 's'} differ at the raw level (volatile values or vendor formatting).`,
    };
  }
  const ranked = (diff.object_changes ?? [])
    .map((c) => c.risk?.severity ?? 'info')
    .sort((a, b) => severityRank(a) - severityRank(b));
  const worst = (diff.summary.max_severity || ranked[0] || 'info') as string;
  const tone: DiffVerdict['tone'] =
    worst === 'critical' ? 'crit' : worst === 'high' ? 'warn' : 'info';
  const parts = [
    diff.summary.added ? `${diff.summary.added} added` : '',
    diff.summary.removed ? `${diff.summary.removed} removed` : '',
    diff.summary.modified ? `${diff.summary.modified} modified` : '',
  ].filter(Boolean);
  const label = `${objects} object${objects === 1 ? '' : 's'} changed`;
  const detail = `${parts.join(' · ')} · max severity ${worst}${diff.summary.impact ? ` — ${diff.summary.impact}` : ''}`;
  if (withheld) {
    // The object diff is computed on its own and is complete; only the line
    // diff is missing. Both facts are stated: hiding "31 objects changed
    // (critical)" behind "incomplete" buries the finding, and stating the
    // count alone would pass the object list off as the whole difference.
    return {
      tone: tone === 'crit' ? 'crit' : 'warn',
      label: `${label} · line diff withheld`,
      detail: `${detail}. ${withheldNote}`,
    };
  }
  return { tone, label, detail };
}

export function filterObjectChanges(
  changes: ObjectChange[],
  query: string,
  severities: Set<DiffSeverity> | null,
): ObjectChange[] {
  const needle = query.trim().toLowerCase();
  return changes.filter((change) => {
    if (severities && !severities.has((change.risk?.severity ?? 'info') as DiffSeverity)) {
      return false;
    }
    if (!needle) return true;
    const haystack = [
      change.name,
      change.kind,
      change.path,
      change.op,
      change.risk?.summary,
      change.risk?.category,
      ...(change.attrs ?? []).flatMap((a) => [a.key, a.old, a.new]),
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return haystack.includes(needle);
  });
}

export interface SplitSide {
  line?: number;
  text: string;
  op: LineOp;
}

export interface SplitPair {
  left: SplitSide | null;
  right: SplitSide | null;
  /** Volatile-pattern name, shown on the (right) side that carries the text. */
  vname?: string;
}

/**
 * Align the unified diff into split-view pairs. A run of deletes followed by a
 * run of inserts is zipped element-wise, so a modified line reads side by side
 * instead of as two stacked rows; unequal run lengths leave the extra side
 * empty. Equal rows appear on both sides; volatile rows only on the to-side.
 */
export function pairSplitRows(rows: LineRow[]): SplitPair[] {
  const pairs: SplitPair[] = [];
  let i = 0;
  while (i < rows.length) {
    const row = rows[i]!;
    if (row.op === 'equal') {
      pairs.push({
        left: { line: row.a, text: row.text, op: 'equal' },
        right: { line: row.b, text: row.text, op: 'equal' },
      });
      i += 1;
      continue;
    }
    if (row.op === 'volatile') {
      pairs.push({
        left: null,
        right: { line: row.b, text: row.text, op: 'volatile' },
        vname: row.vname,
      });
      i += 1;
      continue;
    }
    if (row.op === 'delete') {
      const deletes: LineRow[] = [];
      while (i < rows.length && rows[i]!.op === 'delete') deletes.push(rows[i++]!);
      const inserts: LineRow[] = [];
      while (i < rows.length && rows[i]!.op === 'insert') inserts.push(rows[i++]!);
      const count = Math.max(deletes.length, inserts.length);
      for (let k = 0; k < count; k += 1) {
        const removed = deletes[k];
        const added = inserts[k];
        pairs.push({
          left: removed ? { line: removed.a, text: removed.text, op: 'delete' } : null,
          right: added ? { line: added.b, text: added.text, op: 'insert' } : null,
        });
      }
      continue;
    }
    const inserts: LineRow[] = [];
    while (i < rows.length && rows[i]!.op === 'insert') inserts.push(rows[i++]!);
    for (const added of inserts) {
      pairs.push({ left: null, right: { line: added.b, text: added.text, op: 'insert' } });
    }
  }
  return pairs;
}

export function filterSplitPairs(
  pairs: SplitPair[],
  query: string,
  hideEqual: boolean,
): SplitPair[] {
  const needle = query.trim().toLowerCase();
  return pairs.filter((pair) => {
    const equal = pair.left?.op === 'equal' && pair.right?.op === 'equal';
    if (hideEqual && equal) return false;
    if (!needle) return true;
    return [pair.left?.text, pair.right?.text].some((text) =>
      (text ?? '').toLowerCase().includes(needle),
    );
  });
}

export function filterLineRows(rows: LineRow[], query: string, hideEqual: boolean): LineRow[] {
  const needle = query.trim().toLowerCase();
  return rows.filter((row) => {
    if (hideEqual && row.op === 'equal') return false;
    if (!needle) return true;
    return row.text.toLowerCase().includes(needle);
  });
}

/** Attribution label for a revision, e.g. "changed by alice via ssh". */
export function attributionLabel(meta: RevisionMeta | null | undefined): string {
  if (!meta) return '';
  if (meta.changed_by) {
    return `${meta.changed_by}${meta.change_method ? ` via ${meta.change_method}` : ''}`;
  }
  if (meta.attribution_checked) {
    return 'no authenticated session matched (possible out-of-band change)';
  }
  return 'unattributed';
}

// ---------------------------------------------------------------------------
// Object list: order, density, counts
// ---------------------------------------------------------------------------

/** The severity of a change; a change with no classification is `info`. */
export function changeSeverity(change: ObjectChange | null | undefined): string {
  return change?.risk?.severity || 'info';
}

/**
 * The object changes in the order an operator needs them: by severity, then
 * kind, then name — so a critical change is first rather than wherever the
 * parser happened to emit it (V1: cmd/api/static/js/admin-device-detail.js —
 * sortChanges). The input is not modified.
 */
export function sortObjectChanges(changes: ObjectChange[] | null | undefined): ObjectChange[] {
  return [...(changes ?? [])].sort((a, b) => {
    const rank = severityRank(changeSeverity(a)) - severityRank(changeSeverity(b));
    if (rank !== 0) return rank;
    const kind = (a.kind || '').localeCompare(b.kind || '');
    if (kind !== 0) return kind;
    return (a.name || a.path || '').localeCompare(b.name || b.path || '');
  });
}

/** A set this small is opened whole: it can be read at a glance. */
export const SMALL_CHANGE_SET = 25;

/**
 * Whether a change starts EXPANDED.
 *
 * V1's density rule (objectRow): open when the whole set is small enough to
 * scan, when the change is security-relevant (medium or worse), or when the
 * detail is short. Collapsing everything put a critical change behind the
 * same click as a cosmetic one.
 */
export function changeOpenByDefault(change: ObjectChange, total: number): boolean {
  const severity = changeSeverity(change);
  return (
    total <= SMALL_CHANGE_SET ||
    severity === 'critical' ||
    severity === 'high' ||
    severity === 'medium' ||
    (change.attrs ?? []).length <= 3
  );
}

/** How many changes each severity has. */
export function severityCounts(changes: ObjectChange[] | null | undefined): Record<DiffSeverity, number> {
  const tally: Record<DiffSeverity, number> = { critical: 0, high: 0, medium: 0, info: 0 };
  for (const change of changes ?? []) {
    const severity = changeSeverity(change);
    // A severity the console does not know is counted with the lowest one.
    const key: DiffSeverity = severity in tally ? (severity as DiffSeverity) : 'info';
    tally[key] += 1;
  }
  return tally;
}

/**
 * Whether the server WITHHELD the line diff.
 *
 * When the server cannot verify that secrets were masked it fails closed: it
 * sends no rows, sets `truncated` and explains itself in `note`
 * (internal/configdiff — DiffLines). Zero rows then does NOT mean "the two
 * revisions are the same", and the console must never say so.
 */
export function lineDiffWithheld(diff: Pick<ConfigDiffData, 'line_diff'> | null | undefined): boolean {
  const ld = diff?.line_diff;
  if (!ld) return false;
  return Boolean(ld.truncated) && (ld.rows ?? []).length === 0;
}

/** The explanation shown in place of a withheld line diff. */
export function withheldReason(diff: Pick<ConfigDiffData, 'line_diff'> | null | undefined): string {
  return (
    diff?.line_diff?.note ||
    'The server withheld the line diff: it was truncated, or it could not verify that secrets were masked.'
  );
}

/**
 * The volatile patterns worth naming: only when the diff really contains a
 * suppressed line, and only the patterns that have a name.
 */
export function volatileLegend(diff: ConfigDiffData | null | undefined): VolatilePattern[] {
  if (!diff) return [];
  const anyVolatile = (diff.line_diff?.rows ?? []).some((row) => row.op === 'volatile');
  if (!anyVolatile) return [];
  return (diff.volatile_patterns ?? []).filter((p) => p && typeof p === 'object' && p.name);
}

// ---------------------------------------------------------------------------
// Revision list
// ---------------------------------------------------------------------------

/** The tone of a backup-quality badge: masked and suspect backups stand out. */
export function qualityTone(quality: string | null | undefined): 'ok' | 'crit' | 'muted' {
  const q = (quality || 'full').toLowerCase();
  if (q === 'masked' || q === 'suspect') return 'crit';
  if (q === 'unknown') return 'muted';
  return 'ok';
}

/**
 * When the device last confirmed a revision's state.
 *
 * A revision stored before the verification columns existed has none, and Go
 * serialises an unset time as year 1 ("0001-01-01T00:00:00Z"), which would
 * read as "last verified 2000 years ago". Such a row falls back to its own
 * timestamp, as an empty value does (V1 did the same with `||`).
 */
export function lastVerifiedAt(rev: Pick<RevisionMeta, 'last_verified_at' | 'timestamp'>): string {
  const verified = rev.last_verified_at;
  if (verified && !verified.startsWith('0001-01-01')) return verified;
  return rev.timestamp;
}

/** The "Changed by" cell of a revision. */
export interface ChangedByCell {
  text: string;
  /** The change method, shown in brackets after the name. */
  method?: string;
  /** True when no authenticated session matched the change. */
  outOfBand: boolean;
}

/**
 * Who changed the configuration.
 *
 * The out-of-band warning is shown ONLY when attribution was checked and
 * found nobody (`attributed === false`). A revision whose attribution was
 * checked and matched, or never checked, is not a warning
 * (V1: cmd/api/static/js/admin-device-detail.js:1870-1877).
 */
export function changedByCell(rev: RevisionMeta | null | undefined): ChangedByCell {
  if (rev?.changed_by) {
    return { text: rev.changed_by, method: rev.change_method || undefined, outOfBand: false };
  }
  if (rev?.attribution_checked && rev.attributed === false) {
    return { text: 'out-of-band', outOfBand: true };
  }
  return { text: '—', outOfBand: false };
}

/** The compare hint above the revision list. */
export function compareHint(from: RevisionMeta | null, to: RevisionMeta | null): string {
  if (from && to && from.id === to.id) {
    return 'From and To are the same — pick different revisions.';
  }
  if (!from || !to) return 'Pick two revisions to compare (the From and To columns).';
  const same =
    !!from.normalized_checksum && from.normalized_checksum === to.normalized_checksum;
  return `Comparing rev #${from.id} → rev #${to.id}${
    same ? ' (same normalized hash — no real config changes between these)' : ''
  }`;
}

/**
 * The revisions a compare starts from: the second newest as From and the
 * newest as To — the comparison an operator opens the tab for.
 */
export function defaultCompareSelection(
  revisions: RevisionMeta[] | null | undefined,
): { from: number; to: number } | null {
  const list = revisions ?? [];
  if (list.length < 2) return null;
  return { from: list[1]!.id, to: list[0]!.id };
}

// ---------------------------------------------------------------------------
// Object list: grouping
// ---------------------------------------------------------------------------

export type ChangeGrouping = 'kind' | 'severity';

export interface ChangeGroup {
  key: string;
  /** The header: the severity, or the dotted kind as a breadcrumb. */
  label: string;
  /** The worst severity in the group, which tints its header. */
  worst: DiffSeverity;
  changes: ObjectChange[];
}

/**
 * The object changes grouped by kind or by severity, as V1 grouped them.
 * The groups keep the order the changes arrive in (sorted by severity first),
 * so the group holding the worst change comes first. A kind is shown as a
 * breadcrumb with its case kept: a kind like
 * `OPNsense.Swanctl.Connections.Connection` must stay readable.
 */
export function groupObjectChanges(changes: ObjectChange[], by: ChangeGrouping): ChangeGroup[] {
  const groups = new Map<string, ChangeGroup>();
  for (const change of changes) {
    const severity = changeSeverity(change);
    const key = by === 'severity' ? severity : change.kind || '';
    let group = groups.get(key);
    if (!group) {
      group = {
        key,
        label: by === 'severity' ? severity : (change.kind || 'Other').split('.').join(' › '),
        worst: 'info',
        changes: [],
      };
      groups.set(key, group);
    }
    group.changes.push(change);
    if (severityRank(severity) < severityRank(group.worst)) {
      group.worst = (severity in SEVERITY_ORDER ? severity : 'info') as DiffSeverity;
    }
  }
  return [...groups.values()];
}

// ---------------------------------------------------------------------------
// Line diff: word highlights, unchanged-line folds, volatile chips
// ---------------------------------------------------------------------------

export interface WordToken {
  text: string;
  /** True for a token the other side does not have. */
  changed: boolean;
}

/** Lines longer than this are not word-diffed: the alignment is quadratic. */
const WORD_DIFF_MAX_CHARS = 500;

/**
 * The changed words of a modified line, both sides (V1's wordDiffPair).
 *
 * The two lines are split into words, whitespace and quotes, and aligned by
 * their longest common subsequence; a token outside it is "changed". When
 * less than half the tokens line up the two lines are different lines, and
 * highlighting would only paint everything, so null is returned and the
 * lines are drawn plain. Very long lines are not aligned either.
 */
export function wordDiff(
  oldText: string | null | undefined,
  newText: string | null | undefined,
): { old: WordToken[]; new: WordToken[] } | null {
  const before = oldText ?? '';
  const after = newText ?? '';
  if (!before || !after) return null;
  if (before.length > WORD_DIFF_MAX_CHARS || after.length > WORD_DIFF_MAX_CHARS) return null;
  const a = before.split(/(\s+|")/).filter((s) => s !== '');
  const b = after.split(/(\s+|")/).filter((s) => s !== '');
  const n = a.length;
  const m = b.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      dp[i]![j] = a[i] === b[j] ? dp[i + 1]![j + 1]! + 1 : Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!);
    }
  }
  const aKept = new Set<number>();
  const bKept = new Set<number>();
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      aKept.add(i);
      bKept.add(j);
      i += 1;
      j += 1;
    } else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
      i += 1;
    } else {
      j += 1;
    }
  }
  if (aKept.size / (Math.max(n, m) || 1) < 0.5) return null;
  // Nothing changed at the word level (only whitespace runs differ in
  // length, say): no highlight to draw.
  if (aKept.size === n && bKept.size === m) return null;
  return {
    old: a.map((text, idx) => ({ text, changed: !aKept.has(idx) })),
    new: b.map((text, idx) => ({ text, changed: !bKept.has(idx) })),
  };
}

/**
 * The word highlights of a unified diff, by row index: each run of deleted
 * lines followed by a run of inserted lines is paired line by line (the
 * pairing the split view draws side by side).
 */
export function unifiedWordHighlights(rows: LineRow[]): Map<number, WordToken[]> {
  const out = new Map<number, WordToken[]>();
  let i = 0;
  while (i < rows.length) {
    if (rows[i]!.op !== 'delete') {
      i += 1;
      continue;
    }
    const deletes: number[] = [];
    while (i < rows.length && rows[i]!.op === 'delete') deletes.push(i++);
    const inserts: number[] = [];
    while (i < rows.length && rows[i]!.op === 'insert') inserts.push(i++);
    const count = Math.min(deletes.length, inserts.length);
    for (let k = 0; k < count; k += 1) {
      const pair = wordDiff(rows[deletes[k]!]!.text, rows[inserts[k]!]!.text);
      if (!pair) continue;
      out.set(deletes[k]!, pair.old);
      out.set(inserts[k]!, pair.new);
    }
  }
  return out;
}

/** What a diff row is, for folding. */
export type FoldKind = 'equal' | 'volatile' | 'change';

/** One drawn item of a folded diff. */
export type FoldedItem<T> =
  | { type: 'item'; item: T }
  /** Unchanged lines hidden behind "⋯ N unchanged lines". */
  | { type: 'fold'; id: string; items: T[] }
  /** A run of volatile-only lines, drawn as one chip naming the patterns. */
  | { type: 'volatile'; id: string; items: T[]; names: string[] };

/** Lines kept on each side of a folded unchanged run. */
export const FOLD_CONTEXT = 2;

/**
 * The line diff as drawn (V1's renderUnified).
 *
 * - A run of volatile-only lines (content the vendor rewrites on every
 *   backup) is one chip naming the patterns, not N rows to read past.
 * - With `hideEqual`, a run of unchanged lines keeps `FOLD_CONTEXT` lines
 *   on each side of the change and folds the middle into an expandable
 *   "N unchanged lines"; a short run is drawn whole. Without it every line
 *   is drawn.
 */
export function foldDiff<T>(
  items: T[],
  kindOf: (item: T) => FoldKind,
  vnameOf: (item: T) => string | undefined,
  hideEqual: boolean,
): FoldedItem<T>[] {
  const out: FoldedItem<T>[] = [];
  let i = 0;
  while (i < items.length) {
    const kind = kindOf(items[i]!);
    if (kind === 'change') {
      out.push({ type: 'item', item: items[i]! });
      i += 1;
      continue;
    }
    let j = i;
    while (j < items.length && kindOf(items[j]!) !== 'change') j += 1;
    const run = items.slice(i, j);
    const start = i;
    i = j;
    if (run.every((item) => kindOf(item) === 'volatile')) {
      const names = [...new Set(run.map(vnameOf).filter((n): n is string => Boolean(n)))];
      out.push({ type: 'volatile', id: `v${start}`, items: run, names });
      continue;
    }
    if (!hideEqual || run.length <= FOLD_CONTEXT * 2) {
      for (const item of run) out.push({ type: 'item', item });
      continue;
    }
    // The context lines next to a change; a run at the very start or end of
    // the file has a change on one side only.
    const head = start === 0 ? 0 : FOLD_CONTEXT;
    const tail = j === items.length ? 0 : FOLD_CONTEXT;
    for (const item of run.slice(0, head)) out.push({ type: 'item', item });
    const hidden = run.slice(head, run.length - tail);
    if (hidden.length > 0) out.push({ type: 'fold', id: `f${start + head}`, items: hidden });
    for (const item of run.slice(run.length - tail)) out.push({ type: 'item', item });
  }
  return out;
}

/** The kind of a unified-diff row, for `foldDiff`. */
export function lineFoldKind(row: LineRow): FoldKind {
  return row.op === 'equal' ? 'equal' : row.op === 'volatile' ? 'volatile' : 'change';
}

/** The kind of a split-view pair, for `foldDiff`. */
export function pairFoldKind(pair: SplitPair): FoldKind {
  if (pair.right?.op === 'volatile') return 'volatile';
  return pair.left?.op === 'equal' && pair.right?.op === 'equal' ? 'equal' : 'change';
}

/** "3 volatile lines suppressed (fortigate-iv, saved-at)". */
export function volatileChipText(count: number, names: string[]): string {
  return `${count} volatile line${count === 1 ? '' : 's'} suppressed${names.length ? ` (${names.join(', ')})` : ''}`;
}
