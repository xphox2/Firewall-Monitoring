import { useMemo, useState } from 'react';
import type React from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Info,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatDateTime } from '@/lib/utils';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import {
  DIFF_SEVERITIES,
  attributionLabel,
  changeOpenByDefault,
  diffVerdict,
  filterObjectChanges,
  filterSplitPairs,
  foldDiff,
  groupObjectChanges,
  lineDiffWithheld,
  lineFoldKind,
  pairFoldKind,
  pairSplitRows,
  severityCounts,
  sortObjectChanges,
  unifiedWordHighlights,
  volatileChipText,
  volatileLegend,
  withheldReason,
  wordDiff,
  type ChangeGrouping,
  type ConfigDiffData,
  type DiffSeverity,
  type FoldedItem,
  type LineRow,
  type ObjectChange,
  type RevisionMeta,
  type SplitPair,
  type WordToken,
} from '@/lib/config-diff';
import { Button } from '@/components/ui/button';

const ROW_PAGE = 1500;

const OP_STYLE: Record<string, string> = {
  added: 'bg-sig-ok/15 text-sig-ok-text',
  removed: 'bg-sig-crit/15 text-sig-crit-text',
  modified: 'bg-sig-warn/15 text-sig-warn-text',
};

const SEV_STYLE: Record<string, string> = {
  critical: 'bg-sig-crit/15 text-sig-crit-text border-sig-crit/40',
  high: 'bg-sig-warn/15 text-sig-warn-text border-sig-warn/40',
  medium: 'bg-accent/15 text-accent-text border-accent/40',
  info: 'bg-bg-panel text-text-dim border-border',
};

const LINE_STYLE: Record<string, string> = {
  insert: 'bg-sig-ok/10 text-sig-ok-text',
  delete: 'bg-sig-crit/10 text-sig-crit-text',
  volatile: 'bg-accent/5 text-text-faint italic',
  equal: 'text-text-dim',
};

/** A group header, tinted to the worst severity in it. */
const GROUP_STYLE: Record<string, string> = {
  critical: 'border-sig-crit/50 text-sig-crit-text',
  high: 'border-sig-warn/50 text-sig-warn-text',
  medium: 'border-accent/50 text-accent-text',
  info: 'border-border text-text-dim',
};

/**
 * A line, or one side of a modified line, with its changed words marked. The
 * mark is a tint AND an underline, so it survives colour blindness and a
 * low-contrast screen (V1's cfgdiff-tok).
 */
function Words({ tokens, side }: { tokens: WordToken[]; side: 'old' | 'new' }) {
  return (
    <>
      {tokens.map((token, idx) =>
        token.changed ? (
          <mark
            key={idx}
            className={cn(
              'rounded-sm underline decoration-1 underline-offset-2',
              side === 'old' ? 'bg-sig-crit/25 text-sig-crit-text' : 'bg-sig-ok/25 text-sig-ok-text',
            )}
          >
            {token.text}
          </mark>
        ) : (
          <span key={idx}>{token.text}</span>
        ),
      )}
    </>
  );
}

/** The old → new cells of a changed attribute, with the changed words marked. */
function AttrValues({ oldValue, newValue }: { oldValue: string; newValue: string }) {
  const pair = wordDiff(oldValue, newValue);
  return (
    <>
      <td className="py-1 pr-3 font-mono text-sig-crit-text">
        {pair ? <Words tokens={pair.old} side="old" /> : oldValue || '—'}
      </td>
      <td className="py-1 font-mono text-sig-ok-text">
        {pair ? <Words tokens={pair.new} side="new" /> : newValue || '—'}
      </td>
    </>
  );
}

const LINE_PREFIX: Record<string, string> = {
  insert: '+',
  delete: '-',
  volatile: '~',
  equal: ' ',
};

/** One row of the unified diff; a modified line carries its changed words. */
function UnifiedLine({ row, marks }: { row: LineRow; marks?: WordToken[] }) {
  return (
    <div
      className={cn(
        'flex items-start gap-2 whitespace-pre-wrap break-all px-2 py-0.5 font-mono text-[11px]',
        LINE_STYLE[row.op] ?? LINE_STYLE['equal'],
      )}
    >
      <span className="w-10 shrink-0 select-none text-right text-text-faint">{row.a || ''}</span>
      <span className="w-10 shrink-0 select-none text-right text-text-faint">{row.b || ''}</span>
      <span className="w-3 shrink-0 select-none">{LINE_PREFIX[row.op] ?? ' '}</span>
      <span className="min-w-0 flex-1">
        {marks ? <Words tokens={marks} side={row.op === 'delete' ? 'old' : 'new'} /> : row.text}
      </span>
      {row.vname && (
        <span className="shrink-0 rounded bg-accent/10 px-1 text-[9px] uppercase text-accent-text">
          {row.vname}
        </span>
      )}
    </div>
  );
}

/** One side-by-side row of the split diff; a modified pair carries its changed words. */
function SplitLine({ pair }: { pair: SplitPair }) {
  const volatile = pair.right?.op === 'volatile';
  const words =
    pair.left?.op === 'delete' && pair.right?.op === 'insert'
      ? wordDiff(pair.left.text, pair.right.text)
      : null;
  return (
    <div className="grid grid-cols-2 border-b border-border/40">
      <div
        className={cn(
          'flex items-start gap-2 whitespace-pre-wrap break-all px-2 py-0.5',
          pair.left?.op === 'delete'
            ? LINE_STYLE['delete']
            : volatile
              ? LINE_STYLE['volatile']
              : 'text-text-dim',
        )}
      >
        <span className="w-8 shrink-0 select-none text-right text-text-faint">{pair.left?.line || ''}</span>
        <span className="min-w-0 flex-1">
          {words ? <Words tokens={words.old} side="old" /> : (pair.left?.text ?? '')}
        </span>
      </div>
      <div
        className={cn(
          'flex items-start gap-2 whitespace-pre-wrap break-all border-l border-border/40 px-2 py-0.5',
          pair.right?.op === 'insert'
            ? LINE_STYLE['insert']
            : volatile
              ? LINE_STYLE['volatile']
              : 'text-text-dim',
        )}
      >
        <span className="w-8 shrink-0 select-none text-right text-text-faint">{pair.right?.line || ''}</span>
        <span className="min-w-0 flex-1">
          {words ? <Words tokens={words.new} side="new" /> : (pair.right?.text ?? '')}
        </span>
        {pair.vname && (
          <span className="shrink-0 rounded bg-accent/10 px-1 text-[9px] uppercase text-accent-text">
            {pair.vname}
          </span>
        )}
      </div>
    </div>
  );
}

export interface ConfigDiffDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  deviceId: number;
  from: RevisionMeta | null;
  to: RevisionMeta | null;
}

export function ConfigDiffDrawer({
  open,
  onOpenChange,
  deviceId,
  from,
  to,
}: ConfigDiffDrawerProps) {
  // null = not chosen yet: the drawer opens on the object list when there
  // are object changes and on the line diff when there are none, as V1 did
  // (an empty "Objects" tab in front of a real raw difference hides it).
  const [chosenTab, setTab] = useState<'objects' | 'lines' | null>(null);
  // Which changes are expanded. `mode` is the bulk choice (the density rule,
  // or Expand all / Collapse all); `overrides` are the rows the operator
  // toggled since.
  const [expansion, setExpansion] = useState<{
    mode: 'default' | 'all' | 'none';
    overrides: Record<string, boolean>;
  }>({ mode: 'default', overrides: {} });
  const [query, setQuery] = useState('');
  const [severities, setSeverities] = useState<Set<DiffSeverity> | null>(null);
  const [hideEqual, setHideEqual] = useState(true);
  // The object list's grouping (V1 grouped by kind first).
  const [grouping, setGrouping] = useState<ChangeGrouping>('kind');
  // The unchanged-line folds and volatile chips the operator opened.
  const [openFolds, setOpenFolds] = useState<ReadonlySet<string>>(() => new Set());
  const [lineView, setLineView] = useState<'unified' | 'split'>('unified');
  const [visibleRows, setVisibleRows] = useState(ROW_PAGE);

  const enabled = open && !!from && !!to && from.id !== to.id;

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['config-diff', deviceId, from?.id, to?.id],
    queryFn: () =>
      apiFetch<ConfigDiffData>(
        `/admin/api/devices/${deviceId}/config-history/diff?from=${from?.id}&to=${to?.id}`,
      ),
    enabled,
    retry: false,
  });

  // Sorted by severity, then kind, then name: the change that matters is
  // first, not wherever the parser emitted it.
  const changes = useMemo(() => sortObjectChanges(data?.object_changes), [data]);
  const rows = data?.line_diff?.rows ?? [];
  // With no object change the Objects tab has nothing to show: it is
  // disabled (V1's "Changes" tab was) and the line diff is shown.
  const noObjects = Boolean(data) && changes.length === 0;
  const tab: 'objects' | 'lines' = noObjects ? 'lines' : (chosenTab ?? 'objects');
  const counts = useMemo(() => severityCounts(changes), [changes]);
  const presentSeverities = DIFF_SEVERITIES.filter((severity) => counts[severity] > 0);
  // The server WITHHELD the line diff (it fails closed when it cannot verify
  // the secret masking). Zero rows is then not "no differences".
  const withheld = lineDiffWithheld(data);
  const legend = useMemo(() => volatileLegend(data), [data]);
  const filteredChanges = useMemo(
    () => filterObjectChanges(changes, query, severities),
    [changes, query, severities],
  );
  const groups = useMemo(
    () => groupObjectChanges(filteredChanges, grouping),
    [filteredChanges, grouping],
  );
  const wordMarks = useMemo(() => unifiedWordHighlights(rows), [rows]);
  // The unified diff as drawn. A search shows the matching lines only (and
  // "Hide unchanged" then drops the unchanged ones, as before); otherwise
  // unchanged runs keep two lines of context around each change and fold
  // the rest, and volatile-only runs collapse to one chip.
  const unifiedItems = useMemo(() => {
    const needle = query.trim().toLowerCase();
    let indexed = rows.map((row, idx) => ({ row, idx }));
    if (needle) {
      indexed = indexed.filter(
        ({ row }) => !(hideEqual && row.op === 'equal') && row.text.toLowerCase().includes(needle),
      );
    }
    return foldDiff(
      indexed,
      ({ row }) => lineFoldKind(row),
      ({ row }) => row.vname,
      hideEqual && !needle,
    );
  }, [rows, query, hideEqual]);
  const pairedRows = useMemo(() => pairSplitRows(rows), [rows]);
  const splitItems = useMemo(() => {
    const needle = query.trim();
    const pairs = needle ? filterSplitPairs(pairedRows, query, hideEqual) : pairedRows;
    return foldDiff(pairs, pairFoldKind, (pair) => pair.vname, hideEqual && !needle);
  }, [pairedRows, query, hideEqual]);
  const lineCount = lineView === 'split' ? splitItems.length : unifiedItems.length;
  const toggleFold = (id: string) =>
    setOpenFolds((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const verdict = data ? diffVerdict(data) : null;

  const toggleSeverity = (severity: DiffSeverity) => {
    setSeverities((current) => {
      const next = new Set(current ?? presentSeverities);
      if (next.has(severity)) next.delete(severity);
      else next.add(severity);
      // Empty selection means "all" (the buttons are filters, not a whitelist),
      // so the operator can never land in an unrecoverable empty state.
      return next.size >= presentSeverities.length || next.size === 0 ? null : next;
    });
  };

  const changeKey = (change: { path: string; op: string; name: string }) =>
    `${change.path}|${change.op}|${change.name}`;
  const isOpen = (change: (typeof changes)[number]) => {
    const override = expansion.overrides[changeKey(change)];
    if (override !== undefined) return override;
    if (expansion.mode === 'all') return true;
    if (expansion.mode === 'none') return false;
    return changeOpenByDefault(change, changes.length);
  };

  /**
   * One drawn item of the line diff: a line, a fold of unchanged lines (a
   * button that opens it in place), or the chip of a volatile-only run (which
   * opens to show the suppressed lines).
   */
  function renderFolded<T>(item: FoldedItem<T>, idx: number, line: (item: T, at: string) => React.ReactNode) {
    if (item.type === 'item') return line(item.item, String(idx));
    const opened = openFolds.has(item.id);
    const count = item.items.length;
    const label =
      item.type === 'fold'
        ? `⋯ ${count} unchanged line${count === 1 ? '' : 's'}`
        : `⌁ ${volatileChipText(count, item.names)}`;
    return (
      <div key={item.id}>
        <button
          type="button"
          aria-expanded={opened}
          onClick={() => toggleFold(item.id)}
          className={cn(
            'w-full px-2 py-0.5 text-left font-mono text-[10px] hover:text-text',
            item.type === 'fold'
              ? 'bg-bg-card text-text-faint'
              : 'bg-accent/5 italic text-text-faint',
          )}
        >
          {label} — {opened ? 'click to collapse' : 'click to expand'}
        </button>
        {opened ? item.items.map((inner, k) => line(inner, `${item.id}-${k}`)) : null}
      </div>
    );
  }

  const sameRevision = !!from && !!to && from.id === to.id;

  return (
    <SlideOverDrawer
      open={open}
      onOpenChange={onOpenChange}
      title={
        from && to ? `Config diff: revision #${from.id} → #${to.id}` : 'Config diff'
      }
      subtitle={
        from && to
          ? `${formatDateTime(from.timestamp)} → ${formatDateTime(to.timestamp)}`
          : 'Pick two revisions to compare.'
      }
      size="2xl"
      tabs={[
        {
          id: 'objects',
          label: 'Objects',
          badge: changes.length || undefined,
          disabled: noObjects,
          disabledReason: 'No object-level changes to show',
        },
        {
          id: 'lines',
          label: 'Line diff',
          // A withheld diff reports zero counts; a "0" badge would read as
          // "nothing changed".
          badge: data && !withheld ? data.line_diff.added + data.line_diff.removed : undefined,
        },
      ]}
      activeTab={tab}
      onTabChange={(id) => setTab(id as 'objects' | 'lines')}
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {from && (
              <a
                href={`/admin/api/devices/${deviceId}/config-history/${from.id}`}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text-dim hover:text-text"
              >
                <Download className="h-3.5 w-3.5" />
                From #{from.id}
              </a>
            )}
            {to && (
              <a
                href={`/admin/api/devices/${deviceId}/config-history/${to.id}`}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text-dim hover:text-text"
              >
                <Download className="h-3.5 w-3.5" />
                To #{to.id}
              </a>
            )}
          </div>
          <Button  className="px-4"
            type="button"
            onClick={() => onOpenChange(false)}
            
          >
            Close
          </Button>
        </div>
      }
    >
      {sameRevision ? (
        <div className="rounded-lg border border-border bg-bg-panel p-4 text-xs text-text-dim">
          From and To are the same revision — pick two different revisions to compare.
        </div>
      ) : (from?.normalized_checksum && to?.normalized_checksum &&
          from.normalized_checksum === to.normalized_checksum) ? (
        <div className="mb-4 rounded-lg border border-sig-ok/40 bg-sig-ok/10 px-3.5 py-2.5 text-xs text-sig-ok-text">
          Both revisions share the same normalized hash: no real configuration change between them.
        </div>
      ) : null}

      {isLoading && (
        <div className="p-6 text-center text-xs text-text-dim">Computing diff…</div>
      )}

      {!isLoading && error && (
        <div className="space-y-3 p-4">
          <div className="flex items-start gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3.5 py-2.5 text-xs text-sig-crit-text">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error instanceof Error ? error.message : 'Could not compute the diff.'}</span>
          </div>
          <button
            type="button"
            onClick={() => refetch()}
            className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text"
          >
            Retry
          </button>
        </div>
      )}

      {!isLoading && !error && data && (
        <div className="space-y-4">
          {/* Verdict + attribution */}
          {verdict && (
            <div
              className={cn(
                'rounded-lg border px-3.5 py-3',
                verdict.tone === 'ok' && 'border-sig-ok/40 bg-sig-ok/10',
                verdict.tone === 'info' && 'border-border bg-bg-panel/40',
                verdict.tone === 'warn' && 'border-sig-warn/40 bg-sig-warn/10',
                verdict.tone === 'crit' && 'border-sig-crit/40 bg-sig-crit/10',
              )}
            >
              <div className="flex items-center gap-2">
                {verdict.tone === 'ok' ? (
                  <CheckCircle2 className="h-4 w-4 text-sig-ok-text" />
                ) : verdict.tone === 'crit' ? (
                  <ShieldAlert className="h-4 w-4 text-sig-crit-text" />
                ) : verdict.tone === 'warn' ? (
                  <AlertTriangle className="h-4 w-4 text-sig-warn-text" />
                ) : (
                  <Info className="h-4 w-4 text-text-dim" />
                )}
                <span className="text-sm font-semibold text-text">{verdict.label}</span>
              </div>
              <p className="mt-1 text-xs text-text-dim">{verdict.detail}</p>
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-text-faint">
                <span>Vendor: {data.vendor || 'unknown'}</span>
                {/*
                  BOTH revisions, each with its own trigger and quality: a
                  masked or suspect backup on either side changes how far the
                  diff can be trusted.
                */}
                <span>
                  From #{data.from?.id}: {attributionLabel(data.from)} (
                  {data.from?.trigger_source || 'poll'}, {data.from?.backup_quality || 'full'})
                </span>
                <span>
                  To #{data.to?.id}: {attributionLabel(data.to)} (
                  {data.to?.trigger_source || 'poll'}, {data.to?.backup_quality || 'full'})
                </span>
              </div>
            </div>
          )}

          {/* Toolbar */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[220px] flex-1">
              <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-faint" />
              <input
                type="search"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setVisibleRows(ROW_PAGE);
                  // A fold is named by its place in the drawn list, which a
                  // new filter changes.
                  setOpenFolds(new Set());
                }}
                placeholder={
                  tab === 'objects' ? 'Filter objects or attributes…' : 'Filter diff lines…'
                }
                className="w-full rounded border border-border bg-bg-panel py-1.5 pl-8 pr-3 font-mono text-xs text-text focus:border-accent focus:outline-hidden"
              />
            </div>
            {tab === 'objects' ? (
              <div className="flex flex-wrap items-center gap-1">
                {/* Only the severities this diff has, each with its count. */}
                {presentSeverities.map((severity) => {
                  const active = !severities || severities.has(severity);
                  return (
                    <button
                      key={severity}
                      type="button"
                      aria-pressed={active}
                      onClick={() => toggleSeverity(severity)}
                      className={cn(
                        'rounded border px-2 py-1 text-[10px] font-semibold uppercase',
                        active ? SEV_STYLE[severity] : 'border-border bg-bg-panel text-text-faint',
                      )}
                    >
                      {severity} <span className="font-mono">{counts[severity]}</span>
                    </button>
                  );
                })}
                {changes.length > 0 ? (
                  <>
                    <div
                      role="group"
                      aria-label="Group changes by"
                      className="flex items-center gap-0.5 rounded border border-border bg-bg-panel p-0.5"
                    >
                      {(['kind', 'severity'] as const).map((by) => (
                        <button
                          key={by}
                          type="button"
                          aria-pressed={grouping === by}
                          onClick={() => setGrouping(by)}
                          className={cn(
                            'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                            grouping === by ? 'bg-bg-card text-text shadow-xs' : 'text-text-dim',
                          )}
                        >
                          {by}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => setExpansion({ mode: 'all', overrides: {} })}
                      className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold text-text-dim hover:text-text"
                    >
                      Expand all
                    </button>
                    <button
                      type="button"
                      onClick={() => setExpansion({ mode: 'none', overrides: {} })}
                      className="rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold text-text-dim hover:text-text"
                    >
                      Collapse all
                    </button>
                    <span className="text-[11px] text-text-faint" aria-live="polite">
                      {filteredChanges.length} of {changes.length} shown
                    </span>
                  </>
                ) : null}
              </div>
            ) : (
              <div className="flex items-center gap-2">
                <div className="flex items-center gap-0.5 rounded border border-border bg-bg-panel p-0.5">
                  {(['unified', 'split'] as const).map((mode) => (
                    <button
                      key={mode}
                      type="button"
                      aria-pressed={lineView === mode}
                      onClick={() => {
                        setLineView(mode);
                        setOpenFolds(new Set());
                      }}
                      className={cn(
                        'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                        lineView === mode ? 'bg-bg-card text-text shadow-xs' : 'text-text-dim',
                      )}
                    >
                      {mode}
                    </button>
                  ))}
                </div>
                <label className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
                  <input
                    type="checkbox"
                    checked={hideEqual}
                    onChange={(e) => {
                      setHideEqual(e.target.checked);
                      setOpenFolds(new Set());
                    }}
                  />
                  Hide unchanged
                </label>
              </div>
            )}
          </div>

          {data.line_diff.note && !(withheld && tab === 'lines') && (
            <div className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text">
              {data.line_diff.note}
            </div>
          )}

          {legend.length > 0 && (
            <div className="rounded-lg border border-border bg-bg-panel/40 px-3 py-2 text-[11px] text-text-dim">
              Suppressed as noise — content this vendor rewrites on every backup:{' '}
              {legend.map((pattern) => (
                <code
                  key={pattern.name}
                  title={pattern.description || undefined}
                  className="mr-1.5 rounded bg-bg-panel px-1 font-mono text-[10px] text-text"
                >
                  {pattern.name}
                </code>
              ))}
            </div>
          )}

          {tab === 'objects' && (
            <div className="space-y-2">
              {filteredChanges.length === 0 ? (
                <p className="p-4 text-center text-xs text-text-faint">
                  {changes.length === 0
                    ? withheld
                      ? // Without the line diff, "volatile-only" is a guess: a
                        // vendor with no object parser reports nothing here either.
                        'No object-level changes detected, and the line diff was withheld — this does not show that the two revisions are identical.'
                      : 'No object-level changes detected — the difference is volatile-only, or this vendor has no object parser yet. See the line diff.'
                    : 'No objects match the current filter.'}
                </p>
              ) : (
                groups.map((group) => (
                  <section key={group.key} aria-label={`${group.label}: ${group.changes.length} change(s)`} className="space-y-2">
                    {/* The group header, tinted to the worst change in it. */}
                    <h3
                      className={cn(
                        'sticky top-0 z-10 flex items-center justify-between gap-2 border-l-2 bg-bg-card px-2 py-1 text-[11px] font-semibold',
                        GROUP_STYLE[group.worst] ?? GROUP_STYLE['info'],
                      )}
                    >
                      <span className={grouping === 'severity' ? 'uppercase' : 'font-mono'}>{group.label}</span>
                      <span className="font-mono text-[10px] text-text-faint">{group.changes.length}</span>
                    </h3>
                    {group.changes.map((change: ObjectChange, idx: number) => (
                  <details
                    key={`${change.path}-${change.op}-${idx}`}
                    open={isOpen(change)}
                    onToggle={(event) => {
                      const open = event.currentTarget.open;
                      if (open === isOpen(change)) return;
                      setExpansion((current) => ({
                        ...current,
                        overrides: { ...current.overrides, [changeKey(change)]: open },
                      }));
                    }}
                    className="rounded-lg border border-border bg-bg-panel/40"
                  >
                    <summary className="flex cursor-pointer flex-wrap items-center gap-2 px-3 py-2 text-xs">
                      <span
                        className={cn(
                          'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                          OP_STYLE[change.op] ?? 'bg-bg-panel text-text-dim',
                        )}
                      >
                        {change.op}
                      </span>
                      <span
                        className={cn(
                          'rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                          SEV_STYLE[(change.risk?.severity as string) ?? 'info'] ?? SEV_STYLE['info'],
                        )}
                      >
                        {change.risk?.severity ?? 'info'}
                      </span>
                      <span className="font-mono text-text">{change.name || change.path}</span>
                      <span className="text-[11px] text-text-faint">{change.kind}</span>
                      {change.risk?.summary && (
                        <span className="w-full text-[11px] text-text-dim sm:w-auto sm:flex-1 sm:text-right">
                          {change.risk.summary}
                        </span>
                      )}
                    </summary>
                    <div className="border-t border-border px-3 py-2">
                      <div className="font-mono text-[11px] text-text-faint">{change.path}</div>
                      {(change.attrs ?? []).length === 0 ? (
                        <p className="mt-1 text-[11px] text-text-dim">
                          {change.op === 'added' ? 'Object added.' : 'Object removed.'}
                        </p>
                      ) : (
                        <table className="mt-2 w-full text-left text-[11px]">
                          <thead className="text-text-faint">
                            <tr>
                              <th className="py-1 pr-3 font-medium">Attribute</th>
                              <th className="py-1 pr-3 font-medium">Old</th>
                              <th className="py-1 font-medium">New</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-border/60">
                            {(change.attrs ?? []).map((attr) => (
                              <tr key={attr.key}>
                                <td className="py-1 pr-3 font-mono text-text">{attr.key}</td>
                                <AttrValues oldValue={attr.old} newValue={attr.new} />
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  </details>
                    ))}
                  </section>
                ))
              )}
            </div>
          )}

          {tab === 'lines' && (
            <div className="overflow-hidden rounded-lg border border-border bg-bg-panel">
              {withheld ? (
                // The diff was WITHHELD, which is not "no differences": the
                // affirmative sentence here could hide a real configuration
                // change during an incident review.
                <div
                  role="alert"
                  className="space-y-1 border-sig-warn/40 bg-sig-warn/10 p-4 text-xs text-sig-warn-text"
                >
                  <p className="font-semibold">The line diff was withheld by the server.</p>
                  <p>{withheldReason(data)}</p>
                  <p className="text-text-dim">
                    This does not mean the two revisions are identical. Download both revisions
                    to compare them offline.
                  </p>
                </div>
              ) : lineCount === 0 ? (
                <p className="p-4 text-center text-xs text-text-faint">
                  {rows.length === 0 ? 'No line-level differences.' : 'No lines match the filter.'}
                </p>
              ) : (
                <>
                  {lineView === 'unified' ? (
                    <div className="max-h-[60vh] overflow-auto">
                      {unifiedItems.slice(0, visibleRows).map((item, idx) =>
                        renderFolded(item, idx, ({ row, idx: at }) => (
                          <UnifiedLine key={`r${at}`} row={row} marks={wordMarks.get(at)} />
                        )),
                      )}
                    </div>
                  ) : (
                    <div className="max-h-[60vh] overflow-auto font-mono text-[11px]">
                      {splitItems.slice(0, visibleRows).map((item, idx) =>
                        renderFolded(item, idx, (pair, at) => <SplitLine key={`p${at}`} pair={pair} />),
                      )}
                    </div>
                  )}
                  {lineCount > visibleRows && (
                    <button
                      type="button"
                      onClick={() => setVisibleRows((n) => n + ROW_PAGE)}
                      className="w-full border-t border-border bg-bg-card px-3 py-2 text-xs font-medium text-accent hover:bg-bg-hover"
                    >
                      Show {Math.min(ROW_PAGE, lineCount - visibleRows)} more (
                      {lineCount - visibleRows} hidden)
                    </button>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      )}
    </SlideOverDrawer>
  );
}
