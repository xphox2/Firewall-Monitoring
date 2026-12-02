import { AlertTriangle, CheckCircle2, XCircle } from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  archiveTestChecklist,
  checkStateWord,
  type ArchiveChecklistItem,
  type ArchiveTestResult,
} from '@/lib/archive-settings';

const STATE_CLASSES = {
  ok: 'text-sig-ok-text',
  warn: 'text-sig-warn-text',
  bad: 'text-sig-crit-text',
} as const;

const STATE_ICONS = {
  ok: CheckCircle2,
  warn: AlertTriangle,
  bad: XCircle,
} as const;

function CheckLine({ item }: { item: ArchiveChecklistItem }) {
  const Icon = STATE_ICONS[item.state];
  return (
    <li className="flex items-start gap-2 text-[11px]">
      <Icon
        className={cn('mt-px h-3.5 w-3.5 shrink-0', STATE_CLASSES[item.state])}
        aria-hidden="true"
      />
      <span className="min-w-0">
        <span className={cn('font-semibold uppercase', STATE_CLASSES[item.state])}>
          {checkStateWord(item.state)}
        </span>{' '}
        <span className="font-medium text-text">{item.name}</span>
        {item.detail ? (
          <span className="text-text-dim"> — {item.detail}</span>
        ) : null}
      </span>
    </li>
  );
}

function CheckGroup({ title, items }: { title: string; items: ArchiveChecklistItem[] }) {
  if (items.length === 0) return null;
  return (
    <div className="mt-3">
      <div className="text-[11px] font-semibold text-text">{title}</div>
      <ul className="mt-1 space-y-1">
        {items.map((item, i) => (
          <CheckLine key={`${item.name}-${i}`} item={item} />
        ))}
      </ul>
    </div>
  );
}

/**
 * The Test connection result as a checklist.
 *
 * The answer carries `staging`, `staging_ok` and `staging_checks`, and the
 * checks carry `warn`. The V2 console read none of them: a staging directory
 * that FAILED was drawn as a green, passed test, and a warning check was
 * drawn as "PASS".
 *
 * The whole test passes only when the target AND the staging directory pass.
 */
export function ArchiveTestResultView({
  result,
  objectLockDays,
}: {
  result: ArchiveTestResult;
  objectLockDays?: number;
}) {
  const list = archiveTestChecklist(result, objectLockDays);
  return (
    <div
      className={cn(
        'rounded-lg border p-4 space-y-2',
        list.passed ? 'border-sig-ok/40 bg-sig-ok/10' : 'border-sig-crit/40 bg-sig-crit/10',
      )}
      role="status"
    >
      <div className="flex items-center gap-2 text-xs font-bold text-text">
        {list.passed ? (
          <CheckCircle2 className="h-4 w-4 text-sig-ok-text" aria-hidden="true" />
        ) : (
          <XCircle className="h-4 w-4 text-sig-crit-text" aria-hidden="true" />
        )}
        <span>{list.headline}</span>
      </div>
      <ul className="space-y-1">
        {list.items.map((item, i) => (
          <CheckLine key={`${item.name}-${i}`} item={item} />
        ))}
      </ul>
      <CheckGroup title="Archive directory checks" items={list.dirChecks} />
      <CheckGroup title="Staging directory checks" items={list.stagingChecks} />
    </div>
  );
}
