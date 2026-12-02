import { AlertTriangle, Info, XCircle, Wrench } from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  issueTone,
  splitArchiveIssues,
  streamName,
  type ArchiveIssue,
} from '@/lib/archive-status';
import { LiveAge } from './archive-details';

/** The section an issue's fix jumps to. */
export type ArchiveIssueJump = 'problems' | 'parked' | 'months';

export interface ArchiveIssueListProps {
  /** The server's `health.issues`. */
  issues: ArchiveIssue[];
  /** Run Test connection (the fix of the preflight and target issues). */
  onTestConnection?: () => void;
  /** Open the settings form on a field (the fix of a setting issue). */
  onOpenSetting?: (key: string) => void;
  /** Re-engage a released retention gate. */
  onReengage?: (stream: string) => void;
  /** Jump to a section of the page. */
  onJump?: (target: ArchiveIssueJump) => void;
  /** Whether the archive is healthy (nothing needs attention). */
  healthy?: boolean;
}

const TONE_CLASSES = {
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  neutral: 'bg-bg-panel text-text-faint',
} as const;

const SEVERITY_WORDS: Record<string, string> = {
  error: 'Error',
  warning: 'Warning',
  info: 'Note',
};

function SeverityMark({ severity }: { severity: string }) {
  const tone = issueTone(severity);
  const Icon = severity === 'error' ? XCircle : severity === 'warning' ? AlertTriangle : Info;
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase',
        TONE_CLASSES[tone],
      )}
    >
      <Icon className="h-3 w-3" aria-hidden="true" />
      {SEVERITY_WORDS[severity] ?? severity}
    </span>
  );
}

/**
 * The control that fixes an issue.
 *
 * The kinds come from the server's `IssueFix` (health.go:173):
 * `test` (Test connection), `settings` (open the setting the issue names),
 * `reengage` (re-engage a released gate) and the three that jump to a
 * section below.
 */
function FixButton({
  issue,
  onTestConnection,
  onOpenSetting,
  onReengage,
  onJump,
}: {
  issue: ArchiveIssue;
  onTestConnection?: () => void;
  onOpenSetting?: (key: string) => void;
  onReengage?: (stream: string) => void;
  onJump?: (target: ArchiveIssueJump) => void;
}) {
  const fix = issue.fix;
  if (!fix) return null;
  const label = fix.label || 'Open';

  if (fix.kind === 'test') {
    if (!onTestConnection) return null;
    return (
      <button
        type="button"
        onClick={onTestConnection}
        className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text hover:text-text"
      >
        <Wrench className="h-3 w-3" aria-hidden="true" />
        {label}
      </button>
    );
  }

  if (fix.kind === 'settings') {
    if (!onOpenSetting) return null;
    return (
      <button
        type="button"
        onClick={() => onOpenSetting(fix.target ?? '')}
        className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text hover:text-text"
      >
        {label}
      </button>
    );
  }

  if (fix.kind === 'reengage') {
    if (!onReengage) return null;
    return (
      <button
        type="button"
        onClick={() => onReengage(fix.target ?? '')}
        className="inline-flex items-center gap-1 rounded-md border border-sig-warn/40 bg-sig-warn/10 px-2.5 py-1 text-[11px] font-semibold text-sig-warn-text hover:bg-sig-warn/20"
      >
        {label}
      </button>
    );
  }

  const jump: ArchiveIssueJump | undefined =
    fix.kind === 'needs_attention'
      ? 'parked'
      : fix.kind === 'retrying'
        ? 'problems'
        : fix.kind === 'months'
          ? 'months'
          : undefined;
  if (!jump || !onJump) return null;
  return (
    <button
      type="button"
      onClick={() => onJump(jump)}
      className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text hover:text-text"
    >
      {label}
    </button>
  );
}

function IssueItem({
  issue,
  onTestConnection,
  onOpenSetting,
  onReengage,
  onJump,
}: {
  issue: ArchiveIssue;
  onTestConnection?: () => void;
  onOpenSetting?: (key: string) => void;
  onReengage?: (stream: string) => void;
  onJump?: (target: ArchiveIssueJump) => void;
}) {
  const about = issue.stream ? streamName(issue.stream) : (issue.table ?? '');
  const tone = issueTone(issue.severity);
  const hasFix = Boolean(issue.fix);
  return (
    <li
      className={cn(
        'rounded-lg border bg-bg-panel px-3 py-2.5',
        tone === 'crit' && 'border-sig-crit/30',
        tone === 'warn' && 'border-sig-warn/30',
        tone === 'neutral' && 'border-border',
      )}
    >
      <div className="flex flex-wrap items-center gap-2">
        <SeverityMark severity={issue.severity} />
        <span className="text-xs font-semibold text-text">{issue.title}</span>
        {about ? <span className="font-mono text-[10px] text-text-faint">{about}</span> : null}
        {issue.since ? (
          <span className="text-[10px] text-text-faint" title={issue.since}>
            for <LiveAge since={issue.since} />
          </span>
        ) : null}
      </div>
      {issue.meaning ? (
        <p className="mt-1.5 text-[11px] leading-relaxed text-text-dim">{issue.meaning}</p>
      ) : null}
      {issue.risk ? (
        <p className="mt-1 text-[11px] leading-relaxed text-text-dim">
          <span className="font-semibold text-text">At risk:</span> {issue.risk}
        </p>
      ) : null}
      {issue.action ? (
        <p className="mt-1 text-[11px] leading-relaxed text-text-dim">
          <span className="font-semibold text-text">What to do:</span> {issue.action}
        </p>
      ) : null}
      {issue.detail || hasFix ? (
        <div className="mt-2 flex flex-wrap items-start gap-2">
          <FixButton
            issue={issue}
            onTestConnection={onTestConnection}
            onOpenSetting={onOpenSetting}
            onReengage={onReengage}
            onJump={onJump}
          />
          {issue.detail ? (
            <details className="min-w-0 flex-1">
              <summary className="cursor-pointer text-[11px] text-text-faint hover:text-text">
                Details
              </summary>
              <code className="mt-1 block break-words font-mono text-[10px] text-text-dim">
                {issue.detail}
              </code>
            </details>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}

/**
 * The archive's "Action needed" list, and its notes.
 *
 * The server's field is `health.issues` (internal/archive/status/health.go:
 * 246) — the V2 console read `findings`, which the server never sends, so
 * nothing was ever rendered here.
 *
 * Each issue carries what it is (meaning), what is at stake (risk), what to
 * do (action) and the control that does it (fix).
 */
export function ArchiveIssueList({
  issues,
  onTestConnection,
  onOpenSetting,
  onReengage,
  onJump,
  healthy,
}: ArchiveIssueListProps) {
  const { actionable, notes } = splitArchiveIssues(issues);

  if (actionable.length === 0 && notes.length === 0) {
    if (!healthy) return null;
    return (
      <div className="rounded-lg border border-sig-ok/30 bg-sig-ok/10 px-3 py-2.5 text-xs text-sig-ok-text">
        Nothing needs your attention.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {actionable.length === 0 && healthy ? (
        <div className="rounded-lg border border-sig-ok/30 bg-sig-ok/10 px-3 py-2.5 text-xs text-sig-ok-text">
          Nothing needs your attention.
        </div>
      ) : null}

      {actionable.length > 0 ? (
        <section aria-labelledby="archive-action-needed">
          <h3
            id="archive-action-needed"
            className="font-display text-sm font-bold text-text"
          >
            Action needed ({actionable.length})
          </h3>
          <ul className="mt-2 space-y-2">
            {actionable.map((issue, i) => (
              <IssueItem
                // Two failing stages of one table share code, table and
                // stream, so the position is part of the key.
                key={`${issue.code}-${issue.table ?? ''}-${issue.stream ?? ''}-${i}`}
                issue={issue}
                onTestConnection={onTestConnection}
                onOpenSetting={onOpenSetting}
                onReengage={onReengage}
                onJump={onJump}
              />
            ))}
          </ul>
        </section>
      ) : null}

      {notes.length > 0 ? (
        <details className="rounded-lg border border-border bg-bg-card px-3 py-2">
          <summary className="cursor-pointer text-xs font-medium text-text-dim">
            Notes ({notes.length})
          </summary>
          <ul className="mt-2 space-y-2">
            {notes.map((issue, i) => (
              <IssueItem
                key={`${issue.code}-${issue.table ?? ''}-${issue.stream ?? ''}-${i}`}
                issue={issue}
                onTestConnection={onTestConnection}
                onOpenSetting={onOpenSetting}
                onReengage={onReengage}
                onJump={onJump}
              />
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}
