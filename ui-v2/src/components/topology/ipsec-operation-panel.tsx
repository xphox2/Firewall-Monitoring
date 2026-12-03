import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { cn } from '@/lib/utils';
import { formatElapsed } from '@/lib/motion';
import {
  POLL_INTERVAL_MS,
  applyPhase,
  checkMark,
  collisionVerdict,
  findingOwner,
  initialRun,
  isGuardCheck,
  normaliseDeployFrame,
  normalisePreflight,
  preflightOutcome,
  preflightTerminal,
  reduceRun,
  rollbackPhase,
  runAuto,
  runLabel,
  runOutcome,
  runReasonText,
  runTerminal,
  saVerdict,
  showApply,
  collisionCard,
  windowPolls,
  type ApplyReport,
  type DeployFrameWire,
  type EndView,
  type IpsecOp,
  type ManualCleanup,
  type PreflightEnd,
  type PreflightResult,
  type PreflightResultWire,
  type RunState,
  type Tone,
  type DeployBlocker,
} from '@/lib/ipsec-ops';
import type { Finding } from '@/lib/ipsec';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Spinner } from '@/components/ui/spinner';
import { Button } from '@/components/ui/button';
import { useToast } from '@/components/ui/toast';

/**
 * The live progress of one IPSec tunnel operation — the V2 port of V1's
 * preflight and deploy modals (cmd/api/static/js/admin-ipsec.js:1675-2228).
 *
 * WHY it never POSTs: the operation is started by the click / confirm handler
 * in the workspace, exactly once per run. A POST issued from this component's
 * mount would run twice under React StrictMode — a second deploy answers 409
 * and the panel would report a failure for a deploy that started — and again
 * whenever a parent re-render remounted it. The panel only READS: it polls
 * once the workspace says the POST succeeded (`polling`), so the first poll
 * can never show the previous run's record (V1 AUDIT-232).
 *
 * WHY the run id is in the query key, with `gcTime: 0`: every open is a new
 * run. A reopened panel must not first paint the cached terminal frame of the
 * last one, and a late reply for a closed run must have nowhere to land
 * (V1's generation token, AUDIT-322).
 */
export interface IpsecOperationPanelProps {
  tunnelId: number;
  tunnelName: string;
  op: IpsecOp;
  runId: number;
  /** True when this run's POST was issued here; false for View progress. */
  startedHere: boolean;
  /** True once the POST succeeded (or immediately for View progress). */
  polling: boolean;
  /** The POST's error, when it failed. */
  startError?: string;
  /** A refused deploy's structured blockers (HTTP 409), when there are any. */
  startBlockers?: DeployBlocker[];
  /** A deploy refused on validation: the blocking findings the server decided on. */
  startFindings?: Finding[];
  /** Start a preflight for this tunnel (offered when a blocker asks for one). */
  onPreflight?: () => void;
  onClose: () => void;
  /** The operator confirmed an inline rollback. */
  onRollback: () => void;
  /** The operator confirmed an inline reset. */
  onReset: () => void;
  resetPending?: boolean;
  /**
   * Whether the viewer may run Rollback / Reset. Both are admin-only on the
   * server, and View progress is open to every viewer, so the inline buttons
   * follow the same rule as the row actions.
   */
  canAct?: boolean;
  /** Called once, when the run reaches its terminal state. */
  onTerminal: (status: string) => void;
  deviceName: (id: number) => string | undefined;
}

// `polls` counts the successful reads of this run: the window is a number of
// polls, so a poll that paused in a hidden tab does not use it up.
type OpData =
  | { kind: 'preflight'; result: PreflightResult; polls: number }
  | { kind: 'deploy'; run: RunState; polls: number };

const OP_TITLE: Record<IpsecOp, string> = {
  preflight: 'Deploy preflight',
  deploy: 'Deploy tunnel',
  rollback: 'Roll back tunnel',
  recheck: 'Recheck tunnel',
};

const OP_SUBTITLE: Record<IpsecOp, string> = {
  preflight: 'Read-only check of both ends: reachability, login and object collisions. Nothing is written.',
  deploy: 'Pushing the validated configuration to both ends, then verifying the SA comes up.',
  rollback: "Removing this tunnel's configuration from every end it was deployed to.",
  recheck: 'Re-verifying SA liveness on both ends. Nothing is written.',
};

function dataTerminal(data: OpData | undefined): boolean {
  if (!data) return false;
  return data.kind === 'preflight' ? preflightTerminal(data.result) : runTerminal(data.run);
}

const TONE_CLASSES: Record<Tone | 'muted', string> = {
  ok: 'border-sig-ok/40 bg-sig-ok/10 text-sig-ok-text',
  warn: 'border-sig-warn/40 bg-sig-warn/10 text-sig-warn-text',
  crit: 'border-sig-crit/40 bg-sig-crit/10 text-sig-crit-text',
  info: 'border-accent/40 bg-accent/10 text-accent-text',
  muted: 'border-border bg-bg-panel text-text-dim',
};

function Badge({ tone, children }: { tone: Tone | 'muted'; children: ReactNode }) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase',
        TONE_CLASSES[tone],
      )}
    >
      {children}
    </span>
  );
}

function commandTone(status: string): Tone | 'muted' {
  switch (status) {
    case 'succeeded':
      return 'ok';
    case 'failed':
    case 'expired':
    case 'missing':
      return 'crit';
    case 'pending':
    case 'dispatched':
      return 'warn';
    default:
      return 'muted';
  }
}

function Waiting({ text }: { text: string }) {
  return (
    <div className="flex items-center gap-2 text-xs text-text-dim">
      <Spinner size="xs" />
      <span>{text}</span>
    </div>
  );
}

function EndHeader({
  end,
  deviceId,
  deviceName,
  children,
}: {
  end: number;
  deviceId: number;
  deviceName: (id: number) => string | undefined;
  children?: ReactNode;
}) {
  const name = deviceName(deviceId);
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span className="font-semibold text-text">End {end === 0 ? 'A' : 'B'}</span>
      <span className="min-w-0 break-words text-xs text-text-dim">
        {name ? name : `device #${deviceId}`}
      </span>
      {children}
    </div>
  );
}

function ApplyReportView({ report }: { report: ApplyReport }) {
  const remove = report.op === 'remove';
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center gap-1.5">
        {remove ? (
          <Badge tone={report.applied ? 'ok' : 'crit'}>
            {report.applied ? 'removed' : 'remove incomplete'}
          </Badge>
        ) : (
          <>
            <Badge tone={report.applied ? 'ok' : 'crit'}>
              {report.applied ? 'applied' : report.aborted ? 'aborted' : 'apply failed'}
            </Badge>
            <Badge tone={report.verified ? 'ok' : report.applied ? 'warn' : 'crit'}>
              {report.verified ? 'verified' : 'unverified'}
            </Badge>
            {report.conflict ? <Badge tone="warn">collision</Badge> : null}
          </>
        )}
        {typeof report.steps_ok === 'number' && typeof report.steps_total === 'number' ? (
          <span className="text-[11px] text-text-dim">
            {report.steps_ok}/{report.steps_total} steps ok
          </span>
        ) : null}
      </div>
      {report.error ? (
        <div className="break-words text-xs text-sig-crit-text">{report.error}</div>
      ) : null}
      {report.steps.length > 0 ? (
        <ul className="space-y-0.5">
          {report.steps.map((s, i) => (
            <li key={i} className="break-all font-mono text-[11px] text-text-dim">
              {s.ok ? '✓' : '✗'} {s.op} {s.path} (HTTP {s.status ?? 0})
              {s.note ? ` — ${s.note}` : ''}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function DeployEndCard({
  view,
  run,
  terminal,
  deviceName,
}: {
  view: EndView;
  run: RunState;
  terminal: boolean;
  deviceName: (id: number) => string | undefined;
}) {
  const sa = saVerdict(view.sa);
  const withApply = showApply(run) && (view.applyStatus !== undefined || view.apply);
  const phase = withApply ? applyPhase(view, terminal) : null;
  const rb = view.rollback ? rollbackPhase(view.rollback, run.status) : null;
  const saInFlight =
    !terminal && (view.saStatus === 'pending' || view.saStatus === 'dispatched') && !view.sa;
  return (
    <div
      className="min-w-0 space-y-2 rounded-lg border border-border bg-bg-panel/40 p-3"
      data-testid={`ipsec-op-end-${view.end}`}
    >
      <EndHeader end={view.end} deviceId={view.device_id} deviceName={deviceName}>
        {view.applyStatus && withApply ? (
          <Badge tone={commandTone(view.applyStatus)}>{view.applyStatus}</Badge>
        ) : null}
        {sa ? (
          <Badge tone={sa === 'up' ? 'ok' : sa === 'down' ? 'crit' : 'warn'}>SA {sa}</Badge>
        ) : null}
      </EndHeader>

      {phase ? (
        <div className="space-y-1">
          <div className="text-[10px] uppercase tracking-wide text-text-faint">Deploy</div>
          {phase.kind === 'report' ? <ApplyReportView report={phase.report} /> : null}
          {phase.kind === 'waiting' ? <Waiting text="Waiting for the collector to run this…" /> : null}
          {phase.kind === 'raw' ? (
            <div className="break-words font-mono text-[11px] text-text-dim">{phase.text}</div>
          ) : null}
          {phase.kind === 'no-result' ? (
            <div className="text-xs text-text-dim">{phase.label}</div>
          ) : null}
        </div>
      ) : null}

      {saInFlight ? <Waiting text="Checking SA liveness on the device…" /> : null}
      {view.sa?.raw_error ? (
        <div className="break-words text-[11px] text-text-dim">SA: {view.sa.raw_error}</div>
      ) : null}

      {rb && view.rollback ? (
        <div className="space-y-1">
          <div className="text-[10px] uppercase tracking-wide text-text-faint">Rollback</div>
          {rb.kind === 'waiting' ? <Waiting text="Waiting for the collector to remove this…" /> : null}
          {rb.kind === 'removed' ? (
            view.rollback.report ? (
              <ApplyReportView report={view.rollback.report} />
            ) : (
              <Badge tone="ok">removed</Badge>
            )
          ) : null}
          {rb.kind === 'skipped' ? (
            <div className="text-xs text-sig-warn-text">
              Skipped — {rb.reason}. Its objects, if any, must be cleaned by hand.
            </div>
          ) : null}
          {rb.kind === 'incomplete' ? (
            <div className="space-y-1">
              {view.rollback.report ? <ApplyReportView report={view.rollback.report} /> : null}
              {/* The report already prints its own error; say it once. */}
              {rb.reason !== view.rollback.report?.error ? (
                <div className="break-words text-xs text-sig-crit-text">{rb.reason}</div>
              ) : null}
            </div>
          ) : null}
          {rb.kind === 'no-result' ? <div className="text-xs text-text-dim">{rb.label}</div> : null}
        </div>
      ) : null}
    </div>
  );
}

/**
 * The hand-cleanup CLI for a rollback that reached an end's API on no step
 * (a FortiGate whose IPsec gateway interface carries its management address
 * loses HTTPS to IKE-over-TCP; SSH still works). Pasted CLI has no ownership
 * check, so the server splits the keys: `cli` holds only objects this deploy
 * created; `verify_first` must be confirmed by comment before deleting.
 */
function ManualCleanupView({
  items,
  deviceName,
}: {
  items: ManualCleanup[];
  deviceName: (id: number) => string | undefined;
}) {
  const { toast } = useToast();
  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      toast({ title: 'CLI copied', variant: 'success' });
    } catch {
      toast({ title: 'Copy failed — select the text instead', variant: 'warning' });
    }
  };
  return (
    <div className="space-y-3 rounded-md border border-sig-warn/40 bg-sig-warn/10 p-2.5" data-testid="ipsec-op-manual-cleanup">
      <div className="text-xs font-semibold text-sig-warn-text">
        Clean up by hand — the device API could not be reached
      </div>
      {items.map((m) => (
        <div key={m.end} className="space-y-1.5 text-xs">
          <div className="font-semibold text-text">
            End {m.end === 0 ? 'A' : 'B'} ({m.device_name || deviceName(m.device_id) || `device ${m.device_id}`})
            {m.cause ? <span className="font-normal text-text-dim"> — {m.cause}</span> : null}
          </div>
          <div className="break-words text-text-dim">
            Over SSH, delete in this order (FortiOS refuses a phase1 that is still referenced). Before
            deleting, confirm each object's comment is <code className="font-mono">{m.owner_tag}</code>{' '}
            (e.g. <code className="font-mono">show firewall policy &lt;id&gt;</code>). On a multi-VDOM box, run{' '}
            <code className="font-mono">config vdom</code> / <code className="font-mono">edit &lt;vdom&gt;</code> first.
            If a delete still says the object is in use,{' '}
            <code className="font-mono">diagnose sys cmdb refcnt show system.interface.name {m.owner_tag}</code> lists
            what references it. Then Retry rollback: objects already gone count as removed.
          </div>
          {m.cli ? (
            <>
              <pre className="overflow-auto whitespace-pre rounded-md bg-bg-panel p-2.5 font-mono text-[11px] text-text select-text">
                {m.cli}
              </pre>
              <Button variant="secondary" size="sm" onClick={() => void copy(m.cli)}>
                Copy CLI
              </Button>
            </>
          ) : null}
          {m.verify_first ? (
            <>
              <div className="break-words text-sig-warn-text">
                Delete these only if <code className="font-mono">show</code> reports comment{' '}
                <code className="font-mono">{m.owner_tag}</code> — this deploy may not have created them:
              </div>
              <pre className="overflow-auto whitespace-pre rounded-md bg-bg-panel p-2.5 font-mono text-[11px] text-text select-text">
                {m.verify_first}
              </pre>
            </>
          ) : null}
        </div>
      ))}
    </div>
  );
}

function PreflightEndCard({
  end,
  exhausted,
  deviceName,
}: {
  end: PreflightEnd;
  exhausted: boolean;
  deviceName: (id: number) => string | undefined;
}) {
  const r = end.report;
  // Blockers render whether or not the report parsed: a failed, expired or
  // truncated preflight has no report yet still carries the "run preflight"
  // blocker the banner above announces.
  const blockersEl: ReactNode =
    end.blockers.length > 0 ? (
      <div
        className="rounded-md border border-sig-crit/40 bg-sig-crit/10 p-2.5"
        data-testid={`ipsec-op-blockers-${end.end}`}
      >
        <div className="text-xs font-semibold text-sig-crit-text">
          Blocks deploy · {end.blockers.length} item{end.blockers.length === 1 ? '' : 's'} — Deploy
          is refused until this is resolved
        </div>
        <ul className="mt-1.5 space-y-1.5">
          {end.blockers.map((b, i) => (
            <li key={i} className="text-xs">
              <div className="font-semibold text-text">{b.title || b.code}</div>
              {b.detail ? <div className="break-words text-text-dim">{b.detail}</div> : null}
              {b.remedy ? <div className="break-words text-text-faint">{b.remedy}</div> : null}
            </li>
          ))}
        </ul>
      </div>
    ) : null;
  let body: ReactNode;
  if (!r) {
    // A terminal end with no parseable report must never spin: show what the
    // collector left, so it cannot hide the real message (V1 :1730).
    if (end.status === 'none') {
      body = (
        <div className="text-xs text-sig-warn-text">
          The preflight was not recorded for this end — run it again.
        </div>
      );
    } else if (end.status === 'succeeded' || end.status === 'failed' || end.status === 'expired') {
      body = (
        <div
          className={cn(
            'break-words text-xs',
            end.status === 'succeeded' ? 'text-text-dim' : 'text-sig-crit-text',
          )}
        >
          {end.raw_result || 'Completed but returned no report.'}
        </div>
      );
    } else if (exhausted) {
      body = (
        <div className="text-xs text-sig-warn-text">
          Still waiting — the collector hasn't run this yet. Confirm the device has a collector
          assigned and is online, then check again.
        </div>
      );
    } else {
      body = <Waiting text="Waiting for the collector to run this check…" />;
    }
    if (blockersEl) {
      body = (
        <div className="space-y-1.5">
          {body}
          {blockersEl}
        </div>
      );
    }
  } else {
    const verdict = collisionVerdict(r);
    body = (
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={r.reachable ? 'ok' : 'crit'}>{r.reachable ? 'reachable' : 'unreachable'}</Badge>
          <Badge tone={r.auth_ok ? 'ok' : 'crit'}>{r.auth_ok ? 'auth ok' : 'auth failed'}</Badge>
          {verdict === 'collision' ? <Badge tone="crit">name collision</Badge> : null}
          {verdict === 'not-run' ? <Badge tone="warn">collision check not run</Badge> : null}
          {verdict === 'inconclusive' ? <Badge tone="warn">collision check inconclusive</Badge> : null}
          {verdict === 'clear' ? <Badge tone="ok">no collision</Badge> : null}
          {end.blockers.length > 0 ? <Badge tone="crit">blocks deploy</Badge> : null}
          {end.advisories.length > 0 ? (
            <Badge tone="warn">
              {end.advisories.length} advisor{end.advisories.length === 1 ? 'y' : 'ies'}
            </Badge>
          ) : null}
        </div>
        {r.os_version ? <div className="text-[11px] text-text-dim">version: {r.os_version}</div> : null}
        {r.error ? <div className="break-words text-xs text-sig-crit-text">{r.error}</div> : null}
        {r.checks.length > 0 ? (
          <ul className="space-y-0.5">
            {r.checks.map((c, i) =>
              isGuardCheck(c.check) ? (
                // A guard read's verdict is the blocker/advisory below; its
                // collector note ("advisory read … check skipped") is not.
                <li key={i} className="break-all font-mono text-[11px] text-text-faint">
                  · {c.check} — port-ownership read (HTTP {c.status_code ?? 0})
                </li>
              ) : (
                <li key={i} className="break-all font-mono text-[11px] text-text-dim">
                  {checkMark(c)} {c.check} (HTTP {c.status_code ?? 0})
                  {c.note ? ` — ${c.note}` : ''}
                </li>
              ),
            )}
          </ul>
        ) : null}
        {blockersEl}
        {end.advisories.length > 0 ? (
          <div className="rounded-md border border-sig-warn/40 bg-sig-warn/10 p-2.5">
            <div className="text-xs font-semibold text-sig-warn-text">
              Advisory · {end.advisories.length} item{end.advisories.length === 1 ? '' : 's'} — this
              does not block the deploy
            </div>
            <ul className="mt-1.5 space-y-1.5">
              {end.advisories.map((a, i) => (
                <li key={i} className="text-xs">
                  <div className="font-semibold text-text">{a.title || 'Advisory'}</div>
                  {a.detail ? <div className="break-words text-text-dim">{a.detail}</div> : null}
                  {a.remedy ? <div className="break-words text-text-faint">{a.remedy}</div> : null}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    );
  }
  return (
    <div
      className="min-w-0 space-y-2 rounded-lg border border-border bg-bg-panel/40 p-3"
      data-testid={`ipsec-op-end-${end.end}`}
    >
      <EndHeader end={end.end} deviceId={end.device_id} deviceName={deviceName}>
        <Badge tone={commandTone(end.status)}>{end.status}</Badge>
      </EndHeader>
      {body}
    </div>
  );
}

export function IpsecOperationPanel({
  tunnelId,
  tunnelName,
  op,
  runId,
  startedHere,
  polling,
  startError,
  startBlockers = [],
  startFindings = [],
  onPreflight,
  onClose,
  onRollback,
  onReset,
  resetPending = false,
  canAct = true,
  onTerminal,
  deviceName,
}: IpsecOperationPanelProps) {
  const { toast } = useToast();
  const [startedAt] = useState(() => Date.now());
  // The run state is folded INSIDE the query function: the query's data is the
  // reduced run, so every rule that depends on earlier frames lives in
  // reduceRun and the render reads one value.
  const [initialRunState] = useState(() => initialRun(op, startedHere, startedAt));
  const runRef = useRef<RunState>(initialRunState);
  const pollsRef = useRef(0);
  // Reads are stamped in REQUEST order. Two can overlap (Check again during
  // an interval read, a retry); a reply older than the last one folded is
  // dropped, so a late frame can never move the run backwards (up → deploying).
  const reqSeq = useRef(0);
  const foldedSeq = useRef(0);
  const lastPreflight = useRef<PreflightResult | null>(null);
  // "Check again" re-arms the window from the poll count at that moment.
  const [armBase, setArmBase] = useState(0);
  const [confirm, setConfirm] = useState<'rollback' | 'reset' | null>(null);

  const query = useQuery<OpData>({
    queryKey: ['ipsec-op', tunnelId, op, runId],
    queryFn: async () => {
      reqSeq.current += 1;
      const seq = reqSeq.current;
      if (op === 'preflight') {
        const wire = await apiFetch<PreflightResultWire>(
          `/admin/api/ipsec/tunnels/${tunnelId}/preflight`,
        );
        if (seq > foldedSeq.current || !lastPreflight.current) {
          foldedSeq.current = seq;
          lastPreflight.current = normalisePreflight(wire);
          pollsRef.current += 1;
        }
        return { kind: 'preflight', result: lastPreflight.current as PreflightResult, polls: pollsRef.current };
      }
      const wire = await apiFetch<DeployFrameWire>(`/admin/api/ipsec/tunnels/${tunnelId}/deploy`);
      const prior = runRef.current;
      if (seq > foldedSeq.current) {
        foldedSeq.current = seq;
        runRef.current = reduceRun(prior, normaliseDeployFrame(wire), Date.now());
        pollsRef.current += 1;
      }
      return { kind: 'deploy', run: runRef.current, polls: pollsRef.current };
    },
    enabled: polling,
    gcTime: 0,
    retry: 1,
    refetchInterval: (q) => {
      // TanStack keeps an interval running while the query is in error; the
      // poll must stop and let the operator choose to check again.
      if (q.state.status === 'error') return false;
      if (dataTerminal(q.state.data)) return false;
      if ((q.state.data?.polls ?? 0) - armBase >= windowPolls(op)) return false;
      return POLL_INTERVAL_MS;
    },
  });

  const data = query.data;
  const terminal = dataTerminal(data);
  const exhausted = !terminal && (data?.polls ?? 0) - armBase >= windowPolls(op);
  const failedRead = query.status === 'error';
  const active = polling && !terminal && !exhausted && !failedRead && !startError;

  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [active]);

  const fired = useRef(false);
  const terminalStatus =
    data?.kind === 'deploy' ? data.run.status : terminal ? 'preflight-complete' : '';
  useEffect(() => {
    if (terminal && !fired.current) {
      fired.current = true;
      onTerminal(terminalStatus);
    }
  }, [terminal, terminalStatus, onTerminal]);

  const checkAgain = () => {
    setArmBase(data?.polls ?? 0);
    void query.refetch();
  };

  const run = data?.kind === 'deploy' ? data.run : null;
  const preflight = data?.kind === 'preflight' ? data.result : null;

  const totalSec = (now - startedAt) / 1000;
  const phaseSec = run && run.frames > 0 ? (now - run.phaseStartedAt) / 1000 : totalSec;

  const stepText =
    op === 'preflight'
      ? 'Running preflight…'
      : run && run.frames > 0
        ? runLabel(run)
        : 'Checking for results…';

  const reason = run ? runReasonText(run) : '';
  const copyReason = async () => {
    try {
      await navigator.clipboard.writeText(reason);
      toast({ title: 'Reason copied', variant: 'success' });
    } catch {
      toast({ title: 'Copy failed — select the text instead', variant: 'warning' });
    }
  };

  let statusBlock: ReactNode = null;
  if (startError) {
    statusBlock = (
      <div className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 p-3" role="alert">
        <div className="text-sm font-semibold text-sig-crit-text">
          The {op === 'preflight' ? 'preflight' : op} could not be started
        </div>
        {startBlockers.length > 0 ? (
          <ul className="mt-1.5 space-y-1.5" data-testid="ipsec-op-refused-blockers">
            {startBlockers.map((b, i) => (
              <li key={i} className="text-xs">
                <div className="font-semibold text-text">
                  End {b.end === 0 ? 'A' : 'B'}
                  {b.device_name ? ` (${b.device_name})` : ''}: {b.title || b.code}
                </div>
                {b.detail ? <div className="break-words text-text-dim">{b.detail}</div> : null}
                {b.remedy ? <div className="break-words text-text-faint">{b.remedy}</div> : null}
              </li>
            ))}
          </ul>
        ) : startFindings.length > 0 ? (
          <div className="mt-1.5 space-y-1.5" data-testid="ipsec-op-refused-findings">
            <div className="break-words text-xs text-text">
              {startError}. Nothing was written. Edit the tunnel to resolve{' '}
              {startFindings.length === 1 ? 'this finding' : `these ${startFindings.length} findings`}:
            </div>
            <ul className="space-y-1">
              {startFindings.map((f, i) => (
                <li key={`${f.code}-${i}`} className="break-words text-xs text-text-dim">
                  <span className="font-semibold text-text">{findingOwner(f)}</span> — {f.message}
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <div className="mt-1 break-words text-xs text-text">{startError}</div>
        )}
        {onPreflight && canAct && startBlockers.some((b) => b.code === 'preflight_required') ? (
          <div className="mt-2">
            <Button size="sm" onClick={onPreflight}>
              Run preflight
            </Button>
          </div>
        ) : null}
      </div>
    );
  } else if (!polling) {
    statusBlock = (
      <div className="flex items-center gap-2 text-xs text-text-dim">
        <Spinner />
        <span role="status" aria-live="polite">
          Starting the {op}…
        </span>
      </div>
    );
  } else if (active) {
    const firstPhase = phaseSec <= 90;
    statusBlock = (
      <div className="space-y-1" data-testid="ipsec-op-status">
        <div className="flex flex-wrap items-center gap-2 text-sm text-text">
          <Spinner />
          {/* Only the step is a live region: the timer ticks every second. */}
          <span role="status" aria-live="polite" className="font-semibold">
            {stepText}
          </span>
          <span className="font-mono text-xs tabular-nums text-text-faint">
            {formatElapsed(phaseSec)}
          </span>
          {totalSec > phaseSec + 1.5 ? (
            <span className="font-mono text-xs tabular-nums text-text-faint">
              ({formatElapsed(totalSec)} total)
            </span>
          ) : null}
        </div>
        <div className="text-xs text-text-faint">
          {firstPhase
            ? 'The collector picks this step up on its next check-in (up to ~1 min).'
            : 'Still waiting.'}
        </div>
      </div>
    );
  } else if (failedRead && !terminal) {
    // A failed re-read after the run settled (Check again) must not replace
    // the terminal banner, its reason and its Rollback / Reset.
    statusBlock = (
      <div
        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 p-3"
        role="alert"
      >
        <span className="min-w-0 break-words text-xs text-sig-crit-text">
          Could not read the status — {query.error instanceof Error ? query.error.message : 'unknown error'}
        </span>
        <Button variant="secondary" size="sm" onClick={checkAgain}>
          Check again
        </Button>
      </div>
    );
  } else if (exhausted) {
    statusBlock = (
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-warn/40 bg-sig-warn/10 p-3">
        <span className="min-w-0 text-xs text-sig-warn-text">
          No {op === 'preflight' ? 'result' : 'terminal result'} after {formatElapsed(totalSec)} — the
          collector may be offline or the command is still queued.
        </span>
        <Button variant="secondary" size="sm" onClick={checkAgain}>
          Check again
        </Button>
      </div>
    );
  } else if (terminal && preflight) {
    const outcome = preflightOutcome(preflight);
    statusBlock = (
      <div className={cn('rounded-lg border p-3', TONE_CLASSES[outcome.tone])} role="status">
        <div className="text-sm font-semibold">{outcome.title}</div>
      </div>
    );
  } else if (terminal && run) {
    const outcome = runOutcome(run);
    const auto = runAuto(run);
    const recoverable = canAct && (run.status === 'error' || run.status === 'rollback_failed');
    statusBlock = (
      <div className={cn('space-y-2 rounded-lg border p-3', TONE_CLASSES[outcome.tone])}>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold" role="status">
            {outcome.title}
          </span>
          <Badge tone="muted">{run.status}</Badge>
          {auto ? <Badge tone="info">automatic rollback</Badge> : null}
        </div>
        {outcome.failure ? (
          <>
            <div className="text-[10px] uppercase tracking-wide text-text-faint">
              Reason — stays here until you close the panel
            </div>
            <pre
              className="max-h-[38vh] overflow-auto whitespace-pre-wrap break-words rounded-md bg-bg-panel p-2.5 font-mono text-[11px] text-text select-text"
              data-testid="ipsec-op-reason"
            >
              {reason}
            </pre>
          </>
        ) : run.note ? (
          <div className="break-words text-xs text-text">{run.note}</div>
        ) : null}
        <div className="flex flex-wrap items-center gap-2">
          {outcome.failure ? (
            <Button variant="secondary" size="sm" onClick={() => void copyReason()}>
              Copy
            </Button>
          ) : null}
          {recoverable ? (
            <>
              <Button variant="secondary" size="sm" onClick={() => setConfirm('rollback')}>
                Rollback
              </Button>
              <Button variant="secondary" size="sm" onClick={() => setConfirm('reset')}>
                Reset…
              </Button>
            </>
          ) : null}
          {outcome.failure ? (
            <Button variant="default" size="sm" onClick={onClose}>
              Acknowledge &amp; close
            </Button>
          ) : null}
        </div>
        {run.manualCleanup.length > 0 ? (
          <ManualCleanupView items={run.manualCleanup} deviceName={deviceName} />
        ) : null}
      </div>
    );
  }

  return (
    <>
      <SlideOverDrawer
        open
        onOpenChange={(open) => {
          if (!open) onClose();
        }}
        title={`${OP_TITLE[op]}: ${tunnelName}`}
        subtitle={OP_SUBTITLE[op]}
        size="xl"
      >
        <div className="space-y-4" data-testid="ipsec-op-panel">
          {statusBlock}

          {run && collisionCard(run) === 'advice' ? (
            <div className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 p-3 text-xs">
              <div className="font-semibold text-sig-warn-text">Object collision — nothing was written</div>
              <p className="mt-1 break-words text-text-dim">
                One or more objects already exist at this tunnel's keys
                {run.collisions.length > 0 ? (
                  <>
                    {' '}
                    (<span className="font-mono">{run.collisions.join(', ')}</span>)
                  </>
                ) : null}
                .
              </p>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-text-dim">
                <li>
                  <b>If they are ours</b> (a previous partial deploy): roll back first, then deploy
                  again.
                </li>
                <li>
                  <b>If they are not ours</b> (a configuration the collector reported as foreign): do
                  NOT roll back — resolve the conflicting object on the device, then retry.
                </li>
              </ul>
            </div>
          ) : null}
          {run && collisionCard(run) === 'evidence' ? (
            <div
              className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 p-3 text-xs"
              data-testid="ipsec-op-collision-evidence"
            >
              <div className="font-semibold text-sig-warn-text">Object collision — why the deploy failed</div>
              <p className="mt-1 break-words text-text-dim">
                These objects already existed on the device
                {run.collisions.length > 0 ? (
                  <>
                    {': '}
                    <span className="font-mono">{run.collisions.join(', ')}</span>
                  </>
                ) : null}
                . The rollback leaves them in place: the collector never removes an object it did
                not create. Resolve them on the device before deploying again.
              </p>
            </div>
          ) : null}

          {preflight && preflight.ends.length > 0 ? (
            <div className="grid gap-3 md:grid-cols-2">
              {preflight.ends.map((e) => (
                <PreflightEndCard key={e.end} end={e} exhausted={exhausted} deviceName={deviceName} />
              ))}
            </div>
          ) : null}

          {run && run.ends.length > 0 ? (
            <div className="grid gap-3 md:grid-cols-2">
              {run.ends.map((e) => (
                <DeployEndCard
                  key={e.end}
                  view={e}
                  run={run}
                  terminal={terminal}
                  deviceName={deviceName}
                />
              ))}
            </div>
          ) : null}
        </div>
      </SlideOverDrawer>

      <ConfirmDialog
        open={confirm === 'rollback'}
        onOpenChange={(open) => {
          if (!open) setConfirm(null);
        }}
        title={`Roll back ${tunnelName}?`}
        description="Rollback removes this tunnel's Phase 1/Phase 2 configuration from every endpoint it was deployed to. Traffic on the tunnel stops. An endpoint that has been retired or removed is skipped — its objects, if any, must be cleaned by hand."
        confirmLabel="Roll back tunnel"
        onConfirm={() => {
          setConfirm(null);
          onRollback();
        }}
      />
      <ConfirmDialog
        open={confirm === 'reset'}
        onOpenChange={(open) => {
          if (!open) setConfirm(null);
        }}
        title={`Reset ${tunnelName} to draft?`}
        description="Reset force-clears the deploy record and returns the tunnel to draft WITHOUT touching the devices. If a device still holds this tunnel's objects they stay there and must be cleaned by hand. Use it only when a rollback cannot complete."
        confirmLabel="Reset tunnel"
        destructive
        pending={resetPending}
        onConfirm={() => {
          setConfirm(null);
          onReset();
        }}
      />
    </>
  );
}
