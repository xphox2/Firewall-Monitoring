/**
 * The pure half of the IPSec operation panel (preflight / deploy / rollback /
 * recheck progress).
 *
 * V1 (cmd/api/static/js/admin-ipsec.js:1675-2228) kept this logic inline in its
 * modal code. It lives here instead so every rule can be tested without a DOM —
 * the V2 test environment is node-only — and so the panel component holds no
 * ad-hoc "what does this frame mean" logic of its own.
 *
 * WHY a reducer at all: the server's progress frames are NOT self-sufficient.
 * The deploy saga is advanced by whoever reads it first — this panel's poll, the
 * V1 modal, or the server's background advancer — and each transition is served
 * exactly once, to whichever reader made it. A panel that rendered only the
 * latest frame would lose the failed step's reason, the "automatic rollback"
 * flag and the SA badges whenever somebody else won the transition. `reduceRun`
 * folds every frame into one run state with explicit "sticky" rules instead.
 */

import type { Finding } from './ipsec';

export type IpsecOp = 'preflight' | 'deploy' | 'rollback' | 'recheck';

// ---------------------------------------------------------------------------
// Wire types. Every list may arrive as JSON null (a Go nil slice), so each one
// is typed `| null` on the wire and normalised ONCE, at the fetch.
// ---------------------------------------------------------------------------

/** One read-only check of a preflight (the collector's StepResult). */
export interface PreflightCheck {
  check?: string;
  path?: string;
  status_code?: number;
  ok?: boolean;
  present?: boolean;
  collision?: boolean;
  indeterminate?: boolean;
  note?: string;
}

/** The collector's PreflightReport. */
export interface PreflightReport {
  vendor?: string;
  reachable?: boolean;
  auth_ok?: boolean;
  os_version?: string;
  conflict?: boolean;
  indeterminate?: boolean;
  checks: PreflightCheck[];
  error?: string;
}

/** A NON-BLOCKING finding about pre-existing device state. */
export interface PreflightAdvisory {
  check?: string;
  title?: string;
  detail?: string;
  remedy?: string;
  subject?: string;
}

/**
 * A BLOCKING finding: the server refuses Deploy while one stands (the
 * FortiGate IKE-TCP lockout guard). `code` is ike_tcp_lockout,
 * lockout_undecidable or preflight_required.
 */
export interface PreflightBlocker {
  code: string;
  check?: string;
  title?: string;
  detail?: string;
  remedy?: string;
  subject?: string;
}

/** A refused deploy's 409 body lists the blockers per end. */
export interface DeployBlocker extends PreflightBlocker {
  end: number;
  device_id?: number;
  device_name?: string;
}

/**
 * deployRefusalBlockers pulls the structured blockers out of a refused deploy
 * (HTTP 409, body `{ data: { blockers: [...] } }`, kept on ApiError.details).
 * Anything else — another status, no body, a null list — yields [].
 */
export function deployRefusalBlockers(err: unknown): DeployBlocker[] {
  const e = err as { status?: unknown; details?: unknown } | null;
  if (!e || e.status !== 409 || typeof e.details !== 'object' || e.details === null) return [];
  const data = (e.details as { data?: unknown }).data;
  if (typeof data !== 'object' || data === null) return [];
  const list = (data as { blockers?: unknown }).blockers;
  return Array.isArray(list) ? (list.filter((b) => b && typeof b === 'object') as DeployBlocker[]) : [];
}

/**
 * The stored tunnel as `GET /admin/api/ipsec/tunnels/:id` returns it
 * (GetIPSecTunnel), with its findings as `validation` (omitted when none).
 */
export interface DeployCheck {
  status?: string;
  validation?: Finding[] | null;
}

function blockingOnly(list: readonly Finding[] | null | undefined): Finding[] {
  return (list ?? []).filter(
    (finding) => finding && typeof finding === 'object' && finding.severity === 'block',
  );
}

/**
 * The stored tunnel's blocking findings, shown in the Deploy confirmation as
 * information only.
 *
 * They are NOT the deploy's gate: the deploy first coerces each IKE identity
 * type to one both vendors render, then validates, so it can fix a finding
 * listed here or raise one not listed here. Holding Deploy back on this list
 * could refuse a tunnel the server would deploy, so the server decides and its
 * refusal names its own findings (deployRefusalFindings).
 */
export function deployBlockingFindings(check: DeployCheck | null | undefined): Finding[] {
  return blockingOnly(check?.validation);
}

/**
 * deployRefusalFindings pulls the validation findings out of a deploy the
 * server refused (HTTP 409, body `{ data: { validation: [...] } }`, kept on
 * ApiError.details): exactly the findings the deploy decided on. Only the
 * blocking ones are returned - they are why nothing was written. Anything else
 * (another status, no body, a null list) yields [].
 */
export function deployRefusalFindings(err: unknown): Finding[] {
  const e = err as { status?: unknown; details?: unknown } | null;
  if (!e || e.status !== 409 || typeof e.details !== 'object' || e.details === null) return [];
  const data = (e.details as { data?: unknown }).data;
  if (typeof data !== 'object' || data === null) return [];
  const list = (data as { validation?: unknown }).validation;
  return Array.isArray(list) ? blockingOnly(list as Finding[]) : [];
}

/** "End A", "End B" or "Tunnel": whom a finding is about. */
export function findingOwner(finding: Pick<Finding, 'end'>): string {
  if (finding.end === null || finding.end === undefined) return 'Tunnel';
  return finding.end === 0 ? 'End A' : 'End B';
}

/**
 * The preflight's IKE-TCP lockout guard reads (gd_*). Their outcome is
 * expressed by the blockers/advisories, not by the row's own ✓/✗ — a 403 on
 * the admin port, say, is harmless when another read rules the lockout out.
 */
export function isGuardCheck(check: string | undefined): boolean {
  return Boolean(check && check.startsWith('gd_'));
}

export interface PreflightEnd {
  end: number;
  device_id: number;
  /** pending / dispatched / succeeded / failed / expired, or "none". */
  status: string;
  report: PreflightReport | null;
  advisories: PreflightAdvisory[];
  /** What the deploy gate would refuse on; empty while the preflight runs. */
  blockers: PreflightBlocker[];
  raw_result?: string;
}

export interface PreflightResult {
  tunnel_id?: number;
  ends: PreflightEnd[];
}

export type PreflightReportWire = Omit<PreflightReport, 'checks'> & {
  checks?: PreflightCheck[] | null;
};

export interface PreflightResultWire {
  tunnel_id?: number;
  ends?: Array<
    Omit<PreflightEnd, 'report' | 'advisories' | 'blockers'> & {
      report?: PreflightReportWire | null;
      advisories?: PreflightAdvisory[] | null;
      blockers?: PreflightBlocker[] | null;
    }
  > | null;
}

/** One step of an apply / remove (only failed steps are listed). */
export interface ApplyStep {
  op?: string;
  path?: string;
  status?: number;
  ok?: boolean;
  note?: string;
}

/** The collector's ApplyReport (op "apply" or "remove"). */
export interface ApplyReport {
  op?: string;
  applied?: boolean;
  verified?: boolean;
  aborted?: boolean;
  conflict?: boolean;
  collisions: string[];
  steps_ok?: number;
  steps_total?: number;
  steps: ApplyStep[];
  error?: string;
}

export type ApplyReportWire = Omit<ApplyReport, 'collisions' | 'steps'> & {
  collisions?: string[] | null;
  steps?: ApplyStep[] | null;
};

/** The per-end SA liveness, parsed server-side by the vendor driver. */
export interface TunnelStatus {
  ike?: string;
  child?: string;
  raw_error?: string;
}

interface DeployEndWire {
  end: number;
  device_id: number;
  status: string;
  report?: ApplyReportWire | null;
  raw_result?: string;
  sa?: TunnelStatus | null;
}

interface RollbackEndWire {
  end: number;
  device_id: number;
  status: string;
  report?: ApplyReportWire | null;
  raw_result?: string;
  skipped?: boolean;
  skip_reason?: string;
  fail_reason?: string;
}

/**
 * Any frame `GET …/deploy` can send. The server has four shapes:
 *
 *   - classify   — deploying / settled: `ends` are the APPLY commands, plus
 *                  `conflict` / `collisions` / `sa_pending`;
 *   - sa         — the SA-liveness evaluation: `ends` are the SA PROBE commands
 *                  (no `conflict`), with `sa_pending`;
 *   - rollback   — `op: "rollback"` with `auto` and `rollback_ends`, on a
 *                  rolling_back frame, a kept rollback_failed record, and the
 *                  auto-rollback transition frame;
 *   - cleared    — the deploy record is gone: `{status, ends: [], note}`.
 */
export interface DeployFrameWire {
  tunnel_id?: number;
  status?: string;
  note?: string;
  op?: string;
  auto?: boolean;
  sa_pending?: boolean;
  conflict?: boolean;
  collisions?: string[] | null;
  ends?: DeployEndWire[] | null;
  apply_ends?: DeployEndWire[] | null;
  rollback_ends?: RollbackEndWire[] | null;
  /** The frame's kind, stated by the server (v0.11.468+). */
  frame?: string;
  /** Hand-cleanup CLI per unreachable end of a failed rollback (v0.11.470+). */
  manual_cleanup?: ManualCleanup[] | null;
}

/**
 * One end of a rollback_failed tunnel whose API answered on no step: the
 * FortiOS CLI to paste over SSH. `cli` holds only objects this deploy created;
 * `verify_first` holds keys to delete only once `show` confirms their comment
 * is `owner_tag` (pasted CLI has no ownership check).
 */
export interface ManualCleanup {
  end: number;
  device_id: number;
  device_name?: string;
  owner_tag: string;
  cause?: string;
  cli: string;
  verify_first: string;
}

export type DeployFrameKind = 'classify' | 'sa' | 'rollback' | 'cleared';

const FRAME_KINDS: ReadonlySet<string> = new Set(['classify', 'sa', 'rollback', 'cleared']);

export interface DeployEnd {
  end: number;
  device_id: number;
  status: string;
  report: ApplyReport | null;
  raw_result?: string;
  sa: TunnelStatus | null;
}

export interface RollbackEnd {
  end: number;
  device_id: number;
  status: string;
  report: ApplyReport | null;
  raw_result?: string;
  skipped: boolean;
  skip_reason?: string;
  fail_reason?: string;
}

/** A normalised frame. `auto` / `conflict` stay undefined when not SENT. */
export interface DeployFrame {
  kind: DeployFrameKind;
  status: string;
  note: string;
  op?: string;
  auto?: boolean;
  saPending: boolean;
  conflict?: boolean;
  collisions: string[];
  ends: DeployEnd[];
  applyEnds: DeployEnd[];
  rollbackEnds: RollbackEnd[];
  manualCleanup: ManualCleanup[];
}

function normaliseApplyReport(r: ApplyReportWire | null | undefined): ApplyReport | null {
  if (!r || typeof r !== 'object') return null;
  return { ...r, collisions: r.collisions ?? [], steps: r.steps ?? [] };
}

function normaliseDeployEnd(e: DeployEndWire): DeployEnd {
  return {
    end: e.end,
    device_id: e.device_id,
    status: (e.status || 'none').toLowerCase(),
    report: normaliseApplyReport(e.report),
    raw_result: e.raw_result || undefined,
    sa: e.sa ?? null,
  };
}

export function normalisePreflight(wire: PreflightResultWire | null | undefined): PreflightResult {
  const ends = (wire?.ends ?? []).map((e) => ({
    end: e.end,
    device_id: e.device_id,
    status: (e.status || 'none').toLowerCase(),
    // A scalar JSON result (a collector error string) is not a report.
    report: e.report && typeof e.report === 'object' ? { ...e.report, checks: e.report.checks ?? [] } : null,
    advisories: e.advisories ?? [],
    blockers: e.blockers ?? [],
    raw_result: e.raw_result || undefined,
  }));
  return { tunnel_id: wire?.tunnel_id, ends };
}

export function normaliseDeployFrame(wire: DeployFrameWire | null | undefined): DeployFrame {
  const w = wire ?? {};
  const ends = (w.ends ?? []).map(normaliseDeployEnd);
  // The server names the kind. Inferring it from which keys are present is
  // only the fallback for an older server: a shape change there would route
  // a frame to the wrong reducer branch.
  let kind: DeployFrameKind;
  if (w.frame && FRAME_KINDS.has(w.frame)) kind = w.frame as DeployFrameKind;
  else if (w.op === 'rollback') kind = 'rollback';
  else if (w.conflict === undefined && w.sa_pending !== undefined) kind = 'sa';
  else if (w.conflict === undefined && ends.length === 0) kind = 'cleared';
  else kind = 'classify';
  return {
    kind,
    status: (w.status || '').toLowerCase(),
    note: w.note || '',
    op: w.op,
    auto: typeof w.auto === 'boolean' ? w.auto : undefined,
    saPending: w.sa_pending === true,
    conflict: typeof w.conflict === 'boolean' ? w.conflict : undefined,
    collisions: w.collisions ?? [],
    ends,
    applyEnds: (w.apply_ends ?? []).map(normaliseDeployEnd),
    rollbackEnds: (w.rollback_ends ?? []).map((e) => ({
      end: e.end,
      device_id: e.device_id,
      status: (e.status || 'none').toLowerCase(),
      report: normaliseApplyReport(e.report),
      raw_result: e.raw_result || undefined,
      skipped: e.skipped === true,
      skip_reason: e.skip_reason || undefined,
      fail_reason: e.fail_reason || undefined,
    })),
    manualCleanup: w.manual_cleanup ?? [],
  };
}

// ---------------------------------------------------------------------------
// Status gates — the same sets as V1's row actions (admin-ipsec.js:79-87).
// ---------------------------------------------------------------------------

/** A deploy needs no deploy record: the server refuses anything else with 409. */
export const IPSEC_DEPLOYABLE = new Set(['draft', 'rolled_back']);
/** A recheck re-verifies SA liveness of a tunnel that was deployed. */
export const IPSEC_RECHECKABLE = new Set(['up', 'down', 'degraded']);
/** Reset force-clears a stuck deploy record. */
export const IPSEC_RESETTABLE = new Set(['error', 'rollback_failed']);
/** A saga is in flight: the panel can be (re)opened on it without a POST. */
export const IPSEC_IN_FLIGHT = new Set(['deploying', 'rolling_back']);

export function canDeploy(status: string): boolean {
  return IPSEC_DEPLOYABLE.has(status);
}
export function canRecheck(status: string): boolean {
  return IPSEC_RECHECKABLE.has(status);
}
export function canReset(status: string): boolean {
  return IPSEC_RESETTABLE.has(status);
}
export function canViewProgress(status: string): boolean {
  return IPSEC_IN_FLIGHT.has(status);
}

/**
 * Which operation "View progress" watches. A rolling_back row is a rollback —
 * reopening it as a "deploy" run would invite the deploy-only auto inference
 * and mis-title an operator rollback.
 */
export function viewProgressOp(status: string): IpsecOp {
  return status === 'rolling_back' ? 'rollback' : 'deploy';
}

// ---------------------------------------------------------------------------
// Terminal rules and the poll windows.
// ---------------------------------------------------------------------------

export const POLL_INTERVAL_MS = 3000;
/** The collector runs commands on its ~60 s heartbeat; poll well past it. */
export const PREFLIGHT_WINDOW_MS = 150_000;
/** A deploy is two or more collector round-trips (apply, then SA verify). */
export const DEPLOY_WINDOW_MS = 300_000;

/**
 * The window as a number of POLLS, not wall-clock time: the poll pauses in a
 * hidden tab, and a wall-clock window would be used up while nothing polled.
 */
export function windowPolls(op: IpsecOp): number {
  return Math.ceil((op === 'preflight' ? PREFLIGHT_WINDOW_MS : DEPLOY_WINDOW_MS) / POLL_INTERVAL_MS);
}

const DEPLOY_TERMINAL = new Set([
  'degraded',
  'up',
  'down',
  'error',
  'rolled_back',
  'rollback_failed',
  // A tunnel reset elsewhere (Reset… in V1, or another admin) is back at draft:
  // nothing will ever move it again, so the poll must stop.
  'draft',
]);

/**
 * V1's deployTerminal (admin-ipsec.js:1994): degraded with SA probes still in
 * flight is NOT terminal — the up / down resolution is still to come.
 */
export function deployTerminal(status: string, saPending: boolean): boolean {
  if (status === 'degraded' && saPending) return false;
  return DEPLOY_TERMINAL.has(status);
}

const PREFLIGHT_END_TERMINAL = new Set(['succeeded', 'failed', 'expired', 'none']);

/**
 * Every end has an outcome. `none` counts: the poll only starts after the POST
 * succeeded, so `none` means "no preflight is recorded for this end's device"
 * (the record failed to persist, or the end's device was reassigned) — waiting
 * would spin the whole window for a result that can never arrive.
 */
export function preflightTerminal(result: PreflightResult | null | undefined): boolean {
  if (!result || result.ends.length === 0) return false;
  return result.ends.every((e) => PREFLIGHT_END_TERMINAL.has(e.status));
}

// ---------------------------------------------------------------------------
// The run reducer.
// ---------------------------------------------------------------------------

export interface EndView {
  end: number;
  device_id: number;
  /** The APPLY command's status (classify frames, apply_ends). */
  applyStatus?: string;
  apply?: ApplyReport | null;
  applyRaw?: string;
  /** The SA PROBE command's status (SA frames) — a different command. */
  saStatus?: string;
  sa?: TunnelStatus | null;
  rollback?: RollbackEnd;
}

export interface RunState {
  op: IpsecOp;
  /** True when THIS panel issued the POST; false for View progress. */
  startedHere: boolean;
  status: string;
  /** The latest non-empty note. */
  note: string;
  saPending: boolean;
  /** The last EXPLICIT auto flag a frame carried; null when none did. */
  explicitAuto: boolean | null;
  /** A frame carried rollback context (op: "rollback"). */
  sawRollback: boolean;
  conflict: boolean;
  collisions: string[];
  ends: EndView[];
  /** The richest failed-apply text seen on any frame of the run. */
  applyReason: string;
  /** The latest frame's hand-cleanup CLI (rollback_failed, unreachable ends). */
  manualCleanup: ManualCleanup[];
  phaseKey: string;
  phaseStartedAt: number;
  frames: number;
}

export function initialRun(op: IpsecOp, startedHere: boolean, now: number): RunState {
  return {
    op,
    startedHere,
    status: '',
    note: '',
    saPending: false,
    explicitAuto: null,
    sawRollback: op === 'rollback',
    conflict: false,
    collisions: [],
    ends: [],
    applyReason: '',
    manualCleanup: [],
    phaseKey: '',
    phaseStartedAt: now,
    frames: 0,
  };
}

function endLabel(end: number): string {
  return `End ${end === 0 ? 'A' : 'B'}`;
}

/**
 * The failed-apply detail of a frame: each failed apply's error plus each
 * failing step (V1 deployApplyFailure, admin-ipsec.js:2075-2093). Removes are
 * skipped — a remove succeeding is not the failure — and so is an end that
 * applied. A failed command with no parseable report contributes its raw
 * output, which is all the collector left.
 */
export function applyFailureText(ends: DeployEnd[]): string {
  const reasons: string[] = [];
  for (const e of ends) {
    const lbl = endLabel(e.end);
    const r = e.report;
    if (!r) {
      if ((e.status === 'failed' || e.status === 'expired') && e.raw_result) {
        reasons.push(`${lbl}: ${e.raw_result}`);
      }
      continue;
    }
    if (r.op === 'remove' || r.applied === true) continue;
    if (r.error) reasons.push(`${lbl}: ${r.error}`);
    for (const s of r.steps) {
      if (!s.ok) {
        reasons.push(
          `${lbl} · ${s.op ?? ''} ${s.path ?? ''} (HTTP ${s.status ?? 0})${s.note ? ` — ${s.note}` : ''}`,
        );
      }
    }
  }
  return reasons.join('\n');
}

function upsertEnd(ends: EndView[], end: number, deviceId: number): EndView {
  let view = ends.find((e) => e.end === end);
  if (!view) {
    view = { end, device_id: deviceId };
    ends.push(view);
    ends.sort((a, b) => a.end - b.end);
  }
  if (deviceId) view.device_id = deviceId;
  return view;
}

function mergeApplyEnds(ends: EndView[], frameEnds: DeployEnd[]) {
  for (const e of frameEnds) {
    const view = upsertEnd(ends, e.end, e.device_id);
    view.applyStatus = e.status;
    // A frame that omits the report never erases one already seen.
    if (e.report) view.apply = e.report;
    if (e.raw_result) view.applyRaw = e.raw_result;
    if (e.sa) view.sa = e.sa;
  }
}

/**
 * Fold one frame into the run.
 *
 * The sticky rules:
 *   - per end, the last apply report, SA and remove report SEEN are kept — a
 *     frame that omits one never erases it (SA frames carry no apply report,
 *     settled frames carry no SA);
 *   - the apply status and the SA probe status are two fields: they are two
 *     different commands, and one must not overwrite the other's badge;
 *   - an explicit `auto` sticks for the run;
 *   - the failure reason keeps the richest failed-apply text seen, so it
 *     survives into the frames that no longer carry the apply reports.
 */
export function reduceRun(prev: RunState, frame: DeployFrame, now: number): RunState {
  const ends = prev.ends.map((e) => ({ ...e }));
  switch (frame.kind) {
    case 'sa':
      for (const e of frame.ends) {
        const view = upsertEnd(ends, e.end, e.device_id);
        view.saStatus = e.status;
        if (e.sa) view.sa = e.sa;
      }
      break;
    case 'classify':
    case 'rollback':
      mergeApplyEnds(ends, frame.ends);
      break;
    case 'cleared':
      break;
  }
  mergeApplyEnds(ends, frame.applyEnds);
  for (const r of frame.rollbackEnds) {
    const view = upsertEnd(ends, r.end, r.device_id);
    const prior = view.rollback;
    view.rollback = { ...r, report: r.report ?? prior?.report ?? null };
  }

  // An operator rollback's kept-record frames list the ORIGINAL apply reports;
  // their old failure is not this run's reason (and their cards are hidden by
  // showApply), so only a run that is — or compensates — a deploy folds them.
  const explicitAuto = frame.auto !== undefined ? frame.auto : prev.explicitAuto;
  const foldApply = (prev.op !== 'rollback' && prev.op !== 'recheck') || explicitAuto === true;
  const failText = foldApply ? applyFailureText([...frame.ends, ...frame.applyEnds]) : '';
  const applyReason = failText.length > prev.applyReason.length ? failText : prev.applyReason;

  const sawRollback = prev.sawRollback || frame.kind === 'rollback';
  // The collision guidance describes the ORIGINAL apply. A rollback frame
  // forces conflict false, so only a frame that sent it is believed.
  const conflict = frame.conflict ?? prev.conflict;
  const collisions = frame.conflict !== undefined ? frame.collisions : prev.collisions;

  const status = frame.status || prev.status;
  const saPending = frame.saPending;
  const phaseKey = [
    status,
    ends
      .map((e) => `${e.applyStatus ?? ''}/${e.saStatus ?? ''}/${e.rollback?.status ?? ''}`)
      .join(','),
    saPending ? 'sa' : '',
  ].join('|');

  return {
    ...prev,
    status,
    note: frame.note || prev.note,
    saPending,
    explicitAuto,
    sawRollback,
    conflict,
    collisions,
    ends,
    applyReason,
    // The server recomputes it on every frame from the stored row, so the
    // latest frame is the truth (it empties once the tunnel is cleaned).
    manualCleanup: frame.manualCleanup,
    phaseKey,
    phaseStartedAt: phaseKey === prev.phaseKey ? prev.phaseStartedAt : now,
    frames: prev.frames + 1,
  };
}

export function runTerminal(run: RunState): boolean {
  return run.frames > 0 && deployTerminal(run.status, run.saPending);
}

// The notes the server writes for a rollback nobody's deploy failure caused
// (handlers_ipsec.go RollbackIPSecTunnel and the bulk orphaned rollback). A run
// that sees one must never be labelled "automatically rolled back".
const NOT_AUTOMATIC_NOTE_PREFIXES = [
  'rolled back — operator-initiated',
  'rolled back — bulk orphaned rollback',
];

/**
 * Was the rollback automatic?
 *
 * An explicit `auto` always wins. Otherwise it is inferred ONLY for a run this
 * panel started as a deploy that ended rolled back — the all-ends-skipped
 * auto-rollback resolves straight to rolled_back without ever sending a frame
 * that says so, and the cleared frame has lost the record that held the flag.
 * View progress never infers: it cannot know who started the rollback.
 */
export function runAuto(run: RunState): boolean {
  if (run.explicitAuto !== null) return run.explicitAuto;
  if (!run.startedHere || run.op !== 'deploy') return false;
  if (run.status !== 'rolled_back' && run.status !== 'rollback_failed') return false;
  const note = run.note.toLowerCase();
  return !NOT_AUTOMATIC_NOTE_PREFIXES.some((p) => note.startsWith(p));
}

/**
 * Which collision card to show.
 *
 * 'advice' — the deploy stopped on objects that already exist: roll back
 * first if they are ours, fix the device if not.
 * 'evidence' — a rollback is (or was) running: the advice would be wrong, but
 * the collision is still WHY the deploy failed. The collector never removes an
 * object it did not create, so the rollback leaves those objects in place.
 */
export function collisionCard(run: RunState): 'advice' | 'evidence' | null {
  if (!run.conflict) return null;
  if (run.sawRollback || run.status === 'rolled_back' || run.status === 'rollback_failed' || run.status === 'rolling_back') {
    return 'evidence';
  }
  return 'advice';
}

/** Whether the "roll back, then deploy" collision advice applies. */
export function showCollision(run: RunState): boolean {
  return collisionCard(run) === 'advice';
}

/** Whether the deploy (apply) half of an end card is relevant to this run. */
export function showApply(run: RunState): boolean {
  // An operator rollback's kept-record frames still list the ORIGINAL apply
  // reports ("applied · verified" from weeks ago). Under a rollback they read
  // as the rollback's outcome, so they are shown only when the rollback is the
  // compensation of this deploy.
  if (run.op === 'rollback' || run.op === 'recheck') return runAuto(run);
  return true;
}

const COMMAND_IN_FLIGHT = new Set(['pending', 'dispatched']);

export type EndPhase =
  | { kind: 'waiting' }
  | { kind: 'no-result'; label: string }
  | { kind: 'report'; report: ApplyReport }
  | { kind: 'raw'; text: string };

const STATUS_WORDS: Record<string, string> = {
  missing: 'The command record is gone (pruned) — the outcome cannot be proven',
  none: 'No command was recorded for this end',
  expired: 'The collector never reported back — the command expired',
  failed: 'The command failed with no report',
};

/** What the apply half of an end card shows. */
export function applyPhase(view: EndView, terminal: boolean): EndPhase {
  if (view.apply) return { kind: 'report', report: view.apply };
  if (view.applyRaw) return { kind: 'raw', text: view.applyRaw };
  const status = view.applyStatus ?? 'none';
  if (COMMAND_IN_FLIGHT.has(status) || status === 'none') {
    // A terminal status never leaves a card in flight: the result is not coming.
    return terminal ? { kind: 'no-result', label: 'No result was recorded' } : { kind: 'waiting' };
  }
  return { kind: 'no-result', label: STATUS_WORDS[status] ?? 'No report' };
}

export type RollbackPhase =
  | { kind: 'waiting' }
  | { kind: 'skipped'; reason: string }
  | { kind: 'removed' }
  | { kind: 'incomplete'; reason: string }
  | { kind: 'no-result'; label: string };

/**
 * What the rollback half of an end card shows.
 *
 * At rolled_back a non-skipped end with no remove report reads "removed": the
 * server only reaches rolled_back when every non-skipped end reported its
 * removal (ResolveIPSecRollback), but the reconciler may have cleared the
 * record before this panel read the final report. That rule wins over the
 * generic "a terminal status leaves nothing in flight" one.
 */
export function rollbackPhase(rb: RollbackEnd, status: string): RollbackPhase {
  if (rb.skipped) return { kind: 'skipped', reason: rb.skip_reason || 'the device no longer exists' };
  const r = rb.report;
  if (r) {
    if (r.applied) return { kind: 'removed' };
    return {
      kind: 'incomplete',
      reason: rb.fail_reason || r.error || 'the remove did not complete',
    };
  }
  if (status === 'rolled_back') return { kind: 'removed' };
  if (rb.fail_reason) return { kind: 'incomplete', reason: rb.fail_reason };
  if (COMMAND_IN_FLIGHT.has(rb.status) || rb.status === 'none') {
    return deployTerminal(status, false)
      ? { kind: 'no-result', label: 'No result was recorded' }
      : { kind: 'waiting' };
  }
  if (rb.raw_result) return { kind: 'incomplete', reason: rb.raw_result };
  return { kind: 'no-result', label: STATUS_WORDS[rb.status] ?? 'No report' };
}

/** "SA up" / "SA down" / "SA unknown", as V1's deployEndCard. */
export function saVerdict(sa: TunnelStatus | null | undefined): 'up' | 'down' | 'unknown' | null {
  if (!sa) return null;
  if (sa.ike === 'up' && sa.child === 'up') return 'up';
  if (sa.ike === 'down' || sa.child === 'down') return 'down';
  return 'unknown';
}

export type Tone = 'ok' | 'warn' | 'crit' | 'info';

export interface Outcome {
  tone: Tone;
  title: string;
  /** True when the reason block (with Copy) is shown. */
  failure: boolean;
}

/**
 * The terminal banner. Titled per case — V1 called an operator rollback that
 * completed "Deploy failed", which it was not.
 */
export function runOutcome(run: RunState): Outcome {
  const auto = runAuto(run);
  switch (run.status) {
    case 'up':
      return { tone: 'ok', title: 'Tunnel up — both ends deployed, verified and SA up', failure: false };
    case 'down':
      return { tone: 'crit', title: 'Tunnel down — the SA did not come up', failure: true };
    case 'degraded':
      return { tone: 'warn', title: 'Deployed — SA liveness inconclusive', failure: false };
    case 'error':
      return { tone: 'crit', title: 'Deploy failed', failure: true };
    case 'rollback_failed':
      return {
        tone: 'crit',
        title: 'Rollback did not complete — the device may still hold objects',
        failure: true,
      };
    case 'rolled_back':
      return auto
        ? { tone: 'crit', title: 'Deploy failed — automatically rolled back', failure: true }
        : { tone: 'ok', title: 'Rollback complete', failure: false };
    case 'draft':
      return { tone: 'info', title: 'The tunnel is back at draft — its deploy record was reset', failure: false };
    default:
      return { tone: 'info', title: `Status: ${run.status || 'unknown'}`, failure: false };
  }
}

/** The reason block's text: the apply detail and the server's note, both. */
export function runReasonText(run: RunState): string {
  const parts = [run.applyReason, run.note].map((s) => s.trim()).filter(Boolean);
  const unique = parts.filter((p, i) => parts.indexOf(p) === i);
  return unique.join('\n') || 'No further detail was reported by the collector.';
}

/** The step label while the run is polling. */
export function runLabel(run: RunState): string {
  if (run.status === 'degraded' && run.saPending) return 'Verifying SA liveness…';
  if (run.status === 'rolling_back') {
    return runAuto(run) || (run.op === 'deploy' && run.startedHere)
      ? 'Rolling back automatically…'
      : 'Rolling back…';
  }
  switch (run.op) {
    case 'rollback':
      return 'Rolling back…';
    case 'recheck':
      return 'Rechecking SA liveness…';
    default:
      return 'Deploying…';
  }
}

export interface PreflightOutcome {
  tone: Tone;
  title: string;
}

export function preflightOutcome(result: PreflightResult): PreflightOutcome {
  const ends = result.ends;
  if (ends.length > 0 && ends.every((e) => e.status === 'none')) {
    return { tone: 'warn', title: 'The preflight was not recorded — run it again' };
  }
  if (ends.some((e) => e.blockers.length > 0)) {
    return { tone: 'crit', title: 'Preflight found a blocker — Deploy will be refused' };
  }
  const bad = ends.some(
    (e) =>
      e.status !== 'succeeded' ||
      !e.report ||
      !e.report.reachable ||
      !e.report.auth_ok ||
      e.report.conflict === true ||
      e.report.indeterminate === true ||
      Boolean(e.report.error) ||
      // Guard reads speak through blockers/advisories (checked above), not
      // through their own row: a 403 on one is harmless when another read
      // rules the lockout out.
      e.report.checks.some((c) => !isGuardCheck(c.check) && (!c.ok || c.collision || c.indeterminate)),
  );
  if (bad) return { tone: 'warn', title: 'Preflight finished with problems — read each end below' };
  return { tone: 'ok', title: 'Preflight passed on both ends' };
}

export type CollisionVerdict = 'collision' | 'not-run' | 'inconclusive' | 'clear';

/**
 * The collision verdict is only trustworthy once the API was reached and the
 * login worked — otherwise the check never ran, and the report's conflict /
 * indeterminate are Go zero values. Never show a reassuring "no collision"
 * then (V1 admin-ipsec.js:1757).
 */
export function collisionVerdict(r: PreflightReport): CollisionVerdict {
  if (r.conflict) return 'collision';
  if (!r.reachable || !r.auth_ok) return 'not-run';
  if (r.indeterminate) return 'inconclusive';
  return 'clear';
}

/** The ✓ / ✗ / ⚠ / ? mark of a preflight check. */
export function checkMark(c: PreflightCheck): string {
  if (c.collision) return '⚠ collision';
  if (c.indeterminate) return '? inconclusive';
  return c.ok ? '✓' : '✗';
}

// ---------------------------------------------------------------------------
// Run matching.
// ---------------------------------------------------------------------------

/**
 * Apply an update to the open panel only when it is still the same run.
 *
 * A POST's reply can arrive after the operator closed the panel or opened
 * another one (V1's AUDIT-322 generation pin). It is meant to be used as the
 * FUNCTIONAL form of the state setter — `setOpPanel(p => matchRun(p, runId,
 * …))` — because a closure over the render-time panel would compare against a
 * stale value.
 */
export function matchRun<T extends { runId: number }>(
  panel: T | null,
  runId: number,
  update: (p: T) => T | null,
): T | null {
  if (!panel || panel.runId !== runId) return panel;
  return update(panel);
}
