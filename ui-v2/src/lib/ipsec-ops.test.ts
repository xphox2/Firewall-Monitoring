import { describe, expect, it } from 'vitest';
import {
  deployBlockingFindings,
  deployRefusalBlockers,
  deployRefusalFindings,
  findingOwner,
  applyFailureText,
  applyPhase,
  canDeploy,
  canRecheck,
  canReset,
  canViewProgress,
  checkMark,
  collisionVerdict,
  deployTerminal,
  initialRun,
  isGuardCheck,
  matchRun,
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
  showCollision,
  collisionCard,
  viewProgressOp,
  windowPolls,
  type DeployFrameWire,
  type IpsecOp,
  type PreflightResultWire,
  type RunState,
} from './ipsec-ops';
// The REAL server frames, recorded by TestIPSecFramesGolden
// (internal/api/handlers/ipsec_frames_golden_test.go). A change to the
// server's shape fails that Go test until this file is regenerated — and then
// the `golden frames` tests below run against the new shape.
import goldenJSON from './__fixtures__/ipsec-frames.golden.json';

const golden = goldenJSON as unknown as Record<string, DeployFrameWire> & {
  preflight_report: PreflightResultWire;
};

// Fold a sequence of wire frames into a run, one second apart.
function fold(op: IpsecOp, startedHere: boolean, frames: DeployFrameWire[]): RunState {
  let run = initialRun(op, startedHere, 0);
  frames.forEach((f, i) => {
    run = reduceRun(run, normaliseDeployFrame(f), (i + 1) * 1000);
  });
  return run;
}

const FAILED_APPLY = {
  op: 'apply',
  applied: false,
  verified: false,
  aborted: false,
  conflict: false,
  collisions: null,
  steps_ok: 3,
  steps_total: 5,
  steps: [{ op: 'apply', path: '/api/ipsec/connections/addGateway', status: 400, ok: false, note: 'invalid gateway' }],
  error: 'apply failed',
};
const GOOD_APPLY = {
  op: 'apply',
  applied: true,
  verified: true,
  aborted: false,
  conflict: false,
  collisions: [],
  steps_ok: 5,
  steps_total: 5,
  steps: [],
};

describe('normalisers', () => {
  it('turn every null list into []', () => {
    const f = normaliseDeployFrame({
      status: 'deploying',
      conflict: false,
      collisions: null,
      ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { ...GOOD_APPLY, steps: null, collisions: null } }],
      apply_ends: null,
      rollback_ends: null,
      manual_cleanup: null,
    });
    expect(f.collisions).toEqual([]);
    expect(f.applyEnds).toEqual([]);
    expect(f.rollbackEnds).toEqual([]);
    expect(f.manualCleanup).toEqual([]);
    expect(f.ends[0].report?.steps).toEqual([]);
    expect(f.ends[0].report?.collisions).toEqual([]);
    const empty = normaliseDeployFrame(null);
    expect(empty.ends).toEqual([]);
    const pf = normalisePreflight({
      ends: [
        { end: 0, device_id: 1, status: 'succeeded', report: { reachable: true, auth_ok: true, checks: null }, advisories: null, blockers: null },
      ],
    });
    expect(pf.ends[0].report?.checks).toEqual([]);
    expect(pf.ends[0].advisories).toEqual([]);
    expect(pf.ends[0].blockers).toEqual([]);
    expect(normalisePreflight({ ends: null }).ends).toEqual([]);
  });

  it('classify the four frame shapes', () => {
    expect(normaliseDeployFrame({ status: 'deploying', conflict: false, ends: [] }).kind).toBe('classify');
    expect(normaliseDeployFrame({ status: 'degraded', sa_pending: true, ends: [] }).kind).toBe('sa');
    expect(normaliseDeployFrame({ status: 'rolling_back', op: 'rollback', auto: true }).kind).toBe('rollback');
    expect(normaliseDeployFrame({ status: 'rolled_back', ends: [], note: 'x' }).kind).toBe('cleared');
  });
});

describe('gates', () => {
  it('allow each row action only in the statuses that support it', () => {
    expect(canDeploy('draft')).toBe(true);
    expect(canDeploy('rolled_back')).toBe(true);
    expect(canDeploy('up')).toBe(false);
    expect(canDeploy('error')).toBe(false);
    expect(canRecheck('degraded')).toBe(true);
    expect(canRecheck('draft')).toBe(false);
    expect(canReset('rollback_failed')).toBe(true);
    expect(canReset('up')).toBe(false);
    expect(canViewProgress('deploying')).toBe(true);
    expect(canViewProgress('rolling_back')).toBe(true);
    expect(canViewProgress('up')).toBe(false);
  });

  it('View progress watches a rollback on a rolling_back row', () => {
    expect(viewProgressOp('rolling_back')).toBe('rollback');
    expect(viewProgressOp('deploying')).toBe('deploy');
  });
});

describe('terminal rules', () => {
  it('degraded with SA probes in flight keeps polling', () => {
    expect(deployTerminal('degraded', true)).toBe(false);
    expect(deployTerminal('degraded', false)).toBe(true);
    expect(deployTerminal('deploying', false)).toBe(false);
    expect(deployTerminal('rolling_back', false)).toBe(false);
    for (const s of ['up', 'down', 'error', 'rolled_back', 'rollback_failed']) {
      expect(deployTerminal(s, false)).toBe(true);
    }
  });

  it('a tunnel reset to draft elsewhere stops the poll', () => {
    expect(deployTerminal('draft', false)).toBe(true);
  });

  it('a preflight end reported "none" is terminal (it will never arrive)', () => {
    expect(preflightTerminal(normalisePreflight({ ends: [{ end: 0, device_id: 1, status: 'none' }, { end: 1, device_id: 2, status: 'none' }] }))).toBe(true);
    expect(preflightTerminal(normalisePreflight({ ends: [{ end: 0, device_id: 1, status: 'succeeded' }, { end: 1, device_id: 2, status: 'none' }] }))).toBe(true);
    expect(preflightTerminal(normalisePreflight({ ends: [{ end: 0, device_id: 1, status: 'pending' }, { end: 1, device_id: 2, status: 'succeeded' }] }))).toBe(false);
    expect(preflightTerminal(normalisePreflight({ ends: [] }))).toBe(false);
  });

  it('a run with no frame yet is not terminal', () => {
    expect(runTerminal(initialRun('deploy', true, 0))).toBe(false);
  });

  it('the windows are counted in polls', () => {
    expect(windowPolls('preflight')).toBe(50);
    expect(windowPolls('deploy')).toBe(100);
    expect(windowPolls('rollback')).toBe(100);
  });
});

describe('reduceRun', () => {
  it('keeps the apply report when SA frames (no report) arrive, and the SA when settled frames do', () => {
    const run = fold('deploy', true, [
      { status: 'deploying', conflict: false, ends: [{ end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY }] },
      { status: 'degraded', sa_pending: true, ends: [{ end: 0, device_id: 1, status: 'pending' }] },
      { status: 'degraded', sa_pending: false, ends: [{ end: 0, device_id: 1, status: 'succeeded', sa: { ike: 'up', child: 'up' } }] },
      { status: 'up', conflict: false, ends: [{ end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY }] },
    ]);
    const end = run.ends[0];
    expect(end.apply?.applied).toBe(true);
    expect(saVerdict(end.sa)).toBe('up');
    // Two statuses: the SA probe's command status never overwrites the apply's.
    expect(end.applyStatus).toBe('succeeded');
    expect(end.saStatus).toBe('succeeded');
    expect(runOutcome(run).title).toMatch(/Tunnel up/);
  });

  it('a failed SA probe does not overwrite the apply badge', () => {
    const run = fold('recheck', true, [
      { status: 'deploying', conflict: false, ends: [{ end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY }] },
      { status: 'degraded', sa_pending: false, ends: [{ end: 0, device_id: 1, status: 'failed' }] },
    ]);
    expect(run.ends[0].applyStatus).toBe('succeeded');
    expect(run.ends[0].saStatus).toBe('failed');
  });

  it('resets the phase timer only when the phase changes', () => {
    const f: DeployFrameWire = { status: 'deploying', conflict: false, ends: [{ end: 0, device_id: 1, status: 'pending' }] };
    const run = fold('deploy', true, [f, f, f]);
    expect(run.phaseStartedAt).toBe(1000);
    const moved = reduceRun(run, normaliseDeployFrame({ ...f, ends: [{ end: 0, device_id: 1, status: 'dispatched' }] }), 9000);
    expect(moved.phaseStartedAt).toBe(9000);
  });

  it('keeps the richest failed-apply reason into the frames that lost it', () => {
    const run = fold('deploy', true, [
      { status: 'deploying', conflict: false, ends: [{ end: 0, device_id: 1, status: 'succeeded', report: FAILED_APPLY }] },
      { status: 'rolling_back', op: 'rollback', auto: true, note: 'automatic rollback: a deploy end failed' },
      { status: 'rolled_back', ends: [], note: 'rolled back — apply failed [apply /api/ipsec/connections/addGateway]' },
    ]);
    expect(run.applyReason).toContain('addGateway');
    const text = runReasonText(run);
    expect(text).toContain('End A · apply /api/ipsec/connections/addGateway (HTTP 400) — invalid gateway');
    expect(text).toContain('rolled back — apply failed');
    expect(runOutcome(run).title).toBe('Deploy failed — automatically rolled back');
  });

  it('recovers the reason from apply_ends when no failed-end frame was ever served', () => {
    // The background advancer won the deploying → rolling_back transition.
    const run = fold('deploy', true, [
      {
        status: 'rolling_back',
        op: 'rollback',
        auto: true,
        apply_ends: [{ end: 0, device_id: 1, status: 'succeeded', report: FAILED_APPLY }],
        rollback_ends: [{ end: 0, device_id: 1, status: 'pending', skipped: false }],
      },
      { status: 'rolled_back', ends: [], note: 'rolled back' },
    ]);
    expect(run.applyReason).toContain('invalid gateway');
    expect(runAuto(run)).toBe(true);
  });

  it('a rollback context frame hides the collision guidance', () => {
    const run = fold('deploy', true, [
      { status: 'deploying', conflict: true, collisions: ['phase1/fwm-x'], ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { ...FAILED_APPLY, conflict: true } }] },
    ]);
    expect(showCollision(run)).toBe(true);
    const rb = reduceRun(run, normaliseDeployFrame({ status: 'rolling_back', op: 'rollback', auto: true, conflict: true }), 5000);
    expect(showCollision(rb)).toBe(false);
    const atError = fold('deploy', true, [{ status: 'error', conflict: true, collisions: ['a'], ends: [] }]);
    expect(showCollision(atError)).toBe(true);
    const atRF = fold('deploy', true, [{ status: 'rollback_failed', conflict: true, collisions: ['a'], ends: [] }]);
    expect(showCollision(atRF)).toBe(false);
  });

  it('a rollback keeps the collision as evidence of why the deploy failed', () => {
    const rb = fold('deploy', true, [
      { status: 'rolling_back', op: 'rollback', frame: 'rollback', auto: true, conflict: true, collisions: ['phase1/fwm-x'] },
    ]);
    expect(collisionCard(rb)).toBe('evidence');
    expect(rb.collisions).toEqual(['phase1/fwm-x']);
    const clean = fold('deploy', true, [{ status: 'rolling_back', op: 'rollback', auto: false, conflict: false }]);
    expect(collisionCard(clean)).toBeNull();
  });
});

describe('frame kinds', () => {
  it('the server-stated kind wins over key-presence inference', () => {
    // A classify frame that happens to omit `conflict` and carries no ends
    // would be inferred as 'cleared'; the stated kind keeps it a classify.
    expect(normaliseDeployFrame({ frame: 'classify', status: 'deploying', sa_pending: false }).kind).toBe('classify');
    // An SA frame that starts sending `conflict` stays an SA frame.
    expect(normaliseDeployFrame({ frame: 'sa', status: 'degraded', conflict: false, sa_pending: true }).kind).toBe('sa');
  });

  it('an unknown stated kind falls back to inference', () => {
    expect(normaliseDeployFrame({ frame: 'bogus', status: 'rolling_back', op: 'rollback' }).kind).toBe('rollback');
  });
});

describe('automatic rollback', () => {
  it('an explicit auto always wins over inference', () => {
    const run = fold('deploy', true, [
      { status: 'rolling_back', op: 'rollback', auto: false, note: 'x' },
      { status: 'rolled_back', ends: [], note: 'done' },
    ]);
    expect(runAuto(run)).toBe(false);
    expect(runOutcome(run).title).toBe('Rollback complete');
  });

  it('is inferred for a deploy started here that ends rolled back without any auto frame', () => {
    // The all-ends-skipped auto-rollback resolves straight to rolled_back.
    const run = fold('deploy', true, [{ status: 'rolled_back', ends: [], note: 'rolled back — nothing to clean' }]);
    expect(runAuto(run)).toBe(true);
  });

  it('is never inferred by View progress', () => {
    const run = fold('deploy', false, [{ status: 'rolled_back', ends: [], note: 'rolled back' }]);
    expect(runAuto(run)).toBe(false);
  });

  it('is never inferred for an operator or bulk rollback note', () => {
    for (const note of [
      'rolled back — operator-initiated rollback',
      'rolled back — bulk orphaned rollback (2 ends)',
    ]) {
      const run = fold('deploy', true, [{ status: 'rolled_back', ends: [], note }]);
      expect(runAuto(run)).toBe(false);
    }
  });

  it('an operator rollback closed and reopened (View progress) reads "Rollback complete"', () => {
    const first = fold('rollback', true, [{ status: 'rolling_back', op: 'rollback', auto: false }]);
    expect(runAuto(first)).toBe(false);
    const reopened = fold(viewProgressOp('rolling_back'), false, [
      { status: 'rolling_back', op: 'rollback', auto: false },
      { status: 'rolled_back', ends: [], note: 'rolled back — operator-initiated rollback' },
    ]);
    expect(runOutcome(reopened)).toEqual({ tone: 'ok', title: 'Rollback complete', failure: false });
  });

  it('the auto order does not matter: auto true then a cleared frame keeps auto', () => {
    const run = fold('rollback', false, [
      { status: 'rolling_back', op: 'rollback', auto: true },
      { status: 'rolled_back', ends: [], note: 'rolled back' },
    ]);
    expect(runAuto(run)).toBe(true);
  });
});

describe('end cards', () => {
  it('a terminal status never leaves an apply card in flight', () => {
    const run = fold('deploy', true, [
      { status: 'error', conflict: false, ends: [{ end: 0, device_id: 1, status: 'pending' }] },
    ]);
    expect(applyPhase(run.ends[0], true)).toEqual({ kind: 'no-result', label: 'No result was recorded' });
    expect(applyPhase(run.ends[0], false)).toEqual({ kind: 'waiting' });
  });

  it('labels a pruned (missing) apply command', () => {
    const run = fold('deploy', true, [
      { status: 'error', conflict: false, ends: [{ end: 0, device_id: 1, status: 'missing' }], note: 'the apply results were pruned' },
    ]);
    const phase = applyPhase(run.ends[0], true);
    expect(phase.kind).toBe('no-result');
    expect(phase.kind === 'no-result' && phase.label).toMatch(/pruned/);
    expect(runOutcome(run).title).toBe('Deploy failed');
    expect(runReasonText(run)).toContain('the apply results were pruned');
  });

  it('at rolled_back a non-skipped end with no remove report reads "removed"', () => {
    const rb = { end: 0, device_id: 1, status: 'pending', report: null, skipped: false };
    expect(rollbackPhase(rb, 'rolled_back')).toEqual({ kind: 'removed' });
    expect(rollbackPhase(rb, 'rolling_back')).toEqual({ kind: 'waiting' });
    expect(rollbackPhase(rb, 'rollback_failed')).toEqual({ kind: 'no-result', label: 'No result was recorded' });
    expect(rollbackPhase({ ...rb, skipped: true, skip_reason: 'device retired' }, 'rolled_back')).toEqual({
      kind: 'skipped',
      reason: 'device retired',
    });
    expect(rollbackPhase({ ...rb, fail_reason: 'result was lost — verify the device' }, 'rollback_failed')).toEqual({
      kind: 'incomplete',
      reason: 'result was lost — verify the device',
    });
  });

  it('a kept rollback_failed record shows the rollback, not the stale apply, for an operator rollback', () => {
    const run = fold('rollback', false, [
      {
        status: 'rollback_failed',
        op: 'rollback',
        auto: false,
        conflict: false,
        note: 'rollback could not prove the device is clean',
        ends: [{ end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY }],
        rollback_ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { op: 'remove', applied: false, error: 'delete refused' }, skipped: false }],
      },
    ]);
    expect(showApply(run)).toBe(false);
    expect(rollbackPhase(run.ends[0].rollback!, run.status).kind).toBe('incomplete');
    expect(runOutcome(run).title).toMatch(/Rollback did not complete/);
    expect(runReasonText(run)).toContain('could not prove');
  });

  it("an operator rollback's reason never includes the original apply's old failure", () => {
    const run = fold('rollback', false, [
      {
        status: 'rollback_failed',
        op: 'rollback',
        auto: false,
        conflict: false,
        note: 'end A: object in use',
        ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { op: 'apply', applied: false, error: 'old apply failure' } }],
        rollback_ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { op: 'remove', applied: false, error: 'object in use' }, skipped: false }],
      },
    ]);
    expect(runReasonText(run)).toContain('object in use');
    expect(runReasonText(run)).not.toContain('old apply failure');
  });

  it('an automatic rollback still keeps the apply failure as its reason', () => {
    const run = fold('rollback', false, [
      {
        status: 'rolling_back',
        op: 'rollback',
        auto: true,
        note: 'automatic rollback',
        apply_ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { op: 'apply', applied: false, error: 'addGateway rejected' } }],
        rollback_ends: [],
      },
    ]);
    expect(runReasonText(run)).toContain('addGateway rejected');
  });

  it('applyFailureText skips removes and applied ends, and keeps raw output of a failed command', () => {
    const text = applyFailureText(
      normaliseDeployFrame({
        status: 'x',
        conflict: false,
        ends: [
          { end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY },
          { end: 1, device_id: 2, status: 'failed', raw_result: 'collector: dial tcp timeout' },
        ],
      }).ends,
    );
    expect(text).toBe('End B: collector: dial tcp timeout');
  });
});

describe('labels', () => {
  it('names the phase', () => {
    expect(runLabel(fold('deploy', true, [{ status: 'deploying', conflict: false, ends: [] }]))).toBe('Deploying…');
    expect(runLabel(fold('deploy', true, [{ status: 'degraded', sa_pending: true, ends: [] }]))).toBe('Verifying SA liveness…');
    expect(runLabel(fold('deploy', true, [{ status: 'rolling_back', op: 'rollback', auto: true }]))).toBe('Rolling back automatically…');
    expect(runLabel(fold('rollback', true, [{ status: 'rolling_back', op: 'rollback', auto: false }]))).toBe('Rolling back…');
  });

  it('preflight outcomes', () => {
    expect(preflightOutcome(normalisePreflight({ ends: [{ end: 0, device_id: 1, status: 'none' }, { end: 1, device_id: 2, status: 'none' }] })).title).toMatch(/not recorded/);
    const good = { reachable: true, auth_ok: true, checks: [] };
    expect(preflightOutcome(normalisePreflight({ ends: [{ end: 0, device_id: 1, status: 'succeeded', report: good }, { end: 1, device_id: 2, status: 'succeeded', report: good }] })).tone).toBe('ok');
    expect(preflightOutcome(normalisePreflight({ ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { ...good, auth_ok: false } }] })).tone).toBe('warn');
  });

  it('never shows "no collision" when the check could not run', () => {
    expect(collisionVerdict({ reachable: false, auth_ok: false, checks: [] })).toBe('not-run');
    expect(collisionVerdict({ reachable: true, auth_ok: true, conflict: true, checks: [] })).toBe('collision');
    expect(collisionVerdict({ reachable: true, auth_ok: true, indeterminate: true, checks: [] })).toBe('inconclusive');
    expect(collisionVerdict({ reachable: true, auth_ok: true, checks: [] })).toBe('clear');
    expect(checkMark({ ok: true })).toBe('✓');
    expect(checkMark({ ok: false })).toBe('✗');
    expect(checkMark({ collision: true })).toBe('⚠ collision');
    expect(checkMark({ indeterminate: true })).toBe('? inconclusive');
  });
});

describe('matchRun', () => {
  // The functional setter form the workspace uses: a late reply is applied to
  // the CURRENT panel only when it is still the same run.
  function setState<T>(state: { v: T }, fn: (p: T) => T) {
    state.v = fn(state.v);
  }

  it('applies an update to the same run', () => {
    const state = { v: { runId: 3, polling: false } as { runId: number; polling: boolean } | null };
    setState(state, (p) => matchRun(p, 3, (cur) => ({ ...cur, polling: true })));
    expect(state.v).toEqual({ runId: 3, polling: true });
  });

  it('ignores a late reply for a replaced or closed panel', () => {
    const state = { v: { runId: 4, polling: false } as { runId: number; polling: boolean } | null };
    setState(state, (p) => matchRun(p, 3, (cur) => ({ ...cur, polling: true })));
    expect(state.v).toEqual({ runId: 4, polling: false });
    const closed = { v: null as { runId: number; polling: boolean } | null };
    setState(closed, (p) => matchRun(p, 3, (cur) => ({ ...cur, polling: true })));
    expect(closed.v).toBeNull();
  });

  it('closes only the panel that asked (a late reset reply)', () => {
    const same = { v: { runId: 5, polling: true } as { runId: number; polling: boolean } | null };
    setState(same, (p) => matchRun(p, 5, () => null));
    expect(same.v).toBeNull();
    const other = { v: { runId: 6, polling: true } as { runId: number; polling: boolean } | null };
    setState(other, (p) => matchRun(p, 5, () => null));
    expect(other.v).toEqual({ runId: 6, polling: true });
  });
});

describe('preflight normaliser', () => {
  it('a scalar JSON result is not a report', () => {
    const pf = normalisePreflight({
      tunnel_id: 1,
      // A collector that answered with a bare JSON string.
      ends: [{ end: 0, device_id: 1, status: 'failed', report: 'collector exploded' as unknown as null }],
    });
    expect(pf.ends[0].report).toBeNull();
  });
});

// The frames below are what the SERVER sends (golden fixture), not hand-written
// copies. Hand-written frames above remain only for the null / older-server
// shapes the current server never emits.
describe('golden frames', () => {
  it('deploy: pending → verifying SA → up keeps polling until up, and keeps the SA', () => {
    const pending = fold('deploy', true, [golden.deploy_pending]);
    expect(normaliseDeployFrame(golden.deploy_pending).kind).toBe('classify');
    expect(runTerminal(pending)).toBe(false);

    const verifying = reduceRun(pending, normaliseDeployFrame(golden.deploy_sa_pending), 2000);
    expect(verifying.status).toBe('degraded');
    expect(runTerminal(verifying)).toBe(false);
    expect(runLabel(verifying)).toBe('Verifying SA liveness…');

    const transition = normaliseDeployFrame(golden.deploy_up_transition);
    expect(transition.kind).toBe('sa');
    const up = reduceRun(reduceRun(verifying, transition, 3000), normaliseDeployFrame(golden.deploy_up), 4000);
    expect(runTerminal(up)).toBe(true);
    expect(runOutcome(up).title).toMatch(/^Tunnel up/);
    // The settled frame carries each end's SA, and the apply reports stay.
    for (const e of up.ends) {
      expect(saVerdict(e.sa)).toBe('up');
      expect(e.apply?.applied).toBe(true);
    }
  });

  it('deploy: a lost apply result is a failure with the server\'s own reason, and no rollback', () => {
    const run = fold('deploy', true, [golden.deploy_lost_result]);
    expect(runTerminal(run)).toBe(true);
    expect(runOutcome(run).title).toBe('Deploy failed');
    expect(runReasonText(run)).toContain('no longer available');
    expect(runAuto(run)).toBe(false);
    const lost = run.ends.find((e) => e.end === 1)!;
    expect(applyPhase(lost, true).kind).toBe('no-result');
  });

  it('automatic rollback after a collision: evidence, not advice; the apply failure is the reason', () => {
    const frame = normaliseDeployFrame(golden.auto_rollback_collision);
    expect(frame.kind).toBe('rollback');
    // Opened with View progress: the frame's explicit auto decides, no inference.
    const run = fold('rollback', false, [golden.auto_rollback_collision]);
    expect(runTerminal(run)).toBe(false);
    expect(runAuto(run)).toBe(true);
    expect(collisionCard(run)).toBe('evidence');
    expect(run.collisions.length).toBeGreaterThan(0);
    expect(showApply(run)).toBe(true);
    expect(runReasonText(run)).toContain('one or more objects already exist');
    expect(run.ends.every((e) => e.rollback?.status === 'pending')).toBe(true);

    // The background reconciler then resolves it as failed: the kept-record
    // frame still carries the rollback context and the remove results.
    const failed = reduceRun(run, normaliseDeployFrame(golden.rollback_failed_kept), 5000);
    expect(runTerminal(failed)).toBe(true);
    expect(runOutcome(failed).title).toMatch(/^Rollback did not complete/);
    expect(runReasonText(failed)).toContain('object in use');
    for (const e of failed.ends) {
      expect(rollbackPhase(e.rollback!, failed.status).kind).toBe('incomplete');
    }
  });

  it('a cleared rolled_back frame: automatic for a deploy started here, complete for View progress', () => {
    expect(normaliseDeployFrame(golden.cleared_rolled_back).kind).toBe('cleared');
    const startedHere = fold('deploy', true, [golden.cleared_rolled_back]);
    expect(runAuto(startedHere)).toBe(true);
    expect(runOutcome(startedHere).title).toBe('Deploy failed — automatically rolled back');
    expect(runReasonText(startedHere)).toContain('verify failed');

    const viewed = fold('rollback', false, [golden.cleared_rolled_back]);
    expect(runAuto(viewed)).toBe(false);
    expect(runOutcome(viewed).title).toBe('Rollback complete');
  });

  it("an operator rollback is never called automatic, and shows no collision card", () => {
    const run = fold('rollback', true, [golden.operator_rolling_back]);
    expect(normaliseDeployFrame(golden.operator_rolling_back).kind).toBe('rollback');
    expect(runAuto(run)).toBe(false);
    expect(collisionCard(run)).toBeNull();
    expect(showApply(run)).toBe(false);
    expect(runTerminal(run)).toBe(false);
  });

  it('preflight: one end answered with a failed check, the other still pending', () => {
    const pf = normalisePreflight(golden.preflight_report);
    expect(preflightTerminal(pf)).toBe(false);
    const a = pf.ends.find((e) => e.end === 0)!;
    expect(a.status).toBe('succeeded');
    expect(a.report?.checks.filter((c) => !isGuardCheck(c.check)).map(checkMark)).toEqual(['✓', '✓', '✗']);
    expect(a.report?.checks.some((c) => isGuardCheck(c.check))).toBe(true);
    expect(a.blockers).toEqual([]);
    expect(collisionVerdict(a.report!)).toBe('clear');
    const b = pf.ends.find((e) => e.end === 1)!;
    expect(b.report).toBeNull();
    // Once the pending end answers, the failed check makes it "with problems".
    const done = normalisePreflight({
      ...golden.preflight_report,
      ends: (golden.preflight_report.ends ?? []).map((e) => (e.end === 1 ? { ...e, status: 'succeeded', report: a.report } : e)),
    });
    expect(preflightTerminal(done)).toBe(true);
    expect(preflightOutcome(done).title).toMatch(/with problems/);
  });

  it('a rollback that reached an end on no step carries that end\'s cleanup CLI', () => {
    const run = fold('rollback', false, [golden.rollback_failed_unreachable]);
    expect(run.status).toBe('rollback_failed');
    expect(run.manualCleanup).toHaveLength(1);
    const m = run.manualCleanup[0];
    expect(m.end).toBe(0);
    expect(m.cause).toBe('connection reset by peer');
    // FortiOS order: policies before the phase1 that they reference.
    expect(m.cli.indexOf('config firewall policy')).toBeLessThan(m.cli.indexOf('config vpn ipsec phase1-interface'));
    expect(m.verify_first).toBe('');
  });
});

describe('IKE-TCP lockout guard', () => {
  const end = (over: Record<string, unknown>) => ({
    end: 0,
    device_id: 1,
    status: 'succeeded',
    report: {
      reachable: true,
      auth_ok: true,
      checks: [
        { check: 'auth', status_code: 200, ok: true },
        // A guard read that failed is not itself a problem: the blockers say.
        { check: 'gd_global', status_code: 403, ok: false, note: 'advisory read returned HTTP 403 — check skipped' },
      ],
    },
    advisories: [],
    blockers: [],
    ...over,
  });

  it('a blocker turns the preflight verdict critical', () => {
    const pf = normalisePreflight({
      ends: [
        end({ blockers: [{ code: 'ike_tcp_lockout', title: 'Deploying would lock Firewall-Mon out' }] }),
        end({ end: 1 }),
      ],
    });
    expect(preflightOutcome(pf)).toEqual({ tone: 'crit', title: 'Preflight found a blocker — Deploy will be refused' });
  });

  it('a failed guard read alone does not mark the preflight as having problems', () => {
    const pf = normalisePreflight({ ends: [end({}), end({ end: 1 })] });
    expect(preflightOutcome(pf).tone).toBe('ok');
  });

  it('only gd_* checks are guard reads', () => {
    expect(isGuardCheck('gd_settings')).toBe(true);
    expect(isGuardCheck('route_table')).toBe(false);
    expect(isGuardCheck(undefined)).toBe(false);
  });

  it('a preflight still running has no blockers to show', () => {
    const pf = normalisePreflight({ ends: [{ end: 0, device_id: 1, status: 'pending', report: null, advisories: null, blockers: [] }] });
    expect(pf.ends[0].blockers).toEqual([]);
    expect(preflightTerminal(pf)).toBe(false);
  });
});

describe('deployRefusalBlockers', () => {
  it('reads the 409 body blockers kept on ApiError.details', () => {
    const err = { status: 409, details: { success: false, error: 'refused', data: { blockers: [{ end: 0, code: 'preflight_required', title: 'Run preflight' }] } } };
    expect(deployRefusalBlockers(err)).toEqual([{ end: 0, code: 'preflight_required', title: 'Run preflight' }]);
  });
  it('yields [] for another status, no body, or a null list', () => {
    expect(deployRefusalBlockers({ status: 500, details: { data: { blockers: [{ end: 0, code: 'x' }] } } })).toEqual([]);
    expect(deployRefusalBlockers({ status: 409 })).toEqual([]);
    expect(deployRefusalBlockers({ status: 409, details: { data: { blockers: null } } })).toEqual([]);
    expect(deployRefusalBlockers(null)).toEqual([]);
  });
});

describe('deployRefusalFindings', () => {
  it('reads the blocking findings of a refused deploy (409 data.validation)', () => {
    const err = {
      status: 409,
      details: {
        success: false,
        error: 'tunnel has blocking validation findings — resolve them before deploying',
        data: {
          validation: [
            { severity: 'block', code: 'id_fqdn_charset', message: 'must not contain :', end: 0 },
            { severity: 'warn', code: 'dpd_off', message: 'dpd is off' },
            null,
          ],
        },
      },
    };
    expect(deployRefusalFindings(err)).toEqual([
      { severity: 'block', code: 'id_fqdn_charset', message: 'must not contain :', end: 0 },
    ]);
  });
  it('yields [] for another status, the lockout blockers, no body, or a null list', () => {
    expect(deployRefusalFindings({ status: 400, details: { data: { validation: [{ severity: 'block', code: 'x', message: 'm' }] } } })).toEqual([]);
    expect(deployRefusalFindings({ status: 409, details: { data: { blockers: [{ end: 0, code: 'preflight_required' }] } } })).toEqual([]);
    expect(deployRefusalFindings({ status: 409 })).toEqual([]);
    expect(deployRefusalFindings({ status: 409, details: { data: { validation: null } } })).toEqual([]);
    expect(deployRefusalFindings(undefined)).toEqual([]);
  });
});

describe('deployBlockingFindings', () => {
  it('lists only the blocking findings of the stored tunnel', () => {
    const findings = deployBlockingFindings({
      status: 'pending',
      validation: [
        { severity: 'block', code: 'peer_unroutable', message: 'peer is private', end: 0 },
        { severity: 'warn', code: 'dpd_off', message: 'dpd is off' },
        { severity: 'block', code: 'subnet_overlap', message: 'networks overlap' },
      ],
    });
    expect(findings.map((f) => f.code)).toEqual(['peer_unroutable', 'subnet_overlap']);
  });

  it('reads a clean tunnel (validation omitted or null) as nothing blocking', () => {
    expect(deployBlockingFindings({ status: 'pending' })).toEqual([]);
    expect(deployBlockingFindings({ validation: null })).toEqual([]);
    expect(deployBlockingFindings(undefined)).toEqual([]);
  });

  it('names end A for end 0 and the tunnel for no end', () => {
    expect(findingOwner({ end: 0 })).toBe('End A');
    expect(findingOwner({ end: 1 })).toBe('End B');
    expect(findingOwner({})).toBe('Tunnel');
    expect(findingOwner({ end: null })).toBe('Tunnel');
  });
});
