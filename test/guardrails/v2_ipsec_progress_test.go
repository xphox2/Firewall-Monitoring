package guardrails

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The V2 IPSec tab used to answer Preflight / Deploy / Recheck / Rollback with
// a toast: the preflight result was never read, a deploy was never polled (it
// sat at "deploying" until somebody opened the legacy console), and the
// rollback polled silently inside a mutation. The progress panel replaced
// that.
//
// These pins are INTENT MARKERS: each names the behaviour test that proves the
// property (ui-v2/e2e/ipsec-progress.spec.ts scenarios, ui-v2/src/lib/
// ipsec-ops.test.ts). They read the source with its COMMENTS STRIPPED
// (readV2Code), so a needle that merely survives in a comment no longer
// satisfies them.
func TestV2IPSecProgressPanel(t *testing.T) {
	panel := readV2Code(t, "components/topology/ipsec-operation-panel.tsx")
	ops := readV2Code(t, "lib/ipsec-ops.ts")
	workspace := readV2Code(t, "pages/TopologyWorkspace.tsx")

	// The panel NEVER starts an operation. A POST from a mount effect runs
	// twice under React StrictMode: a second deploy answers 409 (the panel
	// would report a failure for a deploy that started) and a second recheck
	// orphans the first set of SA probes.
	// Proven by: e2e 3 (exactly one deploy POST per click), e2e 7 (View
	// progress polls with zero POSTs).
	if regexp.MustCompile(`method:\s*['"]POST['"]`).MatchString(panel) {
		t.Errorf("ipsec-operation-panel.tsx issues a POST — the operation must be started once, from the click/confirm handler in TopologyWorkspace.tsx")
	}

	for _, needle := range []string{
		// Every open is a new run: a reopened panel must not paint the cached
		// terminal frame of the last one (V1's generation token, AUDIT-322).
		// Proven by: e2e 16 (reopen after "Tunnel up" paints the spinner).
		"queryKey: ['ipsec-op', tunnelId, op, runId]",
		"gcTime: 0",
		// The first poll waits for the POST to succeed, so it can never read
		// the previous run's record (V1 AUDIT-232).
		// Proven by: e2e 6 (a refused deploy POST → zero GETs).
		"enabled: polling",
		// TanStack keeps an interval running while a query is in error.
		// Proven by: e2e 14 (the GET count stays flat after the failure).
		"if (q.state.status === 'error') return false;",
		// The window is counted in polls, so a hidden tab does not use it up.
		// Proven by: vitest `terminal rules` (windows counted in polls).
		"windowPolls(op)",
	} {
		if !strings.Contains(panel, needle) {
			t.Errorf("ipsec-operation-panel.tsx missing %q", needle)
		}
	}

	for _, needle := range []string{
		// degraded with SA probes in flight is not terminal: up/down is next.
		// Proven by: vitest `terminal rules`, golden `deploy_sa_pending`.
		"if (status === 'degraded' && saPending) return false;",
		// A tunnel reset elsewhere is back at draft and must stop the poll.
		// Proven by: vitest `terminal rules` (reset to draft stops the poll).
		"'draft',",
		// The automatic-rollback inference must never claim an operator or
		// bulk rollback. Proven by: vitest `automatic rollback`, e2e 13.
		"'rolled back — operator-initiated'",
		"'rolled back — bulk orphaned rollback'",
	} {
		if !strings.Contains(ops, needle) {
			t.Errorf("lib/ipsec-ops.ts missing %q", needle)
		}
	}

	for _, needle := range []string{
		// The POST is issued once per run, from openRun. Proven by: e2e 3.
		"if (start) startOp({ tunnel, op, runId });",
		// A late POST reply applies only to the SAME run, compared against the
		// CURRENT panel (a functional update), never a render-time closure.
		// Proven by: vitest `matchRun`.
		"setOpPanel((p) => matchRun(p, vars.runId,",
		// Reset force-clears a stuck record; the server's warning is shown.
		// Proven by: e2e 5 (inline Reset → POST /deploy/reset).
		"/admin/api/ipsec/tunnels/${tunnel.id}/deploy/reset",
		"description: res?.warning",
		// View progress reopens a saga in flight without a POST, as a rollback
		// for a rolling_back row. Proven by: e2e 7 and 13.
		"canViewProgress(ipsecTunnelStatus(row.original)) &&",
		"openRun(row.original, viewProgressOp(ipsecTunnelStatus(row.original)), false)",
		// Deploy follows the server's rule (409 while a deploy record exists).
		// Proven by: e2e 17 (Deploy disabled on an `up` row, with the reason).
		"!canDeploy(ipsecTunnelStatus(row.original))",
		// The deploy confirm opens the panel instead of firing and forgetting.
		// Proven by: e2e 3.
		"openRun(tunnelToDeploy, 'deploy', true)",
		// Nine row actions wrap on a phone instead of scrolling the page.
		// Proven by: e2e 10 (geometry).
		`<div className="flex flex-wrap items-center justify-end gap-1.5">`,
	} {
		if !strings.Contains(workspace, needle) {
			t.Errorf("TopologyWorkspace.tsx missing %q", needle)
		}
	}

	// The fire-and-forget mutations are gone.
	for _, gone := range []string{"actionMutation", "rollbackMutation", "triggered`"} {
		if strings.Contains(workspace, gone) {
			t.Errorf("TopologyWorkspace.tsx still contains %q — operations must run through the progress panel", gone)
		}
	}
}

// The classic console's progress window must not give the "roll back first /
// do NOT roll back" collision advice while a rollback is running: it shows
// the collision as the reason the deploy failed instead. V1 has no JS test
// runner; this guardrail (comments stripped) is its established form.
func TestV1IPSecCollisionGuidanceDuringRollback(t *testing.T) {
	js := readRepoCode(t, "cmd/api/static/js/admin-ipsec.js")
	m := regexp.MustCompile(`(?s)function collisionGuidance\(data\) \{(.*?)\n    \}\n`).FindStringSubmatch(js)
	if m == nil {
		t.Fatal("admin-ipsec.js: collisionGuidance not found — the V1 collision card moved; update this guardrail")
	}
	body := m[1]
	if !strings.Contains(body, "if (data.op === 'rollback') {") {
		t.Error("admin-ipsec.js collisionGuidance must branch on data.op === 'rollback' — during a rollback the advice is wrong")
	}
	if !strings.Contains(body, "leaves them in place") {
		t.Error("admin-ipsec.js collisionGuidance must say the rollback leaves the colliding objects in place")
	}
}

// The panel's client tests read the REAL server frames, recorded by
// TestIPSecFramesGolden (internal/api/handlers). If the client tests stopped
// importing the fixture, the server and client suites could drift together
// again without anything failing.
func TestV2IPSecGoldenFramesAreUsed(t *testing.T) {
	if _, err := os.Stat("../../ui-v2/src/lib/__fixtures__/ipsec-frames.golden.json"); err != nil {
		t.Fatalf("the golden IPSec frames are missing: %v — run UPDATE_GOLDEN=1 go test ./internal/api/handlers -run TestIPSecFramesGolden", err)
	}
	unit := readV2Code(t, "lib/ipsec-ops.test.ts")
	if !strings.Contains(unit, "from './__fixtures__/ipsec-frames.golden.json'") {
		t.Error("lib/ipsec-ops.test.ts must import the golden frames (./__fixtures__/ipsec-frames.golden.json)")
	}
	e2e := readRepoCode(t, "ui-v2/e2e/ipsec-progress.spec.ts")
	if !strings.Contains(e2e, "../src/lib/__fixtures__/ipsec-frames.golden.json") {
		t.Error("e2e/ipsec-progress.spec.ts must load the golden frames")
	}
}
