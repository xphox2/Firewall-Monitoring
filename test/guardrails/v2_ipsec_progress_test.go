package guardrails

import (
	"regexp"
	"strings"
	"testing"
)

// The V2 IPSec tab used to answer Preflight / Deploy / Recheck / Rollback with
// a toast: the preflight result was never read, a deploy was never polled (it
// sat at "deploying" until somebody opened the legacy console), and the
// rollback polled silently inside a mutation. The progress panel replaced
// that. These pins hold the properties that make it correct, not just present.
func TestV2IPSecProgressPanel(t *testing.T) {
	panel := readV2(t, "components/topology/ipsec-operation-panel.tsx")
	ops := readV2(t, "lib/ipsec-ops.ts")
	workspace := readV2(t, "pages/TopologyWorkspace.tsx")

	// The panel NEVER starts an operation. A POST from a mount effect runs
	// twice under React StrictMode: a second deploy answers 409 (the panel
	// would report a failure for a deploy that started) and a second recheck
	// orphans the first set of SA probes.
	if regexp.MustCompile(`method:\s*['"]POST['"]`).MatchString(panel) {
		t.Errorf("ipsec-operation-panel.tsx issues a POST — the operation must be started once, from the click/confirm handler in TopologyWorkspace.tsx")
	}

	for _, needle := range []string{
		// Every open is a new run: a reopened panel must not paint the cached
		// terminal frame of the last one (V1's generation token, AUDIT-322).
		"queryKey: ['ipsec-op', tunnelId, op, runId]",
		"gcTime: 0",
		// The first poll waits for the POST to succeed, so it can never read
		// the previous run's record (V1 AUDIT-232).
		"enabled: polling",
		// TanStack keeps an interval running while a query is in error.
		"if (q.state.status === 'error') return false;",
		// The window is counted in polls, so a hidden tab does not use it up.
		"windowPolls(op)",
	} {
		if !strings.Contains(panel, needle) {
			t.Errorf("ipsec-operation-panel.tsx missing %q", needle)
		}
	}

	for _, needle := range []string{
		// degraded with SA probes in flight is not terminal: up/down is next.
		"if (status === 'degraded' && saPending) return false;",
		// A tunnel reset elsewhere is back at draft and must stop the poll.
		"'draft',",
		// The automatic-rollback inference must never claim an operator or
		// bulk rollback.
		"'rolled back — operator-initiated'",
		"'rolled back — bulk orphaned rollback'",
	} {
		if !strings.Contains(ops, needle) {
			t.Errorf("lib/ipsec-ops.ts missing %q", needle)
		}
	}

	for _, needle := range []string{
		// The POST is issued once per run, from openRun.
		"if (start) startOp({ tunnel, op, runId });",
		// A late POST reply applies only to the SAME run, compared against the
		// CURRENT panel (a functional update), never a render-time closure.
		"setOpPanel((p) => matchRun(p, vars.runId,",
		// Reset force-clears a stuck record; the server's warning is shown.
		"/admin/api/ipsec/tunnels/${tunnel.id}/deploy/reset",
		"description: res?.warning",
		// View progress reopens a saga in flight without a POST, as a rollback
		// for a rolling_back row.
		"canViewProgress(ipsecTunnelStatus(row.original)) &&",
		"openRun(row.original, viewProgressOp(ipsecTunnelStatus(row.original)), false)",
		// Deploy follows the server's rule (409 while a deploy record exists).
		"!canDeploy(ipsecTunnelStatus(row.original))",
		// The deploy confirm opens the panel instead of firing and forgetting.
		"openRun(tunnelToDeploy, 'deploy', true)",
		// Nine row actions wrap on a phone instead of scrolling the page.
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
