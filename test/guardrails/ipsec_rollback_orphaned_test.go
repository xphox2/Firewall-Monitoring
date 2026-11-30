package guardrails

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// adminOnlyMapLiteral returns the body of cmd/api/main.go's adminOnlyRoutes map
// literal.
//
// It brace-matches from the literal's opening brace instead of slicing to the
// first "))": a reformatted map, or a "))" inside a value expression, must not
// truncate the region the guard checks (and must not make the guard pass
// vacuously).
func adminOnlyMapLiteral(t *testing.T, body string) string {
	t.Helper()
	marker := strings.Index(body, "adminOnlyRoutes — role=admin")
	if marker < 0 {
		t.Fatalf("adminOnlyRoutes map marker not found in main.go")
	}
	// The marker sits in the trailing comment of the literal's opening line
	// (`map[string]bool{ // adminOnlyRoutes — role=admin, any method`), so the
	// literal's '{' is the LAST one before the marker.
	open := strings.LastIndex(body[:marker], "{")
	if open < 0 {
		t.Fatalf("adminOnlyRoutes map literal not found in main.go")
	}
	depth := 0
	inStr, inComment := false, false
	for i := open; i < len(body); i++ {
		c := body[i]
		switch {
		case inComment:
			if c == '\n' {
				inComment = false
			}
			continue
		case inStr:
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '/':
			if i+1 < len(body) && body[i+1] == '/' {
				inComment = true
				i++
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return body[open : i+1]
			}
		}
	}
	t.Fatalf("adminOnlyRoutes map literal is not closed in main.go")
	return ""
}

// The bulk orphaned-rollback endpoint removes configuration from LIVE devices
// across every tunnel whose far end is a decommissioned device. It carries
// credential material into the collector and mutates device state, so it must
// be admin-only like the per-tunnel rollback it batches.
func TestIPSecRollbackOrphanedRouteAdminOnly(t *testing.T) {
	const path = "../../cmd/api/main.go"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cmd/api/main.go not found at %s: %v", path, err)
	}
	body := string(data)

	// The exact registration line — pins the route AND its handler, so a
	// comment or a different handler cannot satisfy the check.
	const wantRoute = `admin.POST("/api/ipsec/rollback-orphaned", handler.RollbackOrphanedIPSecTunnels)`
	if !strings.Contains(body, wantRoute) {
		t.Fatalf("the bulk orphaned-rollback route is not registered as %q under the admin group", wantRoute)
	}
	adminOnly := adminOnlyMapLiteral(t, body)
	if !strings.Contains(adminOnly, `"/admin/api/ipsec/rollback-orphaned": true`) &&
		!strings.Contains(adminOnly, `"/admin/api/ipsec/rollback-orphaned":true`) {
		t.Errorf("adminOnlyRoutes missing /admin/api/ipsec/rollback-orphaned — the bulk rollback mutates live devices and must stay admin-only")
	}
}

// The V2 console is the operator's only route to a rollback (the legacy
// console has one, the V2 IPSec tab had only preflight/deploy/recheck) and it
// must not draw a phantom branch for a tunnel whose peer was decommissioned.
func TestIPSecRollbackAndPhantomPeerUI(t *testing.T) {
	// Comments stripped: a needle that only survives in a comment must not
	// satisfy this guardrail.
	body := readRepoCode(t, "ui-v2/src/pages/TopologyWorkspace.tsx")

	for _, needle := range []string{
		// The Rollback action, behind a confirm dialog.
		"setTunnelToRollback(row.original)",
		"/admin/api/ipsec/tunnels/${tunnel.id}/rollback",
		"tunnelToRollback",
		// The status set that mirrors the server's rollback fromStatuses.
		"IPSEC_ROLLBACKABLE",
		"rollback_failed",
		"deploying",
		"IPSEC_ROLLBACK_TERMINAL",
		// The rollback is watched in the progress panel, not fired and forgotten.
		"openRun(tunnelToRollback, 'rollback', true)",
		"<IpsecOperationPanel",
	} {
		if !strings.Contains(body, needle) {
			t.Errorf("TopologyWorkspace.tsx missing %q — the operator must be able to run a rollback from the V2 console", needle)
		}
	}

	// The poll that drives the saga to its terminal moved into the progress
	// panel (ui-v2/src/components/topology/ipsec-operation-panel.tsx), with the
	// terminal rule in ui-v2/src/lib/ipsec-ops.ts. The intent is pinned, not
	// the variable name: the panel GETs the deploy endpoint, and its terminal
	// set holds both statuses a rollback settles on.
	// Proven by: e2e 5 and 13 (a rollback polled to its terminal).
	panelData := []byte(readRepoCode(t, "ui-v2/src/components/topology/ipsec-operation-panel.tsx"))
	opsData := []byte(readRepoCode(t, "ui-v2/src/lib/ipsec-ops.ts"))
	if !regexp.MustCompile("apiFetch<DeployFrameWire>\\(`/admin/api/ipsec/tunnels/\\$\\{[A-Za-z.]+\\}/deploy`\\)").Match(panelData) {
		t.Errorf("ipsec-operation-panel.tsx must poll GET /admin/api/ipsec/tunnels/:id/deploy — without the poll a rollback (or deploy) never reaches its terminal in the V2 console")
	}
	terminal := regexp.MustCompile(`(?s)const DEPLOY_TERMINAL = new Set\(\[(.*?)\]\)`).FindSubmatch(opsData)
	if terminal == nil {
		t.Fatalf("lib/ipsec-ops.ts: DEPLOY_TERMINAL not found — the poll's stop rule moved; update this guardrail")
	}
	for _, s := range []string{"'rolled_back'", "'rollback_failed'"} {
		if !strings.Contains(string(terminal[1]), s) {
			t.Errorf("DEPLOY_TERMINAL is missing %s — a rollback settling there would be polled forever", s)
		}
	}
	// A decommissioned peer must NOT be drawn as a phantom external node. The
	// tunnel edges are built by buildTunnelEdges (lib/topology.ts, one line per
	// logical tunnel per endpoint pair), which the workspace must use.
	if !strings.Contains(body, "buildTunnelEdges(") {
		t.Errorf("TopologyWorkspace.tsx no longer builds its tunnel edges with buildTunnelEdges — the dead-peer skip below would not apply")
	}
	topo := readRepoCode(t, "ui-v2/src/lib/topology.ts")
	for _, needle := range []string{
		"peer_state",
		"peer_name",
		"'retired'",
		"'removed'",
	} {
		if !strings.Contains(topo, needle) {
			t.Errorf("lib/topology.ts missing %q — a retired/removed peer must be skipped, not drawn as a phantom branch", needle)
		}
	}
	if strings.Contains(topo, "tunnel.peer_state === 'retired' || tunnel.peer_state === 'removed'") {
		t.Errorf("lib/topology.ts must not hardcode the peer-state comparison inline; keep the peerState variable so both the node and the edge are skipped")
	}
}
