package guardrails

import (
	"strings"
	"testing"
)

// A provisioned FortiGate dial-up phase1's config row now carries the "up" of
// its connected dial-up instance, flagged status_inferred (server
// attachDialupInstanceState; owner report 2026-11-30: the tunnel was drawn
// gray beside a green copy of itself). The badge must show that up; every
// COUNTER cell must not read the row's 0/0 as traffic. There is no legacy JS
// execution harness, so these pin the source.

// The one shared predicate short-circuits on the flag BEFORE it consults the
// state claim — otherwise an inferred "up" reads as an observed zero.
func TestDialupInferred_CountersPredicateIgnoresInferredUp(t *testing.T) {
	body := funcBody(t, readCommonJS(t), `tunnelCountersObserved\(row\) \{`)
	inferred := strings.Index(body, "if (row.status_inferred) return false;")
	claim := strings.Index(body, "tunnelClaim(row) !== ''")
	if inferred < 0 {
		t.Fatal("tunnelCountersObserved does not exclude status_inferred rows: an inferred-up config row renders '0 B'")
	}
	if claim >= 0 && inferred > claim {
		t.Error("the status_inferred exclusion must come before the state-claim test")
	}
}

// Every legacy counter cell goes through the shared predicate, never the bare
// state claim.
func TestDialupInferred_CounterCellsUseTheSharedPredicate(t *testing.T) {
	panels := readJS(t, "diagram-panels.js")
	for _, fn := range []string{`function groupTraffic\(`, `function pathTraffic\(`} {
		body := funcBody(t, panels, fn)
		if !strings.Contains(body, "tunnelCountersObserved(") {
			t.Errorf("diagram-panels.js %s does not use tunnelCountersObserved", fn)
		}
		if strings.Contains(body, "tunnelClaim(") {
			t.Errorf("diagram-panels.js %s still keys a counter claim on the bare state claim", fn)
		}
	}

	dev := readJS(t, "admin-device-detail.js")
	helper := funcBody(t, dev, `function tunnelBytes\(row, bytes\) \{`)
	if !strings.Contains(helper, "AC.tunnelCountersObserved(row)") {
		t.Error("admin-device-detail.js tunnelBytes must use AC.tunnelCountersObserved")
	}
	for _, cell := range []string{
		"tunnelBytes(v, v.bytes_in)",
		"tunnelBytes(v, v.bytes_out)",
	} {
		if strings.Count(dev, cell) < 2 {
			t.Errorf("admin-device-detail.js: both the table and the detail pane must render %s", cell)
		}
	}
	if strings.Contains(dev, "formatBytes(v.bytes_in)") || strings.Contains(dev, "formatBytes(v.bytes_out)") {
		t.Error("admin-device-detail.js still prints a tunnel row's raw bytes, so a config row reads '0 B'")
	}
}

// An inferred-up config row is not a connected user: it must not feed the
// legacy map's off-net count (it is unmatched whenever its provisioned peer is
// retired). And a dial-up INSTANCE name in tunnel_names is a connected peer,
// not a phase2, so the "(N P2)" label must not count it.
func TestDialupInferred_LegacyMapCounts(t *testing.T) {
	js := readJS(t, "diagram-cytoscape.js")
	off := funcBody(t, js, `function offnetConnected\(vpnInfo\) \{`)
	if !strings.Contains(off, "!t.status_inferred") {
		t.Error("offnetConnected counts status_inferred config rows as connected off-net users")
	}
	p2 := funcBody(t, js, `function phase2Count\(conn, vpnMap\) \{`)
	if !strings.Contains(p2, "t.tunnel_type === 'ipsec-dialup'") {
		t.Error("phase2Count must exclude dial-up instance names by tunnel_type")
	}
	if strings.Contains(p2, "dialup-") {
		t.Error("phase2Count must not key on the synthesized 'dialup-' name prefix (a collector fallback, not a contract)")
	}
	if !strings.Contains(js, "var p2Count = phase2Count(tunnel, vpnMap);") {
		t.Error("the tunnel label no longer counts phase2s through phase2Count")
	}
}
