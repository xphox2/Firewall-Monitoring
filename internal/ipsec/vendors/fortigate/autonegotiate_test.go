package fortigate

import (
	"strings"
	"testing"

	"firewall-mon/internal/ipsec"
)

// FortiOS neither renews an idle phase-2 SA nor brings one back until traffic
// asks for it. A wizard-built tunnel with no traffic lost its phase 2 at the
// first lifetime expiry and stayed down for hours with phase 1 up and DPD fine
// (2026-11-30). auto-negotiate keeps the phase 2 up unprompted — on every end
// that CAN initiate, i.e. one with a static remote gateway. A dial-up server
// end cannot, so it must not carry the key.

// phase2Bodies returns the body of every phase2-interface write of a render.
func phase2Bodies(t *testing.T, in *ipsec.TunnelIntent, end int) []string {
	t.Helper()
	art, err := fgDriver(t).Render(ipsec.ViewFor(in, end))
	if err != nil {
		t.Fatalf("render end %d: %v", end, err)
	}
	var out []string
	for _, s := range art.Steps {
		if strings.Contains(s.Path, "phase2-interface") {
			out = append(out, s.Body)
		}
	}
	if len(out) == 0 {
		t.Fatalf("end %d rendered no phase2-interface step", end)
	}
	return out
}

func TestPhase2_AutoNegotiateOnAnEndThatCanInitiate(t *testing.T) {
	// Static peer, policy-based with two selectors: EVERY phase 2 gets it.
	bodies := phase2Bodies(t, dialupIntent(false), 0)
	if len(bodies) < 2 {
		t.Fatalf("fixture must render several phase2s, got %d", len(bodies))
	}
	for _, b := range bodies {
		if !strings.Contains(b, `"auto-negotiate":"enable"`) {
			t.Errorf("a phase 2 toward a static peer must set auto-negotiate=enable, or an idle tunnel "+
				"drops at its first lifetime expiry and stays down: %s", b)
		}
	}

	// Route-based (one 0/0 phase 2), static peer.
	rb := dialupIntent(false)
	rb.Mode = ipsec.ModeRouteBased
	for _, b := range phase2Bodies(t, rb, 0) {
		if !strings.Contains(b, `"auto-negotiate":"enable"`) {
			t.Errorf("route-based phase 2 toward a static peer must set auto-negotiate=enable: %s", b)
		}
	}
}

func TestPhase2_NoAutoNegotiateOnADialupServerEnd(t *testing.T) {
	// End 1 is dynamic ⇒ end 0 is the dial-up SERVER (phase1 type dynamic): it
	// cannot initiate, so the key is left off and the peer's renewal keeps the
	// SA alive.
	for _, b := range phase2Bodies(t, dialupIntent(true), 0) {
		if strings.Contains(b, "auto-negotiate") {
			t.Errorf("a dial-up server end cannot initiate; its phase 2 must not carry auto-negotiate: %s", b)
		}
	}
}

// The end BEHIND NAT (local dynamic, static remote gateway) is the sole
// initiator of such a tunnel — the one end where the key matters most.
func TestPhase2_AutoNegotiateOnTheInitiatorBehindNAT(t *testing.T) {
	in := dialupIntent(true)
	in.Ends[1].Vendor = "fortigate" // render end 1's own view with this driver
	in.Ends[1].EgressIface, in.Ends[1].LANIface = "port1", "port3"
	for _, b := range phase2Bodies(t, in, 1) {
		if !strings.Contains(b, `"auto-negotiate":"enable"`) {
			t.Errorf("the initiating end must set auto-negotiate=enable: %s", b)
		}
	}
}
