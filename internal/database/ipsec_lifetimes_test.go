package database

import (
	"testing"

	"firewall-mon/internal/models"
)

// A tunnel STORED with the old staggered child lifetimes must decode with
// equal ones: IPSecModelToIntent is the one decoder every reader of a stored
// intent uses (deploy, preview, GET, list), so this is what makes a redeploy
// push equal timers without the tunnel being edited first.
func TestIPSecModelToIntent_EqualisesStoredChildLifetimes(t *testing.T) {
	m := &models.IPSecTunnel{ID: 15, Name: "fwm-t15",
		IntentJSON: `{"mode":"policy-based","ends":[{"device_id":10,"child_lifetime_secs":3600},{"device_id":9,"dynamic":true,"child_lifetime_secs":7200}]}`}
	in, err := IPSecModelToIntent(m)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := in.Ends[0].ChildLifetimeSecs, in.Ends[1].ChildLifetimeSecs; a != 3600 || b != 3600 {
		t.Fatalf("decoded child lifetimes = %d/%d, want 3600/3600", a, b)
	}
}
