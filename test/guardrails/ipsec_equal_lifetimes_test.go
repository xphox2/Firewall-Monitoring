package guardrails

import (
	"regexp"
	"strings"
	"testing"
)

// Both ends of a wizard-built tunnel get the SAME child (phase 2) lifetime. The
// wizards used to double one end's, and a tunnel whose short lifetime landed on
// the end that cannot initiate dropped every hour (2026-11-30). The server
// equalises them too (ipsec.NormalizeLifetimes); these pin that neither wizard
// brings the stagger back. The classic console has no JS test harness, so its
// half is a source pin.
func TestIPSecWizards_DoNotStaggerChildLifetimes(t *testing.T) {
	classic := readJS(t, "admin-ipsec.js")
	if regexp.MustCompile(`childLife\s*\*\s*\d`).MatchString(classic) {
		t.Error("admin-ipsec.js multiplies the child lifetime for one end again — both ends must get the same value")
	}
	if !strings.Contains(classic, "var lifeA = childLife, lifeB = childLife;") {
		t.Error("admin-ipsec.js no longer gives both ends the profile's child lifetime")
	}

	v2 := readRepoCode(t, "ui-v2/src/lib/ipsec.ts")
	if strings.Contains(v2, "childLifetimeFor") || regexp.MustCompile(`baseChild\s*\*\s*\d|base\s*\*\s*2`).MatchString(v2) {
		t.Error("ui-v2/src/lib/ipsec.ts staggers the child lifetime again — both ends must get the same value")
	}
	if strings.Count(v2, "child_lifetime_secs: baseChild,") != 2 {
		t.Error("ui-v2/src/lib/ipsec.ts buildIntent must give BOTH ends baseChild")
	}
}
