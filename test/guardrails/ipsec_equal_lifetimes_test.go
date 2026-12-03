package guardrails

import (
	"regexp"
	"strings"
	"testing"
)

// Both ends of a wizard-built tunnel get the SAME child (phase 2) lifetime. The
// wizards used to double one end's, and a tunnel whose short lifetime landed on
// the end that cannot initiate dropped every hour (2026-11-30). The server
// equalises them too (ipsec.NormalizeLifetimes); this pins that the wizard
// does not bring the stagger back.
func TestIPSecWizards_DoNotStaggerChildLifetimes(t *testing.T) {
	v2 := readRepoCode(t, "ui-v2/src/lib/ipsec.ts")
	if strings.Contains(v2, "childLifetimeFor") || regexp.MustCompile(`baseChild\s*\*\s*\d|base\s*\*\s*2`).MatchString(v2) {
		t.Error("ui-v2/src/lib/ipsec.ts staggers the child lifetime again — both ends must get the same value")
	}
	if strings.Count(v2, "child_lifetime_secs: baseChild,") != 2 {
		t.Error("ui-v2/src/lib/ipsec.ts buildIntent must give BOTH ends baseChild")
	}
}
