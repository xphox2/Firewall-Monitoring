package handlers

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The Alerting page's global thresholds are read from the overview's `global`
// object (alertGlobalDefaults) and saved through POST /settings. A key the page
// lists in GLOBAL_THRESHOLD_META but the read path never returns renders as an
// empty input: the operator cannot see the value in force, and clearing or
// re-posting it sends "" — which UpdateSettings validates and rejects, and
// because it returns on the first bad value before persisting anything, THE
// ENTIRE BATCH IS ABANDONED.
//
// That shipped in v0.11.178 with syslog_critical_below_severity: every save
// 400'd, the field could never be cleared, and it blocked the server_disk_*
// knobs that ride the same batch. This pins the contract so the next key added
// to the Alerting page cannot repeat it.
func TestAlertGlobals_EveryPostedFieldIsAlsoReturned(t *testing.T) {
	page, err := os.ReadFile("../../../ui-v2/src/pages/AlertingWorkspace.tsx")
	if err != nil {
		t.Fatalf("read AlertingWorkspace.tsx: %v", err)
	}
	handler, err := os.ReadFile("handlers_alert_policies.go")
	if err != nil {
		t.Fatalf("read handler: %v", err)
	}

	block := regexp.MustCompile(`(?s)const GLOBAL_THRESHOLD_META: Array<\{.*?\}> = \[(.*?)\n\];`).FindSubmatch(page)
	if block == nil {
		t.Fatal("GLOBAL_THRESHOLD_META not found in AlertingWorkspace.tsx — the parser broke, not the code")
	}
	keyRe := regexp.MustCompile(`\bkey:\s*'([a-z0-9_]+)'`)
	var listed []string
	for _, m := range keyRe.FindAllSubmatch(block[1], -1) {
		listed = append(listed, string(m[1]))
	}
	if len(listed) == 0 {
		t.Fatal("found no keys in GLOBAL_THRESHOLD_META — the parser broke, not the code")
	}

	src := string(handler)
	var missing []string
	for _, key := range listed {
		// Must appear in alertGlobalDefaults: both the defaults map and the
		// key IN ? list live in that function.
		if !strings.Contains(src, `"`+key+`"`) {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		t.Errorf("the Alerting page lists %v, but alertGlobalDefaults never returns them — "+
			"the inputs render empty, a save posts \"\", validation rejects it, and "+
			"UpdateSettings abandons the WHOLE batch including every other alert default", missing)
	}
}
