package guardrails

import (
	"os"
	"strings"
	"testing"
)

// TestEventRulesFullCoverageUI pins the v0.11.119/120 full-coverage surface:
// the toggle matrix can re-create a deleted shipped default rule from the
// template endpoint, and the rule editor's alert-type list comes from the
// server's registry (a hardcoded list silently blanked alert_type when
// editing a rule of an unlisted type — a revert reintroduces data loss).
func TestEventRulesFullCoverageUI(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(data)
	}

	page := read("../../ui-v2/src/pages/AlertingWorkspace.tsx")
	for _, pin := range []string{
		"`/admin/api/event-rules/template?alert_type=${encodeURIComponent(alertType)}`",
		"openRuleEditor(null, {\n          seed: template,",
		"apiFetch<AlertTypeInfo[] | null>('/admin/api/alert-types')",
	} {
		if !strings.Contains(page, pin) {
			t.Errorf("AlertingWorkspace.tsx lost %q — the matrix→rule bridge or the dynamic type list regressed", pin)
		}
	}

	// A shipped default rule is disabled by design. The template seed goes
	// straight to draftFromSeed, which keeps the template's own enabled
	// flag; only the Alerts-page hand-off (seedFromHandoff) force-enables.
	seed := read("../../ui-v2/src/lib/event-rule-seed.ts")
	if !strings.Contains(seed, "enabled: seed.enabled ?? true,") {
		t.Error("event-rule-seed.ts draftFromSeed must keep the seed's own enabled flag (a re-created template stays disabled)")
	}
	if strings.Contains(page, "seedFromHandoff(template") {
		t.Error("AlertingWorkspace.tsx must not route a template through seedFromHandoff (it force-enables the rule)")
	}

	drawer := read("../../ui-v2/src/components/alerting/event-rule-drawer.tsx")
	if !strings.Contains(drawer, "for (const info of alertTypes ?? []) {") {
		t.Error("event-rule-drawer.tsx no longer builds its alert-type options from the server registry")
	}

	mainGo := read("../../cmd/api/main.go")
	for _, pin := range []string{
		`admin.GET("/api/event-rules/template"`,
		`"/admin/api/event-rules/template": true,`,
	} {
		if !strings.Contains(mainGo, pin) {
			t.Errorf("cmd/api/main.go lost %q — template endpoint route/RBAC regressed", pin)
		}
	}
}
