package guardrails

import (
	"os"
	"strings"
	"testing"
)

// TestFlowInternalNetworksRouteAdminOnly: the effective internal-network list
// reveals the operator's network layout, so it must stay in adminOnlyRoutes —
// RequireRole otherwise defaults a GET to the viewer role. Same source-scan
// pattern as TestConfigHistoryReadRoutesAdminOnly.
func TestFlowInternalNetworksRouteAdminOnly(t *testing.T) {
	data, err := os.ReadFile("../../cmd/api/main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	start := strings.Index(body, "adminOnlyRoutes — role=admin")
	if start < 0 {
		t.Fatal("adminOnlyRoutes marker not found")
	}
	end := strings.Index(body[start:], "))")
	adminOnly := strings.Join(strings.Fields(body[start:start+end]), "")
	if !strings.Contains(adminOnly, `"/admin/api/flows/internal-networks":true`) {
		t.Error("/admin/api/flows/internal-networks must be in adminOnlyRoutes")
	}
	if !strings.Contains(body, `admin.GET("/api/flows/internal-networks", handler.GetFlowInternalNetworks)`) {
		t.Error("the internal-networks route is not registered")
	}
}

// TestFlowClassificationSettingsAreSavedAndTracked: the internal-networks list
// is one of the System page's saved display keys (so an edit is both saved and
// marks the page dirty), and the page shows the effective list the server
// derives from it.
func TestFlowClassificationSettingsAreSavedAndTracked(t *testing.T) {
	page := readFile(t, "../../ui-v2/src/pages/SystemWorkspace.tsx")
	keys := section(t, "SystemWorkspace.tsx DISPLAY_KEYS", page, "const DISPLAY_KEYS = [", "] as const;")
	if !strings.Contains(keys, "'flow_internal_networks',") {
		t.Error("SystemWorkspace.tsx DISPLAY_KEYS lost flow_internal_networks — the list would be neither saved nor marked unsaved")
	}
	for _, sub := range []string{
		"apiFetch<FlowInternalNetworksPayload>('/admin/api/flows/internal-networks')",
		"setDraft((p) => ({ ...p, flow_internal_networks: e.target.value }))",
	} {
		if !strings.Contains(page, sub) {
			t.Errorf("SystemWorkspace.tsx is missing %q", sub)
		}
	}
}

// TestFlowReclassifyRoutes: Reapply rewrites all stored flow history, so it is
// admin-only; its progress carries no network detail and stays viewer-visible
// for the Flows page. adminOnlyRoutes keys on the path for every method, so
// the two must be separate paths.
func TestFlowReclassifyRoutes(t *testing.T) {
	data, err := os.ReadFile("../../cmd/api/main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	start := strings.Index(body, "adminOnlyRoutes — role=admin")
	end := strings.Index(body[start:], "))")
	adminOnly := strings.Join(strings.Fields(body[start:start+end]), "")
	if !strings.Contains(adminOnly, `"/admin/api/flows/reclassify":true`) {
		t.Error("POST /admin/api/flows/reclassify must be in adminOnlyRoutes")
	}
	if strings.Contains(adminOnly, `"/admin/api/flows/reclassify/status"`) {
		t.Error("the reclassification status must stay viewer-visible (the Flows page shows it)")
	}
	for _, reg := range []string{
		`admin.GET("/api/flows/reclassify/status", handler.GetFlowReclassStatus)`,
		`admin.POST("/api/flows/reclassify", handler.ReapplyFlowClassification)`,
	} {
		if !strings.Contains(body, reg) {
			t.Errorf("route not registered: %s", reg)
		}
	}
}

// The reclassification progress reaches both pages, and Reapply is wired
// through the confirm dialog to the admin-only POST.
func TestFlowReclassUIWired(t *testing.T) {
	status := readFile(t, "../../ui-v2/src/components/flows/flow-status.tsx")
	if !strings.Contains(status, "apiFetch<unknown>('/admin/api/flows/reclassify/status')") {
		t.Error("the Flows page does not load the reclassification status")
	}
	page := readFile(t, "../../ui-v2/src/pages/SystemWorkspace.tsx")
	for _, sub := range []string{
		"apiFetch<FlowReclassStatus | null>('/admin/api/flows/reclassify/status')",
		"mutationFn: async () => apiFetch('/admin/api/flows/reclassify', { method: 'POST' }),",
		"open={reclassifyConfirmOpen}",
		"onConfirm={() => reclassifyMutation.mutate()}",
	} {
		if !strings.Contains(page, sub) {
			t.Errorf("SystemWorkspace.tsx is missing %q", sub)
		}
	}
}

// The summary rebuild phase has its own status text on both pages.
func TestFlowReclassRebuildingText(t *testing.T) {
	view := readFile(t, "../../ui-v2/src/lib/flow-view.ts")
	body := funcBody(t, view, `export function flowReclassText\(`)
	for _, sub := range []string{"case 'rebuilding': {", "summary bucket"} {
		if !strings.Contains(body, sub) {
			t.Errorf("flow-view.ts flowReclassText is missing %q", sub)
		}
	}
}

// The flow summary's health reaches the Flows page: a viewer-level route, one
// status line above the figures, loaded with the page.
func TestFlowSummaryStatusWired(t *testing.T) {
	data, err := os.ReadFile("../../cmd/api/main.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	if !strings.Contains(body, `admin.GET("/api/flows/summary/status", handler.GetFlowSummaryStatus)`) {
		t.Error("route not registered: GET /admin/api/flows/summary/status")
	}
	start := strings.Index(body, "adminOnlyRoutes — role=admin")
	end := strings.Index(body[start:], "))")
	if strings.Contains(body[start:start+end], `"/admin/api/flows/summary/status"`) {
		t.Error("the flow summary status must stay viewer-visible (the Flows page shows it)")
	}

	// The Flows page never reloads its statistics on a timer, so the status
	// line needs one of its own: a tab left open must learn of a stall.
	status := readFile(t, "../../ui-v2/src/components/flows/flow-status.tsx")
	summary := section(t, "flow-status.tsx summary query", status, "queryKey: ['flow-summary-status'],", "});")
	if !strings.Contains(summary, "refetchInterval: 300_000,") {
		t.Error("the summary status has no timer: a tab left open would never learn of a stall")
	}
	v2Flows := readV2FlowsSurface(t)
	if !strings.Contains(v2Flows, "/admin/api/flows/summary/status") {
		t.Error("the v2 Flows page does not load the summary status")
	}
	v2alerting, err := os.ReadFile("../../ui-v2/src/pages/AlertingWorkspace.tsx")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(v2alerting), "key: 'flow_summary_stall_alert_minutes'") {
		t.Error("the v2 Alerting page does not list the flow summary stall threshold")
	}
}
