package guardrails

import (
	"os"
	"strings"
	"testing"
)

// TestArchiveStatusRouteAdminOnly: the raw archive status names the bucket,
// the parked chunks' errors and the database sessions holding an export, so
// it must stay in adminOnlyRoutes — RequireRole otherwise defaults a GET to
// the viewer role. Same source-scan pattern as
// TestFlowInternalNetworksRouteAdminOnly.
func TestArchiveStatusRouteAdminOnly(t *testing.T) {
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
	if !strings.Contains(adminOnly, `"/admin/api/archive/status":true`) {
		t.Error("/admin/api/archive/status must be in adminOnlyRoutes")
	}
	if !strings.Contains(body, `admin.GET("/api/archive/status", handler.GetArchiveStatus)`) {
		t.Error("the archive status route is not registered")
	}
}
