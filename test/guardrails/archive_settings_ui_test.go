package guardrails

import (
	"os"
	"strings"
	"testing"
)

// TestArchiveSettingsRoutesAdminOnly (A-10): the archive settings carry the
// bucket keys and the test route connects to the bucket, so both stay in
// adminOnlyRoutes (RequireRole would otherwise give a GET to viewers), and
// the save goes through the login rate limiter like every step-up route.
func TestArchiveSettingsRoutesAdminOnly(t *testing.T) {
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
	for _, r := range []string{`"/admin/api/archive/settings":true`, `"/admin/api/archive/settings/test":true`} {
		if !strings.Contains(adminOnly, r) {
			t.Errorf("%s must be in adminOnlyRoutes", r)
		}
	}
	for _, reg := range []string{
		`admin.GET("/api/archive/settings", handler.GetArchiveSettings)`,
		`admin.POST("/api/archive/settings", middleware.LoginRateLimiter(), handler.SaveArchiveSettings)`,
		`admin.POST("/api/archive/settings/test", handler.TestArchiveSettings)`,
	} {
		if !strings.Contains(body, reg) {
			t.Errorf("route not registered as %s", reg)
		}
	}
}
