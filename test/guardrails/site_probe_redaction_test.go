package guardrails

import (
	"os"
	"strings"
	"testing"
)

// TestSiteResponsesRedactProbes pins that every site response built from
// db.GetSite masks the preloaded Site.Probes first. db.GetSite preloads Probes
// (registration-key hash, TLS cert/key paths + material), and the site routes
// are reachable below admin, so the redaction must live in the handler.
// Regression here leaks probe secrets. The behaviour is proven by
// TestUpdateSite_RedactsProbes (internal/api/handlers).
func TestSiteResponsesRedactProbes(t *testing.T) {
	data, err := os.ReadFile("../../internal/api/handlers/handlers_sites.go")
	if err != nil {
		t.Fatalf("handlers_sites.go not found: %v", err)
	}
	src := string(data)
	for _, sig := range []string{
		"httputil.RedactProbes(site.Probes)\n\t\tc.JSON(http.StatusOK, response.Success(site))",
		"httputil.RedactProbes(updated.Probes)\n\tc.JSON(http.StatusOK, response.Success(updated))",
	} {
		if !strings.Contains(src, sig) {
			t.Errorf("handlers_sites.go: a site read back through db.GetSite must be redacted before it is sent — missing %q", sig)
		}
	}
}
