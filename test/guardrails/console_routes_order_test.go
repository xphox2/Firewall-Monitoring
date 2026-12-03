package guardrails

import (
	"regexp"
	"strings"
	"testing"
)

// TestConsoleRoutesRegisteredAfterGlobalMiddleware: gin applies a
// router.Use only to routes registered AFTER it. The sign-in page and the old
// page-URL redirects are registered straight on the router (outside the
// /admin group), so if they moved above the last router.Use they would lose
// the global middleware — the security headers, CORS, request id, logging and
// metrics — with nothing else failing. Pin that every console route
// registration comes after the last router.Use in setupRoutes.
func TestConsoleRoutesRegisteredAfterGlobalMiddleware(t *testing.T) {
	src := readRepoFile(t, "cmd/api/main.go")
	uses := regexp.MustCompile(`(?m)^\s*router\.Use\(`).FindAllStringIndex(src, -1)
	if len(uses) == 0 {
		t.Fatal("cmd/api/main.go: no router.Use found — the guard no longer matches the source")
	}
	lastUse := uses[len(uses)-1][0]
	for _, call := range []string{
		"registerLoginPage(router)",
		"registerLegacyRedirects(router)",
		"registerConsoleShell(admin)",
	} {
		at := strings.Index(src, call)
		if at < 0 {
			t.Errorf("cmd/api/main.go no longer calls %s", call)
			continue
		}
		if at < lastUse {
			t.Errorf("cmd/api/main.go calls %s before the last router.Use: those routes would miss the global middleware", call)
		}
	}
	for _, name := range []string{"SecureHeaders", "CORS", "RequestID", "RequestLogger"} {
		if !strings.Contains(src, "router.Use(middleware."+name+"(") {
			t.Errorf("cmd/api/main.go no longer installs middleware.%s with router.Use — update this guard", name)
		}
	}
}
