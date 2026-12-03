package guardrails

import (
	"os"
	"strings"
	"testing"
)

// TestClientErrorReporting_AUDIT129 pins both halves of the client-error
// feature: the server route is registered, and the console installs a global
// error/unhandledrejection reporter that beacons to it. Either half alone is
// useless, so a future edit that drops one should fail here.
func TestClientErrorReporting_AUDIT129(t *testing.T) {
	main, err := os.ReadFile("../../cmd/api/main.go")
	if err != nil {
		t.Fatalf("main.go not found (AUDIT-129): %v", err)
	}
	if !strings.Contains(string(main), `api.POST("/client-error"`) {
		t.Error("main.go does not register POST /api/client-error (AUDIT-129).")
	}

	ts, err := os.ReadFile("../../ui-v2/src/lib/client-error.ts")
	if err != nil {
		t.Fatalf("client-error.ts not found (AUDIT-129): %v", err)
	}
	body := string(ts)
	for _, kw := range []string{"'/api/client-error'", "window.addEventListener('error'", "window.addEventListener('unhandledrejection'"} {
		if !strings.Contains(body, kw) {
			t.Errorf("client-error.ts reporter missing %q (AUDIT-129).", kw)
		}
	}
	entry, err := os.ReadFile("../../ui-v2/src/main.tsx")
	if err != nil {
		t.Fatalf("main.tsx not found (AUDIT-129): %v", err)
	}
	if !strings.Contains(string(entry), "\ninstallClientErrorReporter();") {
		t.Error("ui-v2 main.tsx no longer installs the client-error reporter (AUDIT-129).")
	}
}
