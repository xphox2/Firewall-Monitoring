package guardrails

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVendoredLibrariesPinned_AUDIT160 pins the provenance record for the
// committed, pre-minified browser libraries: VENDOR.md must list each library
// with its version, and every third-party file under cmd/api/static/{js,css}
// must have a row. Guards against a vendored lib being added/refreshed without
// recording where it came from or which version it is.
func TestVendoredLibrariesPinned_AUDIT160(t *testing.T) {
	vendor, err := os.ReadFile("../../cmd/api/static/js/VENDOR.md")
	if err != nil {
		t.Fatalf("read VENDOR.md: %v", err)
	}
	v := string(vendor)
	for lib, ver := range map[string]string{
		"Chart.js":            "4.4.7",
		"chartjs-plugin-zoom": "2.0.1",
		"GridStack.js":        "10.3.1",
	} {
		if !strings.Contains(v, "| "+lib+" | "+ver+" |") {
			t.Errorf("VENDOR.md does not pin %s at %s (AUDIT-160).", lib, ver)
		}
	}

	// Every file in the two asset directories is either a vendored library
	// with a VENDOR.md row or one of the project's own files.
	own := map[string]bool{
		"js/public-dashboard.js": true,
		"js/README.md":           true,
		"js/VENDOR.md":           true,
		"css/admin-fonts.css":    true,
	}
	for _, dir := range []string{"js", "css"} {
		entries, err := os.ReadDir(filepath.Join("../../cmd/api/static", dir))
		if err != nil {
			t.Fatalf("read cmd/api/static/%s: %v", dir, err)
		}
		for _, e := range entries {
			rel := dir + "/" + e.Name()
			if own[rel] {
				continue
			}
			if !strings.Contains(v, "| `"+rel+"` |") {
				t.Errorf("cmd/api/static/%s has no VENDOR.md row (AUDIT-160): record its library, version and upstream, or list it as the project's own file in this test.", rel)
			}
		}
	}
}
