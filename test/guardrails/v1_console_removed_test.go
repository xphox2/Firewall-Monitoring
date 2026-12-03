package guardrails

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// v0.11.483 deleted the first admin console: its three page templates, the
// separate sign-in page, its JavaScript and CSS, the vendored uPlot and
// Cytoscape stack it loaded, and the root Tailwind build (package.json,
// styles.css -> tailwind.css) that only those pages used. The console is the
// React app in ui-v2/ now, which has its own Tailwind and its own npm copies of
// uPlot and Cytoscape.
//
// These tests keep the deletion from being undone piecemeal — a template
// rendered again, a script tag restored, a build step brought back — which
// would reintroduce code nobody tests or ships deliberately. Same shape as
// TestNetworkRoute_Removed_AUDIT229.

// removedConsoleFiles are the deleted files, by name. A tracked file outside
// the excluded trees that names one of them points at something gone.
var removedConsoleFiles = []string{
	// Page templates.
	"admin.html", "device-detail.html", "connection-detail.html", "login.html",
	// Scripts.
	"admin-alerting.js", "admin-archive-settings.js", "admin-archive-status.js",
	"admin-bw-chart.js", "admin-common.js", "admin-connection-detail.js",
	"admin-controls.js", "admin-dashboard-modules.js", "admin-device-detail-charts.js",
	"admin-device-detail.js", "admin-event-profiles.js", "admin-event-rules.js",
	"admin-events.js", "admin-flows.js", "admin-ipsec.js", "admin-irc.js",
	"admin-login.js", "admin-main.js", "admin-noc.js", "admin-probes.js",
	"admin-profile.js", "admin-reports.js", "admin-settings.js", "admin-sites.js",
	"admin-threatintel.js", "admin-users.js", "diagram-cytoscape.js",
	"diagram-panels.js", "enums.js", "fwmon-passkey.js",
	// The vendored libraries only those pages loaded.
	"uPlot.iife.min.js", "uPlot.min.css", "cytoscape.min.js", "cytoscape-fcose.js",
	"cose-base.js", "layout-base.js",
	// Stylesheets, including the old Tailwind build's input and output.
	"admin-config-diff.css", "admin-design-system.css", "admin-device-detail.css",
	"admin-flows.css", "admin-ipsec.css", "admin-profile.css", "admin-settings.css",
	"admin-shared.css", "admin-tw-bridge.css", "styles.css", "tailwind.css",
}

// removedBuildSteps are the commands of the deleted root Tailwind build.
var removedBuildSteps = []string{"npm run tailwind", "tailwind-check", "tailwind-freshness"}

// removedConsoleScanExcluded are the trees and files that may name the
// removed files: the console's own source and bundle (it uses Tailwind on
// purpose, and its tests name the old page URLs it still accepts), the
// changelog (history), and this test.
func removedConsoleScanExcluded(path string) bool {
	return strings.HasPrefix(path, "ui-v2/") ||
		strings.HasPrefix(path, "cmd/api/static/v2/") ||
		path == "CHANGELOG.md" ||
		path == "test/guardrails/v1_console_removed_test.go"
}

// TestV1Console_FilesStayDeleted: the asset directories hold only the files
// that survive, and the root npm project is gone. A new file in one of these
// directories needs a deliberate entry here.
func TestV1Console_FilesStayDeleted(t *testing.T) {
	survivors := map[string][]string{
		"web/admin":          {"README.md", "admin-v2.html"},
		"web/public":         {"index.html"},
		"cmd/api/static/js":  {"README.md", "VENDOR.md", "chart.umd.min.js", "chartjs-plugin-zoom.min.js", "gridstack-all.min.js", "public-dashboard.js"},
		"cmd/api/static/css": {"admin-fonts.css", "gridstack.min.css"},
	}
	for dir, want := range survivors {
		// Tracked files only: an untracked .DS_Store or scratch file in a
		// working copy is not a restored console file.
		got := trackedFilesIn(t, dir)
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s holds %v, want exactly %v — the first console's files stay deleted (v0.11.483)", dir, got, want)
		}
	}
	rootFiles := map[string]bool{}
	for _, f := range trackedFilesIn(t, ".") {
		rootFiles[f] = true
	}
	for _, gone := range []string{"package.json", "package-lock.json", ".nvmrc"} {
		if rootFiles[gone] {
			t.Errorf("%s is back at the repository root: the root npm project only built the deleted console's Tailwind CSS (Node is pinned in ui-v2/.nvmrc)", gone)
		}
	}
}

// TestV1Console_NothingNamesTheRemovedFiles: no tracked file outside the
// excluded trees loads, renders, builds or documents a removed file.
func TestV1Console_NothingNamesTheRemovedFiles(t *testing.T) {
	root, files := hygieneRepoFiles(t)
	needles := append(append([]string{}, removedConsoleFiles...), removedBuildSteps...)
	scanned := 0
	for _, f := range files {
		if removedConsoleScanExcluded(f) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		scanned++
		body := string(data)
		for _, n := range needles {
			if containsName(body, n) {
				t.Errorf("%s names %q, which v0.11.483 removed with the first console — point it at the current console (ui-v2/) or drop it", f, n)
			}
		}
	}
	if scanned < 500 {
		t.Fatalf("scanned only %d files — the tracked-file listing broke", scanned)
	}
}

// containsName reports whether name occurs in body as a whole file name: not
// as the tail of a longer one (`admin.html` inside `admin-v2.html` is fine
// because the needle cannot match there, but `styles.css` must not match
// `print-styles.css`).
func containsName(body, name string) bool {
	for i := 0; ; {
		j := strings.Index(body[i:], name)
		if j < 0 {
			return false
		}
		at := i + j
		if at == 0 || !isNameChar(body[at-1]) {
			return true
		}
		i = at + 1
	}
}

func isNameChar(b byte) bool {
	return b == '-' || b == '_' || b == '.' ||
		(b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// TestV1Console_NoRemovedPageRenders: no Go code renders a removed template.
// The scan above would catch the name too; this one names the failure.
func TestV1Console_NoRemovedPageRenders(t *testing.T) {
	render := regexp.MustCompile(`RenderHTML\([^)]*"(admin|device-detail|connection-detail|login)\.html"`)
	root, files := hygieneRepoFiles(t)
	for _, f := range files {
		if !strings.HasSuffix(f, ".go") || removedConsoleScanExcluded(f) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if m := render.Find(data); m != nil {
			t.Errorf("%s renders a removed console page: %s", f, m)
		}
	}
}

// trackedFilesIn lists the git-tracked files directly inside dir (relative
// to the repository root), not those in its subdirectories.
func trackedFilesIn(t *testing.T, dir string) []string {
	t.Helper()
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("not inside a git work tree: %v", err)
	}
	cmd := exec.Command("git", "ls-files", "--full-name", "-z", "--", dir)
	cmd.Dir = strings.TrimSpace(string(top))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files %s: %v", dir, err)
	}
	prefix := strings.TrimSuffix(dir, "/") + "/"
	if dir == "." {
		prefix = ""
	}
	var names []string
	for _, f := range strings.Split(string(out), "\x00") {
		rest := strings.TrimPrefix(f, prefix)
		if f == "" || rest == f && prefix != "" || strings.Contains(rest, "/") {
			continue
		}
		names = append(names, rest)
	}
	return names
}
