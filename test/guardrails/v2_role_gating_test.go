package guardrails

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The V2 console's role gating.
//
// The server refuses a request the session's role may not make
// (`middleware.RequireRole` in cmd/api/main.go: viewer = read-only,
// operator = day-to-day changes, admin = settings, users, credentials and
// the routes in adminOnlyRoutes). The classic console hid every control a
// role could not use with one `[data-min-role]` rule; the V2 console gated
// controls page by page, so a viewer met live buttons that only earned a
// 403.
//
// Two things keep that from coming back:
//
//   - the console's copy of the server's route maps (ui-v2/src/lib/
//     route-roles.ts, which `useRouteGate` reads) must list exactly the
//     routes main.go lists, so a control asks for the role the server will
//     check;
//   - every V2 file that sends a mutation the operator or admin role is
//     needed for must gate a control on the role — or be a page that the
//     router itself refuses to a lesser role (`<RoleRoute>` in App.tsx).

const (
	roleMainGo     = "../../cmd/api/main.go"
	roleRouteRoles = "../../ui-v2/src/lib/route-roles.ts"
	roleAppTsx     = "../../ui-v2/src/App.tsx"
)

var reRoleRouteLiteral = regexp.MustCompile(`"(/admin/api/[^"]*)"\s*:\s*true`)

// serverRoleMaps reads the self-service and admin-only route maps that
// main.go hands RequireRole.
func serverRoleMaps(t *testing.T) (self, admin []string) {
	t.Helper()
	data, err := os.ReadFile(roleMainGo)
	if err != nil {
		t.Fatalf("read %s: %v", roleMainGo, err)
	}
	src := string(data)
	start := strings.Index(src, "admin.Use(middleware.RequireRole(")
	if start < 0 {
		t.Fatal("main.go no longer calls middleware.RequireRole — update this guardrail")
	}
	end := strings.Index(src[start:], "\n\t))\n")
	if end < 0 {
		t.Fatal("could not find the end of the RequireRole call in main.go")
	}
	block := src[start : start+end]
	split := strings.Index(block, "adminOnlyRoutes")
	if split < 0 {
		t.Fatal("the RequireRole call no longer names adminOnlyRoutes — update this guardrail")
	}
	for _, m := range reRoleRouteLiteral.FindAllStringSubmatch(block[:split], -1) {
		self = append(self, m[1])
	}
	for _, m := range reRoleRouteLiteral.FindAllStringSubmatch(block[split:], -1) {
		admin = append(admin, m[1])
	}
	if len(self) == 0 || len(admin) == 0 {
		t.Fatalf("read %d self-service and %d admin-only routes from main.go — the parse is broken", len(self), len(admin))
	}
	return self, admin
}

// consoleRouteList reads one exported array of ui-v2/src/lib/route-roles.ts.
func consoleRouteList(t *testing.T, src, name string) []string {
	t.Helper()
	start := strings.Index(src, "export const "+name)
	if start < 0 {
		t.Fatalf("%s no longer exports %s", roleRouteRoles, name)
	}
	end := strings.Index(src[start:], "];")
	if end < 0 {
		t.Fatalf("%s: the %s array is not closed", roleRouteRoles, name)
	}
	var out []string
	for _, m := range regexp.MustCompile(`'(/admin/api/[^']*)'`).FindAllStringSubmatch(src[start:start+end], -1) {
		out = append(out, m[1])
	}
	return out
}

func diffRoutes(want, got []string) (missing, extra []string) {
	in := func(list []string) map[string]bool {
		m := map[string]bool{}
		for _, v := range list {
			m[v] = true
		}
		return m
	}
	w, g := in(want), in(got)
	for v := range w {
		if !g[v] {
			missing = append(missing, v)
		}
	}
	for v := range g {
		if !w[v] {
			extra = append(extra, v)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

// TestV2TheRouteRolesMirrorTheServer pins the console's copy of the
// RequireRole maps to main.go.
func TestV2TheRouteRolesMirrorTheServer(t *testing.T) {
	self, admin := serverRoleMaps(t)
	data, err := os.ReadFile(roleRouteRoles)
	if err != nil {
		t.Fatalf("read %s: %v", roleRouteRoles, err)
	}
	src := string(data)
	for _, list := range []struct {
		name   string
		server []string
	}{
		{"SELF_SERVICE_ROUTES", self},
		{"ADMIN_ONLY_ROUTES", admin},
	} {
		missing, extra := diffRoutes(list.server, consoleRouteList(t, src, list.name))
		for _, r := range missing {
			t.Errorf("%s: main.go lists %s but the console's %s does not — a control for it would ask for the wrong role", roleRouteRoles, r, list.name)
		}
		for _, r := range extra {
			t.Errorf("%s: %s lists %s, which main.go does not — the console would refuse a control the server allows", roleRouteRoles, list.name, r)
		}
	}
}

// serverRequiredRole is RequireRole's decision for a path the console
// sends (a template literal's `${…}` read as one path segment).
func serverRequiredRole(method, path string, self, admin []string) string {
	segs := func(p string) []string {
		p = strings.SplitN(p, "?", 2)[0]
		return strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	}
	match := func(template string) bool {
		want, got := segs(template), segs(path)
		if len(want) != len(got) {
			return false
		}
		for i := range want {
			if want[i] != got[i] && !strings.HasPrefix(want[i], ":") && !strings.Contains(got[i], "${") {
				return false
			}
		}
		return true
	}
	for _, r := range self {
		if match(r) {
			return "viewer"
		}
	}
	for _, r := range admin {
		if match(r) {
			return "admin"
		}
	}
	if method == "GET" || method == "HEAD" {
		return "viewer"
	}
	return "operator"
}

var (
	reV2Mutation = regexp.MustCompile("apiFetch(?:<[^(]*?>)?\\(\\s*[`'\"]([^`'\"\\n]*)[`'\"]\\s*,\\s*\\{[^}]{0,400}?method:\\s*'(POST|PUT|PATCH|DELETE)'")
	// A control gated on the session's role: the shared helpers, or a
	// gate the parent hands down as a prop and the control is disabled by.
	reV2RoleGateCall = regexp.MustCompile(`\b(useRouteGate|routeGate|useRoleGate|roleGate|useAlertRoles|hasMinRole)\(`)
	reV2RoleGateProp = regexp.MustCompile(`disabled=\{[^}]*!\s*(canOperate|canEdit|canCancel|canIssueKey|isAdmin|canAct|canEditPolicies)\b`)
	reV2RoleRoute    = regexp.MustCompile(`<RoleRoute minRole="(viewer|operator|admin)">\s*<(\w+) />`)
)

var roleRank = map[string]int{"viewer": 1, "operator": 2, "admin": 3}

// TestV2EveryWriteControlIsRoleGated pins that a mutation the role may not
// make is never left behind a live control.
func TestV2EveryWriteControlIsRoleGated(t *testing.T) {
	self, admin := serverRoleMaps(t)

	app, err := os.ReadFile(roleAppTsx)
	if err != nil {
		t.Fatalf("read %s: %v", roleAppTsx, err)
	}
	// pages/<Name>.tsx → the role the router demands before rendering it.
	routeGated := map[string]string{}
	for _, m := range reV2RoleRoute.FindAllStringSubmatch(string(app), -1) {
		routeGated[filepath.Join("pages", m[2]+".tsx")] = m[1]
	}

	checked := 0
	for _, rel := range v2SourceFiles(t) {
		if strings.Contains(rel, ".test.") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(v2Src, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		src := stripComments(string(data))
		need := ""
		var example string
		for _, m := range reV2Mutation.FindAllStringSubmatch(src, -1) {
			role := serverRequiredRole(m[2], m[1], self, admin)
			if roleRank[role] > roleRank[need] {
				need, example = role, m[2]+" "+m[1]
			}
		}
		if roleRank[need] < roleRank["operator"] {
			continue
		}
		checked++
		if reV2RoleGateCall.MatchString(src) || reV2RoleGateProp.MatchString(src) {
			continue
		}
		if gate, ok := routeGated[rel]; ok && roleRank[gate] >= roleRank[need] {
			continue
		}
		t.Errorf("ui-v2/src/%s sends %s (the %s role) but gates no control on the role — use useRouteGate (lib/role-gate.ts) so a lesser role sees the control disabled with the role named instead of a 403", rel, example, need)
	}
	if checked == 0 {
		t.Fatal("no V2 file sends a role-gated mutation — the guardrail is not reading the sources")
	}
}
