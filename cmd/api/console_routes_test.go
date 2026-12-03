package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"firewall-mon/internal/api/middleware"
	"firewall-mon/internal/auth"
	"firewall-mon/internal/config"

	"github.com/gin-gonic/gin"
)

// fakeAuthDB is the account store the session check reads: every account is
// on token version 1, the version the test session is minted with.
type fakeAuthDB struct{}

func (fakeAuthDB) GetAdminByUsername(string) (*auth.AdminAuth, error) { return nil, nil }
func (fakeAuthDB) UpdateAdminPassword(uint, string) error             { return nil }
func (fakeAuthDB) GetAdminTokenVersion(uint) (uint, error)            { return 1, nil }
func (fakeAuthDB) IncrementAdminTokenVersion(uint) error              { return nil }

// consoleRouter wires the page routes the way setupRoutes does: global
// security headers, the real templates, the sign-in page and the legacy
// redirects on the router, and the console shell inside an /admin group that
// requires a session. It returns a valid session cookie value too.
func consoleRouter(t *testing.T) (*gin.Engine, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	cfg.Server.JWTSecretKey = "test-secret-key-that-is-long-enough-32b"
	am := auth.NewAuthManager(cfg, fakeAuthDB{})
	session, err := am.GenerateToken("admin", 1, 1, auth.RoleViewer)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}

	r := gin.New()
	r.Use(middleware.SecureHeaders())
	r.LoadHTMLGlob("../../web/**/*.html")
	registerLoginPage(r)
	registerLegacyRedirects(r)
	admin := r.Group("/admin")
	admin.Use(middleware.AdminAuth(am, nil))
	registerConsoleShell(admin)
	admin.GET("/api/devices", func(c *gin.Context) { c.Status(http.StatusOK) })
	return r, session
}

// hop is one response in a redirect chain.
type hop struct {
	target   string
	code     int
	location string
	body     string
}

// follow requests target and follows same-origin redirects (as a browser
// would, cookie included when given) until a non-redirect answer.
func follow(t *testing.T, r *gin.Engine, target, session string) []hop {
	t.Helper()
	var chain []hop
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if session != "" {
			req.AddCookie(&http.Cookie{Name: "auth_token", Value: session})
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		h := hop{target: target, code: rec.Code, location: rec.Header().Get("Location"), body: rec.Body.String()}
		chain = append(chain, h)
		if rec.Code != http.StatusFound && rec.Code != http.StatusMovedPermanently {
			return chain
		}
		next, err := url.Parse(h.location)
		if err != nil || next.Host != "" || !strings.HasPrefix(h.location, "/") {
			t.Fatalf("%s: redirect to %q leaves the site", target, h.location)
		}
		target = h.location
	}
	t.Fatalf("redirect loop from %s: %+v", chain[0].target, chain)
	return nil
}

// legacyPages are the 25 page URLs of the first console, with the concrete
// path a request uses for each (the two detail pages need an id).
var legacyPages = []string{
	"/admin",
	"/admin/dashboard",
	"/admin/devices",
	"/admin/devices/7",
	"/admin/settings",
	"/admin/profile",
	"/admin/reports",
	"/admin/audit",
	"/admin/connections",
	"/admin/connections/12",
	"/admin/probes",
	"/admin/sites",
	"/admin/syslog",
	"/admin/events",
	"/admin/flows",
	"/admin/noc",
	"/admin/alerts",
	"/admin/threat-intel",
	"/admin/alerting",
	"/admin/ipsec",
	"/admin/alert-policies",
	"/admin/event-rules",
	"/admin/maintenance",
	"/admin/traps",
	"/admin/irc",
}

// TestLegacyConsolePages_ListMatchesTheRoutes: the table the tests walk names
// exactly the registered routes — the same 25 paths, with each concrete id
// standing for its `:id` segment — so a route added to one list and not the
// other fails here instead of going untested.
func TestLegacyConsolePages_ListMatchesTheRoutes(t *testing.T) {
	registered := map[string]bool{}
	for _, p := range legacyConsolePages {
		registered["/admin"+p] = true
	}
	idSegment := regexp.MustCompile(`/[0-9]+$`)
	tested := map[string]bool{}
	for _, p := range legacyPages {
		tested[idSegment.ReplaceAllString(p, "/:id")] = true
	}
	if len(registered) != 25 || len(legacyConsolePages) != 25 {
		t.Errorf("legacyConsolePages registers %d distinct paths (%d entries), want 25", len(registered), len(legacyConsolePages))
	}
	for p := range registered {
		if !tested[p] {
			t.Errorf("%s is registered as a redirect but the tests never request it", p)
		}
	}
	for p := range tested {
		if !registered[p] {
			t.Errorf("%s is tested but not registered as a redirect", p)
		}
	}
}

// TestLegacyConsolePages_RedirectToTheConsole: every old page URL answers a
// 302 to the same path under /admin/v2 with the query kept as sent, with or
// without a session (the redirect itself checks none). Signed in, the chain
// ends on the console shell; signed out, on the sign-in page carrying the
// /admin/v2 page as `next`, so sign-in returns to the page the bookmark named.
func TestLegacyConsolePages_RedirectToTheConsole(t *testing.T) {
	r, session := consoleRouter(t)

	for _, page := range legacyPages {
		for _, query := range []string{"", "?tab=config&q=a%26b"} {
			target := page + query
			want := "/admin/v2" + strings.TrimPrefix(page, "/admin") + query

			t.Run(target+" signed in", func(t *testing.T) {
				chain := follow(t, r, target, session)
				if len(chain) != 2 {
					t.Fatalf("chain = %+v, want one redirect then the page", chain)
				}
				if chain[0].code != http.StatusFound || chain[0].location != want {
					t.Fatalf("first hop = %d %q, want 302 %q", chain[0].code, chain[0].location, want)
				}
				if chain[1].target != want || chain[1].code != http.StatusOK || !strings.Contains(chain[1].body, `id="v2-root"`) {
					t.Fatalf("console page = %d at %q, want 200 with the console shell at %q", chain[1].code, chain[1].target, want)
				}
			})

			t.Run(target+" signed out", func(t *testing.T) {
				chain := follow(t, r, target, "")
				if len(chain) != 3 {
					t.Fatalf("chain = %+v, want console redirect, sign-in redirect, sign-in page", chain)
				}
				if chain[0].code != http.StatusFound || chain[0].location != want {
					t.Fatalf("first hop = %d %q, want 302 %q (no session check before it)", chain[0].code, chain[0].location, want)
				}
				wantLogin := "/admin/login?" + url.Values{"next": {want}}.Encode()
				if chain[1].code != http.StatusFound || chain[1].location != wantLogin {
					t.Fatalf("second hop = %d %q, want 302 %q", chain[1].code, chain[1].location, wantLogin)
				}
				if chain[2].code != http.StatusOK || !strings.Contains(chain[2].body, `id="v2-root"`) {
					t.Fatalf("sign-in page = %d, want 200 with the console shell", chain[2].code)
				}
			})
		}
	}
}

// TestLegacyConsolePages_RedirectDetails covers what the table does not: the
// global middleware still runs on a redirect, an id that needed encoding stays
// encoded, and only GET is redirected.
func TestLegacyConsolePages_RedirectDetails(t *testing.T) {
	r, _ := consoleRouter(t)

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/devices/7", nil))
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("redirect X-Content-Type-Options = %q: the global security headers must still apply", got)
	}

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/devices/fw%20a", nil))
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || loc != "/admin/v2/devices/fw%20a" {
		t.Errorf("encoded id: %d %q, want 302 /admin/v2/devices/fw%%20a", rec.Code, loc)
	}

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/devices", nil))
	if rec.Code == http.StatusFound {
		t.Errorf("POST /admin/devices was redirected (Location %q); only page loads move", rec.Header().Get("Location"))
	}
}

// TestLegacyConsolePages_TrailingSlash: `/admin/` is not a route; gin's
// trailing-slash redirect sends it to `/admin` (301), which then moves to the
// console like every other old page.
func TestLegacyConsolePages_TrailingSlash(t *testing.T) {
	r, session := consoleRouter(t)
	chain := follow(t, r, "/admin/", session)
	if len(chain) != 3 {
		t.Fatalf("chain = %+v, want trailing-slash redirect, console redirect, console", chain)
	}
	if chain[0].code != http.StatusMovedPermanently || chain[0].location != "/admin" {
		t.Errorf("first hop = %d %q, want 301 /admin", chain[0].code, chain[0].location)
	}
	if chain[1].code != http.StatusFound || chain[1].location != "/admin/v2" {
		t.Errorf("second hop = %d %q, want 302 /admin/v2", chain[1].code, chain[1].location)
	}
	if chain[2].target != "/admin/v2" || chain[2].code != http.StatusOK || !strings.Contains(chain[2].body, `id="v2-root"`) {
		t.Errorf("last hop = %d at %q, want the console shell at /admin/v2", chain[2].code, chain[2].target)
	}
}

// TestLegacyConsolePages_HostileIDsStayInTheConsole: the id segment is copied
// into the Location, so an id a browser would treat as a path step must not
// walk the redirect out of /admin/v2. A browser resolves an encoded dot
// segment (%2E%2E) as ".." (WHATWG URL), and some treat a backslash as a
// slash; either way the target must still be a console page.
func TestLegacyConsolePages_HostileIDsStayInTheConsole(t *testing.T) {
	r, _ := consoleRouter(t)
	for _, tc := range []struct {
		target string
		// An encoded slash never matches the one-segment :id route, so gin
		// answers 404 and there is no Location to check.
		redirected bool
	}{
		{"/admin/devices/%2E%2E", true},
		{"/admin/devices/%2e%2e", true},
		{"/admin/connections/%2E%2E", true},
		{"/admin/devices/%5C", true},
		{"/admin/devices/%5C%5Cexample.com", true},
		{"/admin/devices/%2F%2Fexample.com", false},
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.target, nil))
		loc := rec.Header().Get("Location")
		if !tc.redirected {
			if loc != "" {
				t.Errorf("%s: redirected to %q, want no redirect", tc.target, loc)
			}
			continue
		}
		if rec.Code != http.StatusFound || !strings.HasPrefix(loc, "/admin/v2/") {
			t.Errorf("%s: %d %q, want a 302 under /admin/v2/", tc.target, rec.Code, loc)
			continue
		}
		if got := browserResolvedPath(t, loc); got != "/admin/v2" && !strings.HasPrefix(got, "/admin/v2/") {
			t.Errorf("%s: Location %q resolves to %q in a browser, outside the console", tc.target, loc, got)
		}
	}
}

// browserResolvedPath resolves a same-origin Location the way a browser does
// before requesting it: an encoded dot segment counts as a dot segment, and a
// backslash (raw or encoded) as a path separator.
func browserResolvedPath(t *testing.T, loc string) string {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("Location %q does not parse: %v", loc, err)
	}
	if u.Host != "" || u.Scheme != "" {
		t.Fatalf("Location %q leaves the site", loc)
	}
	p := u.EscapedPath()
	p = strings.NewReplacer(`\`, "/", "%5C", "/", "%5c", "/").Replace(p)
	var out []string
	for _, seg := range strings.Split(p, "/")[1:] {
		switch strings.ToLower(seg) {
		case "..", "%2e%2e", ".%2e", "%2e.":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		case ".", "%2e":
		default:
			out = append(out, seg)
		}
	}
	return "/" + strings.Join(out, "/")
}

// TestConsoleRoutes_StillServed: the console, the sign-in page and the admin
// API answer as before next to the redirects.
func TestConsoleRoutes_StillServed(t *testing.T) {
	r, session := consoleRouter(t)

	for _, target := range []string{"/admin/v2", "/admin/v2/devices/7", "/admin/v2/configuration/system?tab=audit"} {
		chain := follow(t, r, target, session)
		if len(chain) != 1 || chain[0].code != http.StatusOK || !strings.Contains(chain[0].body, `id="v2-root"`) {
			t.Errorf("%s signed in: %+v, want 200 with the console shell and no redirect", target, chain)
		}
	}

	chain := follow(t, r, "/admin/login", "")
	if len(chain) != 1 || chain[0].code != http.StatusOK || !strings.Contains(chain[0].body, `id="v2-root"`) {
		t.Errorf("/admin/login: %+v, want 200 with the console shell", chain)
	}

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/devices", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("signed-out /admin/api/devices = %d, want 401", rec.Code)
	}
}
