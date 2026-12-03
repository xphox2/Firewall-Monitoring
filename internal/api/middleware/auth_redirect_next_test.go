package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"firewall-mon/internal/auth"
	"firewall-mon/internal/config"

	"github.com/gin-gonic/gin"
)

// authRedirectRouter is a router whose /admin group rejects every request
// without a session, as production's does.
func authRedirectRouter(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	cfg.Server.JWTSecretKey = "test-secret-key-that-is-long-enough-32b"
	am := auth.NewAuthManager(cfg, &pendingFakeAuthDB{version: 1})

	r := gin.New()
	admin := r.Group("/admin")
	admin.Use(AdminAuth(am, nil))
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	admin.GET("", ok)
	admin.GET("/devices", ok)
	admin.GET("/v2", ok)
	admin.GET("/v2/*path", ok)
	admin.POST("/v2/*path", ok)
	admin.GET("/api/devices", ok)
	return r
}

// TestAuthFailure_KeepsTheConsolePageAsNext: a signed-out GET of a console
// page is sent to the sign-in page with that page (query included, as ONE
// encoded parameter) in `next`; any other page gets the bare sign-in URL, and
// an API request keeps its 401 JSON.
func TestAuthFailure_KeepsTheConsolePageAsNext(t *testing.T) {
	r := authRedirectRouter(t)

	cases := []struct {
		name, method, target string
		wantNext             string // "" = a bare /admin/login
	}{
		{"console root", http.MethodGet, "/admin/v2", "/admin/v2"},
		{"console page", http.MethodGet, "/admin/v2/devices/7", "/admin/v2/devices/7"},
		{"query round-trips", http.MethodGet, "/admin/v2/x?a=1&b=2", "/admin/v2/x?a=1&b=2"},
		{"encoded query round-trips", http.MethodGet, "/admin/v2/alerts?alert=5&q=a%26b", "/admin/v2/alerts?alert=5&q=a%26b"},
		// Not console pages, so not kept. (In production the legacy page URLs
		// are redirected to /admin/v2 before this check runs; see
		// cmd/api/console_routes.go. Any other page in the group still lands
		// here.)
		{"non-console page dropped", http.MethodGet, "/admin/devices", ""},
		{"non-console root dropped", http.MethodGet, "/admin", ""},
		{"lookalike prefix dropped", http.MethodGet, "/admin/v2evil", ""},
		{"dot segments out of the console dropped", http.MethodGet, "/admin/v2/../login", ""},
		{"non-GET dropped", http.MethodPost, "/admin/v2/devices", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))
			if rec.Code != http.StatusFound {
				// A path the router does not know (the lookalike) is a 404
				// before auth runs; nothing to redirect then.
				if tc.wantNext == "" && rec.Code == http.StatusNotFound {
					return
				}
				t.Fatalf("status = %d, want 302", rec.Code)
			}
			loc := rec.Header().Get("Location")
			u, err := url.Parse(loc)
			if err != nil {
				t.Fatalf("Location %q: %v", loc, err)
			}
			if u.Path != "/admin/login" {
				t.Fatalf("Location path = %q, want /admin/login", u.Path)
			}
			got := u.Query()
			if tc.wantNext == "" {
				if loc != "/admin/login" {
					t.Fatalf("Location = %q, want a bare /admin/login", loc)
				}
				return
			}
			if len(got) != 1 || len(got["next"]) != 1 {
				t.Fatalf("Location %q: want exactly one next parameter, got %v", loc, got)
			}
			if got.Get("next") != tc.wantNext {
				t.Fatalf("next = %q, want %q", got.Get("next"), tc.wantNext)
			}
		})
	}
}

func TestAuthFailure_APIStillAnswers401JSON(t *testing.T) {
	r := authRedirectRouter(t)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/devices?next=/admin/v2", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("an API request must not be redirected, got Location %q", loc)
	}
	if body := rec.Body.String(); body != `{"error":"Authentication required"}` {
		t.Fatalf("body = %q", body)
	}
}

// TestLoginRedirectTarget_PathChecks covers the paths the router above cannot
// reach (it 404s them before auth runs), straight against the helper.
func TestLoginRedirectTarget_PathChecks(t *testing.T) {
	for target, want := range map[string]string{
		"/admin/v2evil":          "/admin/login",
		"/admin/v2evil/x":        "/admin/login",
		"/admin/v2/../login":     "/admin/login",
		"/admin/v2/%2e%2e/x":     "/admin/login",
		"/admin/v2/a/./b":        "/admin/login?next=%2Fadmin%2Fv2%2Fa%2F.%2Fb", // still a console page once cleaned
		"/admin/v2/alerts?x=%2F": "/admin/login?next=%2Fadmin%2Fv2%2Falerts%3Fx%3D%252F",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if got := loginRedirectTarget(req); got != want {
			t.Errorf("loginRedirectTarget(%q) = %q, want %q", target, got, want)
		}
	}
}
