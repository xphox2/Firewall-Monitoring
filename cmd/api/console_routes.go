package main

import (
	"net/http"
	"strings"

	"firewall-mon/internal/api/middleware"

	"github.com/gin-gonic/gin"
)

// legacyConsolePages are the page URLs of the first admin console, relative
// to /admin ("" is /admin itself). Bookmarks, alert e-mails and IRC messages
// still carry them, so each one keeps answering: with a redirect to the same
// path under /admin/v2, where the console's legacy-URL alias table (ui-v2
// App.tsx) maps it onto the current page.
var legacyConsolePages = []string{
	"",
	"/dashboard",
	"/devices",
	"/devices/:id",
	"/settings",
	"/profile",
	"/reports",
	"/audit",
	"/connections",
	"/connections/:id",
	"/probes",
	"/sites",
	"/syslog",
	"/events",
	"/flows",
	"/noc",
	"/alerts",
	"/threat-intel",
	"/alerting",
	"/ipsec",
	"/alert-policies",
	"/event-rules",
	"/maintenance",
	"/traps",
	"/irc",
}

// registerLegacyRedirects answers every old console page URL (/admin/...) with
// a redirect to its /admin/v2 counterpart, query string kept, so bookmarks and
// links in old alert e-mails still land on the right page.
//
// The routes sit on the router, OUTSIDE the authenticated /admin group, so a
// signed-out visit is redirected first and only then meets the sign-in check
// on /admin/v2 - which is the one page family the sign-in page will carry
// back in `next` (loginRedirectTarget). Inside the group, an old bookmark
// would lose its page and land on the front page after sign-in.
//
// 302, not 301: the move is permanent, but a browser caches a 301 with no
// end, and a cached redirect cannot be taken back if a path is ever reused.
// The URL fragment (`#alert/<id>` in old alert e-mails) is never sent to the
// server; the browser carries it across the redirect and the console rewrites
// it on load.
func registerLegacyRedirects(router *gin.Engine) {
	for _, page := range legacyConsolePages {
		router.GET("/admin"+page, redirectToConsole)
	}
}

func redirectToConsole(c *gin.Context) {
	// The escaped path, so an id that needed encoding stays encoded. The
	// route matched, so it starts with /admin.
	target := "/admin/v2" + strings.TrimPrefix(c.Request.URL.EscapedPath(), "/admin")
	if q := c.Request.URL.RawQuery; q != "" {
		target += "?" + q
	}
	c.Redirect(http.StatusFound, target)
}

// registerLoginPage serves the sign-in page. It is outside the /admin group:
// a signed-out browser has to reach it.
func registerLoginPage(router *gin.Engine) {
	router.GET("/admin/login", func(c *gin.Context) {
		// M-4: issue the pre-auth CSRF token cookie before rendering the page.
		middleware.SetPreauthCSRFCookie(c)
		// The sign-in page is part of the V2 app: the same shell (and so the
		// same CSP nonce path), whose entry point sees /admin/login and loads
		// only the sign-in screen, not the console.
		middleware.RenderHTML(c, http.StatusOK, "admin-v2.html", nil)
	})
}

// registerConsoleShell serves the console's single HTML shell for every
// /admin/v2 page; the client-side router picks the page from the path.
func registerConsoleShell(admin *gin.RouterGroup) {
	shell := func(c *gin.Context) {
		middleware.RenderHTML(c, http.StatusOK, "admin-v2.html", nil)
	}
	admin.GET("/v2", shell)
	admin.GET("/v2/*path", shell)
}
