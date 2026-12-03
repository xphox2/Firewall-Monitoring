package middleware

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"firewall-mon/internal/auth"
	"firewall-mon/internal/config"
	"firewall-mon/internal/database"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// cspNonceKey is the gin.Context key under which SecureHeaders stores the
// per-request CSP nonce. Exported indirectly via GetCSPNonce / RenderHTML so
// the route handlers and tests don't need to know the literal string.
const cspNonceKey = "csp-nonce"

// maxRateLimiterEntries caps the per-IP table size. AUDIT-083: without a
// cap, an attacker spraying unique source IPs (trivially done from an EC2
// metadata-style address pool or via X-Forwarded-For spoofing when behind
// an untrusted proxy) grows the table to millions of entries and OOMs the
// process. 50,000 entries × ~150 bytes = 7.5 MiB, comfortable headroom for
// any reasonable fleet.
const maxRateLimiterEntries = 50000

// ipRateLimiter is a per-process, in-memory token bucket per client IP (L-5).
// Nothing is shared or persisted, which is deliberate — a database round-trip
// per request at dashboard-polling rates is the wrong tool — but it bounds what
// the limit means: a restart empties every bucket, an LRU eviction hands that
// IP a fresh full burst, and with ALLOW_MULTI_API=true each API instance
// enforces its own budget, so N instances admit up to N× the per-IP rate.
// The single-API advisory lock (AUDIT-040) is what keeps the default
// deployment at one bucket set; docs/OPERATIONS.md "Running a single API
// instance" carries the operator-facing version of this.
type ipRateLimiter struct {
	limiters   map[string]*rateLimiterEntry
	lru        *list.List // doubly-linked LRU: front = most recent, back = oldest
	mu         sync.Mutex
	rate       rate.Limit
	burst      int
	maxEntries int
	quit       chan struct{}
	stopOnce   sync.Once
}

type rateLimiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
	ip       string
	elem     *list.Element // pointer to this entry's node in rl.lru
}

func newIPRateLimiter(r rate.Limit, burst int) *ipRateLimiter {
	rl := &ipRateLimiter{
		limiters:   make(map[string]*rateLimiterEntry),
		lru:        list.New(),
		rate:       r,
		burst:      burst,
		maxEntries: maxRateLimiterEntries,
		quit:       make(chan struct{}),
	}
	go rl.cleanup()
	return rl
}

func (rl *ipRateLimiter) getLimiter(ip string) *rate.Limiter {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if entry, exists := rl.limiters[ip]; exists {
		entry.lastSeen = time.Now()
		rl.lru.MoveToFront(entry.elem)
		return entry.limiter
	}

	// AUDIT-083: cap the map. When full, evict the least-recently-used
	// entry (back of the LRU list) before adding the new one. Single-eviction
	// per insert keeps amortized O(1); the next call from the evicted IP
	// will simply get a fresh limiter (with full burst), which is the
	// "fail-open for an unknown IP" semantics this middleware already had.
	if len(rl.limiters) >= rl.maxEntries {
		if oldest := rl.lru.Back(); oldest != nil {
			oldEntry := oldest.Value.(*rateLimiterEntry)
			delete(rl.limiters, oldEntry.ip)
			rl.lru.Remove(oldest)
		}
	}

	limiter := rate.NewLimiter(rl.rate, rl.burst)
	entry := &rateLimiterEntry{
		limiter:  limiter,
		lastSeen: time.Now(),
		ip:       ip,
	}
	entry.elem = rl.lru.PushFront(entry)
	rl.limiters[ip] = entry
	return limiter
}

func (rl *ipRateLimiter) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			rl.mu.Lock()
			cutoff := time.Now().Add(-10 * time.Minute)
			// Walk from back (oldest). Stop on first entry newer than
			// cutoff — LRU order guarantees no older entries remain after it.
			for elem := rl.lru.Back(); elem != nil; {
				entry := elem.Value.(*rateLimiterEntry)
				if entry.lastSeen.After(cutoff) {
					break
				}
				prev := elem.Prev()
				delete(rl.limiters, entry.ip)
				rl.lru.Remove(elem)
				elem = prev
			}
			rl.mu.Unlock()
		case <-rl.quit:
			return
		}
	}
}

// Stop terminates the background cleanup goroutine. AUDIT-083: pre-fix this
// goroutine ran for the lifetime of the process with no shutdown hook. Now
// it respects quit so tests don't leak goroutines and production can release
// the limiter resources at graceful shutdown.
//
// Idempotent (D-36): a second Stop — e.g. a deferred Stop after an explicit
// one on a shutdown path — is a no-op, never a close-of-closed-channel panic.
func (rl *ipRateLimiter) Stop() {
	rl.stopOnce.Do(func() { close(rl.quit) })
}

func RateLimiter(cfg *config.Config) gin.HandlerFunc {
	limiter := newIPRateLimiter(rate.Limit(30), 60)

	return func(c *gin.Context) {
		ip := c.ClientIP()
		if !limiter.getLimiter(ip).Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "Rate limit exceeded",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}

func PublicRateLimiter() gin.HandlerFunc {
	limiter := newIPRateLimiter(rate.Limit(60), 120)

	return func(c *gin.Context) {
		ip := c.ClientIP()
		if !limiter.getLimiter(ip).Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "Rate limit exceeded",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}

func LoginRateLimiter() gin.HandlerFunc {
	limiter := newIPRateLimiter(rate.Limit(1), 5) // 1 req/s, burst of 5
	return func(c *gin.Context) {
		ip := c.ClientIP()
		if !limiter.getLimiter(ip).Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "Too many login attempts, please try again later",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}

func ProbeRateLimiter() gin.HandlerFunc {
	limiter := newIPRateLimiter(rate.Limit(30), 60) // 30 req/s, burst of 60
	return func(c *gin.Context) {
		ip := c.ClientIP()
		if !limiter.getLimiter(ip).Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "Rate limit exceeded",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}

// TokenAuthStore is the narrow token-resolution dependency of AdminAuth
// (P0-2); *database.Database satisfies it. Mirrors how auth.Database keeps the
// auth package decoupled from the concrete store. GetAdminByID resolves the
// token's creator so token auth tracks the account's CURRENT state (LC-15):
// a token must not outlive or outrank the user behind it.
type TokenAuthStore interface {
	LookupAPIToken(plaintext string) (*models.ApiToken, error)
	TouchAPITokenLastUsed(id uint, t time.Time) error
	GetAdminByID(id uint) (*models.Admin, error)
}

// apiTokenScopeRoles maps token scopes onto the RBAC ladder so RequireRole is
// the single enforcement path for sessions AND tokens. An unknown scope maps
// to "" (level 0) and is denied everything — fail closed.
var apiTokenScopeRoles = map[string]string{
	"read":  auth.RoleViewer,
	"write": auth.RoleOperator,
	"admin": auth.RoleAdmin,
}

// APITokenScopeRole resolves a token scope to its effective role ("" for
// unknown). Exported for the token-management handlers to validate scopes.
func APITokenScopeRole(scope string) string { return apiTokenScopeRoles[scope] }

// lastUsedTouches throttles api_tokens.last_used_at writes to at most one per
// token per minute — observability metadata must not write-amplify every
// programmatic API call.
var (
	lastUsedMu      sync.Mutex
	lastUsedTouches = map[uint]time.Time{}
)

func touchTokenLastUsed(tokens TokenAuthStore, id uint) {
	now := time.Now()
	lastUsedMu.Lock()
	if last, ok := lastUsedTouches[id]; ok && now.Sub(last) < time.Minute {
		lastUsedMu.Unlock()
		return
	}
	lastUsedTouches[id] = now
	lastUsedMu.Unlock()
	if err := tokens.TouchAPITokenLastUsed(id, now); err != nil {
		log.Printf("api token %d: failed to record last_used_at: %v", id, err)
	}
}

// AdminAuth authenticates /admin requests by EITHER a scoped API token
// (Authorization: Bearer fwm_…) or the session cookie (JWT). The bearer path
// only intercepts fwm_-prefixed values, so probe keys and any other bearer
// scheme are unaffected. Token failures fail CLOSED (same philosophy as the
// JWT token-version check): a DB error rejects rather than admits.
// auth_method on the context ("token"|"session") lets CSRF and the forced
// password-change gate skip token calls — CSRF defends cookies, and tokens
// have no password to rotate.
func AdminAuth(authManager *auth.AuthManager, tokens TokenAuthStore) gin.HandlerFunc {
	return func(c *gin.Context) {
		if ah := c.GetHeader("Authorization"); tokens != nil && strings.HasPrefix(ah, "Bearer "+database.APITokenPlaintextPrefix) {
			plaintext := strings.TrimPrefix(ah, "Bearer ")
			tok, err := tokens.LookupAPIToken(plaintext)
			if err != nil || tok == nil ||
				tok.RevokedAt != nil ||
				(tok.ExpiresAt != nil && time.Now().After(*tok.ExpiresAt)) {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid API token"})
				c.Abort()
				return
			}
			// LC-15: a token is only as alive — and as privileged — as the
			// account that minted it. Session revocation works via the
			// token-version bump; the bearer path must mirror it: reject when
			// the creator is gone or disabled (fail closed, incl. DB errors),
			// and cap the effective role at the creator's CURRENT role so a
			// demoted admin's old admin-scope token doesn't outrank them.
			creator, err := tokens.GetAdminByID(tok.CreatedByID)
			if err != nil || creator == nil || creator.Disabled {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid API token"})
				c.Abort()
				return
			}
			role := APITokenScopeRole(tok.Scope)
			if auth.RoleLevel(creator.Role) < auth.RoleLevel(role) {
				role = creator.Role
			}
			c.Set("username", "token:"+tok.Name)
			c.Set("user_id", tok.CreatedByID)
			c.Set("is_admin", role == auth.RoleAdmin)
			c.Set("role", role)
			c.Set("auth_method", "token")
			c.Set("token_id", tok.ID)
			touchTokenLastUsed(tokens, tok.ID)
			c.Next()
			return
		}

		token, err := c.Cookie("auth_token")
		if err != nil {
			handleAuthFailure(c)
			return
		}

		claims, err := authManager.ValidateToken(token)
		if err != nil {
			handleAuthFailure(c)
			return
		}
		// A pending 2FA token (Stage=totp) is NOT a session — it only grants
		// POST /api/auth/totp. Never let it into /admin (P0-3).
		if claims.Stage != "" {
			handleAuthFailure(c)
			return
		}
		// D5: a session whose role claim is empty/unknown is not a session —
		// reject it (forces a re-login) instead of granting any role.
		role := claims.EffectiveRole()
		if role == "" {
			handleAuthFailure(c)
			return
		}

		c.Set("username", claims.Username)
		c.Set("user_id", claims.UserID)
		// L-8: is_admin means the RBAC admin role, not "authenticated" — a
		// viewer/operator session must not read as admin to any consumer.
		c.Set("is_admin", role == auth.RoleAdmin)
		c.Set("role", role)
		c.Set("auth_method", "session")
		// The session's own token version and issue time (passkeys: a
		// registration only commits if the account's token_version still
		// equals the session's, and a notice ack covers only passkeys
		// created before the session began).
		c.Set("token_version", claims.TokenVersion)
		if claims.IssuedAt != nil {
			c.Set("session_issued_at", claims.IssuedAt.Time)
		}
		c.Next()
	}
}

// CheckAdminAuth checks if user is admin but doesn't require authentication.
// is_admin is true only for a valid full session holding the admin role;
// role carries the session's actual role for any other signed-in user.
func CheckAdminAuth(authManager *auth.AuthManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		token, err := c.Cookie("auth_token")
		if err != nil {
			c.Set("is_admin", false)
			c.Next()
			return
		}

		claims, err := authManager.ValidateToken(token)
		if err != nil || claims.Stage != "" || claims.EffectiveRole() == "" {
			// Invalid — or a pending 2FA token, which must not count as an
			// admin session anywhere (P0-3), or a session with no valid role
			// claim (D5).
			c.Set("is_admin", false)
			c.Next()
			return
		}

		role := claims.EffectiveRole()
		c.Set("username", claims.Username)
		c.Set("user_id", claims.UserID)
		c.Set("is_admin", role == auth.RoleAdmin) // L-8: the role, not mere login
		c.Set("role", role)
		c.Next()
	}
}

// RequireRole enforces the RBAC ladder on the /admin group (P0-1). It runs
// after AdminAuth (which stores the session's role in context) and mirrors the
// RequirePasswordChanged route-template style: method defaults plus explicit
// route maps, so the ~150 flat route registrations in main.go stay untouched.
//
// Rules, evaluated in order:
//  1. selfServiceRoutes — any authenticated role (password change, logout,
//     CSRF, session/self-info endpoints).
//  2. adminOnlyRoutes — matched on route template regardless of method
//     (settings incl. GET — it exposes credential metadata; user, token, and
//     probe-key management).
//  3. GET/HEAD (and SPA page loads) — viewer and above.
//  4. Any other mutation — operator and above.
//
// Fail-closed: a session with a missing/unknown role gets level 0 and is
// denied everything the maps don't explicitly allow.
func RequireRole(selfServiceRoutes, adminOnlyRoutes map[string]bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		route := c.FullPath()
		if selfServiceRoutes[route] {
			c.Next()
			return
		}
		roleVal, _ := c.Get("role")
		role, _ := roleVal.(string)

		required := auth.RoleOperator
		switch {
		case adminOnlyRoutes[route]:
			required = auth.RoleAdmin
		case c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead:
			required = auth.RoleViewer
		}

		if !auth.RoleAtLeast(role, required) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "Insufficient role for this action",
				"code":  "insufficient_role",
			})
			return
		}
		c.Next()
	}
}

func handleAuthFailure(c *gin.Context) {
	// API routes get 401 JSON; page routes get redirected
	if strings.HasPrefix(c.Request.URL.Path, "/admin/api/") {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
	} else {
		c.Redirect(http.StatusFound, loginRedirectTarget(c.Request))
	}
	c.Abort()
}

// loginRedirectTarget is where a signed-out page request is sent: the sign-in
// page, carrying the page it asked for as `next` so the sign-in lands back
// there instead of on the console's front page.
//
// Only a GET of a console page keeps it: replaying anything else
// after sign-in is not what the operator asked for. And only a path under
// /admin/v2 is kept, so this redirect can never point the sign-in page
// anywhere else; the sign-in page re-checks the value (it can also be typed
// into the address bar) before following it.
//
// The value is the request URI as sent, query included, and url.Values
// encodes it, so `/admin/v2/x?a=1&b=2` arrives as ONE `next` parameter.
func loginRedirectTarget(r *http.Request) string {
	const login = "/admin/login"
	if r.Method != http.MethodGet {
		return login
	}
	// Both the path as sent and its cleaned form must be a console page: a
	// `/admin/v2/../login` is sent with the console prefix but names a
	// different page.
	if !isConsolePath(r.URL.EscapedPath()) || !isConsolePath(path.Clean(r.URL.Path)) {
		return login
	}
	return login + "?" + url.Values{"next": {r.URL.RequestURI()}}.Encode()
}

func isConsolePath(p string) bool {
	return p == "/admin/v2" || strings.HasPrefix(p, "/admin/v2/")
}

// csrfNonceBytes is the size of the random part of a CSRF token.
const csrfNonceBytes = 16

// csrfMAC signs nonce for the session identified by authToken. The key is
// derived from the JWT secret with a fixed label so the CSRF MAC never shares
// a key with JWT signing (D-13).
func csrfMAC(authToken, nonce, secret string) []byte {
	kdf := hmac.New(sha256.New, []byte(secret))
	kdf.Write([]byte("fwmon-csrf-v1"))
	mac := hmac.New(sha256.New, kdf.Sum(nil))
	mac.Write([]byte(nonce))
	mac.Write([]byte{0})
	mac.Write([]byte(authToken))
	return mac.Sum(nil)
}

// GenerateCSRFToken mints a CSRF token for the session identified by
// authToken: "<random nonce>.<HMAC(nonce, session)>" — an HMAC-signed,
// session-bound token (D-13). Every call returns a different token, so a
// token seen once (a log line, a cached response) is not THE session's token,
// and there is still no server-side state: any token whose MAC verifies
// against the caller's own auth cookie is accepted. Fails only when the
// system CSPRNG does.
func GenerateCSRFToken(authToken, secret string) (string, error) {
	if authToken == "" {
		return "", fmt.Errorf("csrf token: empty session")
	}
	b := make([]byte, csrfNonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("csrf nonce: %w", err)
	}
	nonce := hex.EncodeToString(b)
	return nonce + "." + hex.EncodeToString(csrfMAC(authToken, nonce, secret)), nil
}

// ValidCSRFToken reports whether token was minted by GenerateCSRFToken for
// the session identified by authToken.
func ValidCSRFToken(token, authToken, secret string) bool {
	nonce, sig, ok := strings.Cut(token, ".")
	if !ok || len(nonce) != 2*csrfNonceBytes || authToken == "" {
		return false
	}
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		return false
	}
	return hmac.Equal(got, csrfMAC(authToken, nonce, secret))
}

// preauthCSRFCookieName is the cookie that carries the pre-auth CSRF token for
// the login flow (M-4). It is intentionally readable by JS (not HttpOnly) so
// the login page can echo it back as the X-CSRF-Token header.
const preauthCSRFCookieName = "preauth_csrf"

// SetPreauthCSRFCookie issues a fresh random pre-auth CSRF token cookie. Called
// when rendering the login page so the login POST can be validated against it
// (double-submit-cookie: a cross-site attacker can neither read the cookie nor
// set the custom header). If entropy is unavailable the cookie is set empty,
// which makes the login POST fail closed.
func SetPreauthCSRFCookie(c *gin.Context) {
	token := ""
	b := make([]byte, 32)
	if _, err := rand.Read(b); err == nil {
		token = hex.EncodeToString(b)
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     preauthCSRFCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: false, // the login page JS reads it to echo the header
		SameSite: http.SameSiteLaxMode,
	})
}

// LoginCSRFProtection guards the pre-session login endpoints (M-4). The login
// POST must echo the preauth_csrf cookie back as the X-CSRF-Token header; a
// cross-site form POST cannot set a custom header, so a forged login is
// rejected. API-token requests are irrelevant here (these routes are pre-session).
func LoginCSRFProtection() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodPost {
			c.Next()
			return
		}
		cookie, err := c.Cookie(preauthCSRFCookieName)
		header := c.GetHeader("X-CSRF-Token")
		if err != nil || cookie == "" || header == "" || !hmac.Equal([]byte(header), []byte(cookie)) {
			c.JSON(http.StatusForbidden, gin.H{"error": "CSRF token missing or invalid"})
			c.Abort()
			return
		}
		c.Next()
	}
}

func CSRFProtection(cfg *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		// API-token requests carry no cookies, so there is no ambient
		// authority for a cross-site request to ride — CSRF is a cookie-session
		// defense. auth_method is set by AdminAuth earlier in the chain.
		if c.GetString("auth_method") == "token" {
			c.Next()
			return
		}
		if c.Request.Method == "POST" || c.Request.Method == "PUT" || c.Request.Method == "DELETE" || c.Request.Method == "PATCH" {
			csrfToken := c.GetHeader("X-CSRF-Token")
			if csrfToken == "" {
				c.JSON(http.StatusForbidden, gin.H{"error": "CSRF token missing"})
				c.Abort()
				return
			}

			authToken, err := c.Cookie("auth_token")
			if err != nil || authToken == "" {
				c.JSON(http.StatusForbidden, gin.H{"error": "Not authenticated"})
				c.Abort()
				return
			}

			secret := ""
			if cfg != nil {
				secret = cfg.Server.JWTSecretKey
			}
			if secret == "" {
				c.JSON(http.StatusForbidden, gin.H{"error": "Server misconfiguration: JWT_SECRET_KEY not set"})
				c.Abort()
				return
			}

			if !ValidCSRFToken(csrfToken, authToken, secret) {
				log.Printf("[CSRF] Token mismatch: got_len=%d authToken_len=%d",
					len(csrfToken), len(authToken))
				c.JSON(http.StatusForbidden, gin.H{"error": "CSRF token invalid"})
				c.Abort()
				return
			}
		}
		c.Next()
	}
}

// BodySizeLimit rejects request bodies larger than maxBytes.
func BodySizeLimit(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
		}
		c.Next()
	}
}

// BodySizeLimitPerPath rejects request bodies larger than defaultBytes, except
// for request paths ending in one of the suffixes in overrides, which get their
// own (larger) limit. AUDIT T4: the config-revision endpoint legitimately
// receives multi-MB full-device configs; the flat global 5MB cap made its own
// 50MB guard unreachable and rejected large FortiGate backups with a misleading
// "Invalid JSON". Match is on URL.Path suffix, which is already normalized (the
// /api/v1 alias rewrite runs earlier in the chain).
func BodySizeLimitPerPath(defaultBytes int64, overrides map[string]int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		limit := defaultBytes
		for suffix, b := range overrides {
			if strings.HasSuffix(c.Request.URL.Path, suffix) {
				limit = b
				break
			}
		}
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		c.Next()
	}
}

// newCSPNonce returns a fresh base64-encoded 128-bit random nonce. AUDIT-022:
// emitted on every request so the CSP header can list 'nonce-<x>' in place of
// 'unsafe-inline'. 128 bits of entropy is the same strength Cloudflare/AWS use
// for per-request nonces — collision risk is negligible (birthday bound ≈ 2^64
// requests before a 50% chance of a repeat).
//
// base64 (not hex, not raw) keeps the header value short and the inline-attribute
// serialization compatible with Go's html/template attribute escaping.
func newCSPNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand should never fail on a healthy OS. If it does, the
		// process is in such a bad state that falling back to a fixed
		// nonce is the least of the operator's problems — and falling
		// back would silently weaken CSP. Log loudly and return an empty
		// string; the route will render with no nonce and the browser
		// will block the inline script (loud failure, not silent).
		log.Printf("[SECURITY] crypto/rand failed in CSP nonce generation: %v", err)
		return ""
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

// GetCSPNonce returns the per-request CSP nonce that SecureHeaders generated
// for this request, or "" if the middleware didn't run (e.g. the route was
// attached to a router that doesn't use SecureHeaders, or the request is
// being rendered by a code path that bypassed middleware). Exported for
// tests and for any handler that builds HTML by hand.
func GetCSPNonce(c *gin.Context) string {
	if v, ok := c.Get(cspNonceKey); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// HTMLRenderData is the wrapper that RenderHTML passes to gin.HTML. It carries
// the per-request CSP nonce alongside the caller's payload so templates can
// reference `{{ .Nonce }}` on inline `<script>` and `<style>` tags. The
// embedded `Data` is the user-supplied struct/map (kept under the field name
// `Data` so callers who want to opt in to nonce injection can do so
// explicitly: `RenderHTML(c, code, name, myStruct)`.
type HTMLRenderData struct {
	Data  interface{}
	Nonce string
}

func SecureHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		// X-XSS-Protection is deliberately NOT sent (L-3). Chrome and Edge
		// removed their XSS Auditor and Firefox never shipped one, so current
		// browsers ignore it; in an old engine that still honours it,
		// `1; mode=block` was itself an XS-Leak vector (selective blocking
		// lets an attacker probe page content). The strict script-src nonce
		// below is the real XSS defence.
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Header("Cache-Control", "no-store, no-cache, must-revalidate, private")
		c.Header("Pragma", "no-cache")
		// AUDIT-025: deny browser APIs we don't use; admin panel has no
		// reason to access camera, microphone, geolocation, USB, etc.
		c.Header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), payment=(), accelerometer=(), gyroscope=(), magnetometer=(), midi=(), sync-xhr=()")
		// HSTS only when the request really arrived over HTTPS — never on
		// plain HTTP, where it would pin browsers to a scheme the deployment
		// does not serve. In-process TLS keeps its historical directive.
		// Behind a TLS-terminating proxy (RequestOrigin: trusted peer +
		// X-Forwarded-Proto: https) the header is sent without
		// includeSubDomains or preload: the app sees only its own host and
		// cannot know that every subdomain of the operator's domain serves
		// HTTPS, and a preload listing is a long-lived, hard-to-reverse
		// commitment the operator must make deliberately (the bundled
		// nginx.conf is where to widen the policy).
		switch {
		case c.Request.TLS != nil:
			c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		case RequestOverHTTPS(c):
			c.Header("Strict-Transport-Security", "max-age=31536000")
		}
		// AUDIT-022: per-request nonce replaces 'unsafe-inline' in script-src
		// (the XSS-critical directive). The nonce is generated above, stored on
		// the gin context, and exposed to templates via RenderHTML — every
		// inline <script> tag in web/**/*.html must carry nonce="{{ .Nonce }}",
		// or the browser will refuse to execute it. style-src is NOT nonce-locked
		// (see AUDIT-022b below) because runtime libraries set inline styles.
		nonce := newCSPNonce()
		if nonce != "" {
			c.Set(cspNonceKey, nonce)
		}
		c.Header("Content-Security-Policy",
			"default-src 'self'; "+
				"script-src 'self' 'nonce-"+nonce+"'; "+
				// AUDIT-022b: style-src allows 'unsafe-inline'. The original
				// AUDIT-022 also nonce-locked style-src, but that BROKE the
				// public GridStack dashboard (and any inline-style rendering):
				// GridStack and Chart.js size their widgets/canvases by setting
				// inline `style=""` ATTRIBUTES at runtime, which can't carry a
				// nonce — so every cell collapsed to height 0 and charts fell
				// back to the 300x150 default ("tiny graphs"). Note a nonce on
				// style-src would have made 'unsafe-inline' be IGNORED, so the
				// nonce is dropped here. The XSS-critical directive is script-src,
				// which stays strict (nonce, no unsafe-inline) — inline <script>
				// is still refused. CSS injection (the only thing this re-opens)
				// can't execute JS.
				//
				// The accepted residual (L-2): an HTML-injection bug elsewhere
				// could add a <style> element or style="" attribute and so
				// restyle, hide or overlay page content (UI spoofing). CSS-based
				// data exfiltration (attribute selectors + url()) is contained
				// by img-src/font-src 'self' (+ data:), which refuse any
				// off-origin fetch. Tightening this means splitting it into
				// style-src-elem (nonce) + style-src-attr 'unsafe-inline' once
				// every runtime-injected <style> element carries the nonce.
				"style-src 'self' 'unsafe-inline'; "+
				"connect-src 'self'; "+
				"img-src 'self' data:; "+
				"font-src 'self'; "+
				"object-src 'none'; "+
				"base-uri 'self'; "+
				"form-action 'self'; "+
				"frame-ancestors 'none'")
		c.Next()
	}
}

// RenderHTML is the wrapper around c.HTML that injects the per-request CSP
// nonce (from SecureHeaders) into the template data. Use this from route
// handlers instead of c.HTML directly — the templates assume `{{ .Nonce }}` is
// available.
//
// `data` may be nil; the wrapper still emits a payload that exposes
// `{{ .Nonce }}` correctly. (Go's html/template treats a nil interface in a
// struct field as the zero value, which for a string is "".)
func RenderHTML(c *gin.Context, code int, name string, data interface{}) {
	c.HTML(code, name, HTMLRenderData{Data: data, Nonce: GetCSPNonce(c)})
}

// parseCORSAllowedOrigins parses the comma-separated CORS_ALLOWED_ORIGINS
// env value into a lookup set. AUDIT-015: returns an error if the wildcard
// "*" is present, because this server always sends
// `Access-Control-Allow-Credentials: true` and the combination is forbidden
// by the CORS spec (browsers drop the response) and unsafe (reflecting an
// arbitrary origin while allowing credentials lets any third-party site
// issue authenticated cross-origin requests against the cookie-based
// admin session). Exported for unit-test access.
func parseCORSAllowedOrigins(raw string) (map[string]bool, error) {
	origins := make(map[string]bool)
	if raw == "" {
		return origins, nil
	}
	for _, o := range strings.Split(raw, ",") {
		origin := strings.TrimSpace(o)
		if origin == "" {
			continue
		}
		if origin == "*" {
			return nil, fmt.Errorf("CORS_ALLOWED_ORIGINS contains '*' but this server always sends Access-Control-Allow-Credentials: true; the combination is forbidden by the CORS spec and would let any third-party site issue authenticated cross-origin requests. Set CORS_ALLOWED_ORIGINS to an explicit comma-separated allow-list of scheme+host[:port] origins, or unset it to disable cross-origin entirely")
		}
		origins[origin] = true
	}
	return origins, nil
}

// CORS restricts cross-origin requests. By default only same-origin is allowed.
// Set CORS_ALLOWED_ORIGINS env var to a comma-separated list to allow specific origins.
//
// AUDIT-015: a wildcard "*" entry is REJECTED at startup because this handler
// always sends `Access-Control-Allow-Credentials: true`. See parseCORSAllowedOrigins.
func CORS(cfg *config.Config) gin.HandlerFunc {
	origins, err := parseCORSAllowedOrigins(os.Getenv("CORS_ALLOWED_ORIGINS"))
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin == "" {
			c.Next()
			return
		}

		// If no specific origins configured, reject all cross-origin requests
		if len(origins) == 0 {
			c.Header("Vary", "Origin")
			c.Next()
			return
		}

		if origins[origin] {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token")
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Access-Control-Max-Age", "86400")
			c.Header("Vary", "Origin")

			if c.Request.Method == "OPTIONS" {
				c.AbortWithStatus(http.StatusNoContent)
				return
			}
		} else {
			// Origin not allowed — don't set CORS headers
			c.Header("Vary", "Origin")
		}

		c.Next()
	}
}

func RequestLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path
		method := c.Request.Method

		c.Next()

		latency := time.Since(start)
		status := c.Writer.Status()

		if status >= 400 {
			// AUDIT-076: structured access log for failed requests (was a flat
			// log.Printf). The status splits the level — client 4xx → warn,
			// server 5xx → error — and method/path/status/latency become
			// queryable attributes. AUDIT-135: req carries the per-request
			// X-Request-ID so a logged failure correlates with the
			// X-Request-ID the client/proxy saw. slog stamps its own time, so
			// the manual timestamp is gone.
			reqID, _ := c.Get(RequestIDKey)
			level := slog.LevelWarn
			if status >= 500 {
				level = slog.LevelError
			}
			slog.LogAttrs(c.Request.Context(), level, "http request",
				slog.Any("req", reqID),
				slog.String("method", method),
				slog.String("path", path),
				slog.Int("status", status),
				slog.Duration("latency", latency),
			)
		}
	}
}

// RequestIDKey is the gin context key under which the per-request ID is stored.
const RequestIDKey = "request_id"

// requestIDPattern bounds a trusted inbound X-Request-ID to a safe charset and
// length, so a hostile client can't inject newlines / huge values into the
// logs via the header (log forging).
var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// RequestID assigns a stable ID to every request (AUDIT-135). It reuses a
// safe-looking inbound X-Request-ID (so a fronting proxy's trace ID is kept)
// or mints a fresh 128-bit hex one, stores it on the context for downstream
// handlers/loggers, and echoes it in the X-Request-ID response header so a
// single click can be traced end-to-end through the logs.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.GetHeader("X-Request-ID")
		if !requestIDPattern.MatchString(id) {
			id = newRequestID()
		}
		c.Set(RequestIDKey, id)
		c.Writer.Header().Set("X-Request-ID", id)
		c.Next()
	}
}

// newRequestID returns a random 128-bit hex request ID.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is effectively impossible; fall back to a
		// constant so logging still has something to group on.
		return "req-unknown"
	}
	return hex.EncodeToString(b[:])
}
