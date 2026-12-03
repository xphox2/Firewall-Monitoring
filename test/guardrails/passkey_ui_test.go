package guardrails

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Source-scanning guards for the passkey (WebAuthn) UI. They pin the
// properties a refactor could silently lose: the login button is never shown
// without the server-config gate, no inline handlers / scripts (strict CSP),
// passkey names never reach raw HTML, admin calls carry the CSRF header,
// re-issued sessions keep working, and nothing lands in browser storage.

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile("../../" + rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

// section returns body[from marker .. to marker), failing when either is
// missing so a renamed marker cannot turn a guard into a no-op.
func section(t *testing.T, name, body, from, to string) string {
	t.Helper()
	a := strings.Index(body, from)
	if a < 0 {
		t.Fatalf("%s: start marker %q not found", name, from)
	}
	b := strings.Index(body[a:], to)
	if b < 0 {
		t.Fatalf("%s: end marker %q not found after start", name, to)
	}
	return body[a : a+b]
}

// The sign-in page is the console's LoginApp (ui-v2/src/login); the Profile
// page's passkey card and the Users page manage the keys afterwards.
const (
	loginAppTSX      = "ui-v2/src/login/LoginApp.tsx"
	passkeyLoginTS   = "ui-v2/src/login/passkey-login.ts"
	passkeyConfigTS  = "ui-v2/src/lib/passkey-config.ts"
	webauthnTS       = "ui-v2/src/lib/webauthn.ts"
	consoleShellHTML = "web/admin/admin-v2.html"
	securityPanels   = "ui-v2/src/components/profile/security-panels.tsx"
	systemWorkspace  = "ui-v2/src/pages/SystemWorkspace.tsx"
	stepUpDialog     = "ui-v2/src/components/ui/step-up-auth-dialog.tsx"
	apiClientTS      = "ui-v2/src/lib/api.ts"
)

// passkeyCard returns the Profile page's passkey card component.
func passkeyCard(t *testing.T) string {
	t.Helper()
	src := readRepoFile(t, securityPanels)
	i := strings.Index(src, "export function PasskeyCard(")
	if i < 0 {
		t.Fatal("security-panels.tsx: PasskeyCard not found")
	}
	return src[i:]
}

// TestPasskeyLogin_ButtonGatedByServerConfig: the passkey button renders
// nothing until passkeyLoginUsable() accepted the config fetched from
// /api/auth/passkey/config, and that gate keeps the strict rules (an empty
// origins list hides it; secure context and credentials.get required).
func TestPasskeyLogin_ButtonGatedByServerConfig(t *testing.T) {
	app := readRepoFile(t, loginAppTSX)
	pk := section(t, "LoginApp.tsx PasskeySignIn", app, "function PasskeySignIn(", "function PasskeyNotices(")
	if n := strings.Count(pk, "setUsable(true)"); n != 1 {
		t.Fatalf("LoginApp.tsx: expected exactly one reveal of the passkey button, found %d", n)
	}
	gate := section(t, "LoginApp.tsx PasskeySignIn", pk, "fetchPasskeyLoginConfig().then((config) => {", "setUsable(true)")
	if !strings.Contains(gate, "if (!alive || !passkeyLoginUsable(config)) return;") {
		t.Error("LoginApp.tsx: the passkey button must be revealed only after passkeyLoginUsable(config) accepted the fetched config")
	}
	// Nothing of the section renders before the gate.
	section(t, "LoginApp.tsx PasskeySignIn", pk, "if (!usable) return null;", `id="passkey-section"`)

	cfg := readRepoFile(t, passkeyConfigTS)
	usable := section(t, "passkey-config.ts", cfg, "export function passkeyLoginUsable(", "\n}\n")
	for _, sig := range []string{
		"config.enabled !== true) return false;",
		"config.origins.length === 0) return false;",
		"!env.isSecureContext || !env.hasPublicKeyCredential || !env.hasCredentialsGet",
		// An exact origin match: the profile's passkeyOriginAllowed folds
		// case and trailing slashes, which is looser than the sign-in gate
		// may be.
		"return config.origins.includes(env.origin);",
	} {
		if !strings.Contains(usable, sig) {
			t.Errorf("passkeyLoginUsable missing gate signal %q", sig)
		}
	}
	if strings.Contains(usable, "passkeyOriginAllowed(") {
		t.Error("passkeyLoginUsable must compare origins exactly, not through the lenient passkeyOriginAllowed")
	}
	for _, sig := range []string{
		"window.isSecureContext === true",
		"typeof window.PublicKeyCredential !== 'undefined'",
		"typeof navigator.credentials?.get === 'function'",
	} {
		if !strings.Contains(cfg, sig) {
			t.Errorf("passkey-config.ts browserPasskeyEnvironment missing %q", sig)
		}
	}
}

// TestPasskeyLogin_SilentCancelGenericError: one generic failure message, a
// cancelled prompt stays silent, and success shares the password path.
func TestPasskeyLogin_SilentCancelGenericError(t *testing.T) {
	ts := readRepoFile(t, passkeyLoginTS)
	for _, sig := range []string{
		"if (isCancel(err)) {",
		"return viaGesture ? { kind: 'cancelled' } : { kind: 'failed', message: PASSKEY_BLOCKED };",
		"return { kind: 'failed', message: PASSKEY_FAILED };",
		"'/api/auth/passkey/login/begin'",
		"'/api/auth/passkey/login/finish'",
	} {
		if !strings.Contains(ts, sig) {
			t.Errorf("passkey-login.ts missing %q", sig)
		}
	}
	// No server error text is surfaced for a passkey failure: the only
	// messages are the two constants.
	if strings.Contains(ts, "err.message") || strings.Contains(ts, ".error") {
		t.Error("passkey-login.ts must not surface server error text for passkey sign-in (one generic message)")
	}
	app := readRepoFile(t, loginAppTSX)
	pk := section(t, "LoginApp.tsx PasskeySignIn", app, "function PasskeySignIn(", "function PasskeyNotices(")
	for _, sig := range []string{
		"onSuccess(outcome.result);",
		"if (outcome.kind === 'failed') setError(outcome.message);",
	} {
		if !strings.Contains(pk, sig) {
			t.Errorf("LoginApp.tsx PasskeySignIn missing %q", sig)
		}
	}
	webauthn := readRepoFile(t, webauthnTS)
	if !strings.Contains(webauthn, "return name === 'NotAllowedError' || name === 'AbortError';") {
		t.Error("webauthn.ts isCancel must treat NotAllowedError / AbortError as a user cancel")
	}
}

var inlineHandlerRe = regexp.MustCompile(`(?i)\son[a-z]+\s*=\s*["']`)

// TestPasskeyUI_NoInlineHandlersOrScripts: strict CSP (script-src nonce, no
// unsafe-inline) — inline handlers would silently not run.
func TestPasskeyUI_NoInlineHandlersOrScripts(t *testing.T) {
	for _, f := range []string{
		consoleShellHTML,
		loginAppTSX,
		securityPanels,
	} {
		body := readRepoFile(t, f)
		if m := inlineHandlerRe.FindString(body); m != "" {
			t.Errorf("%s contains an inline event handler %q — use addEventListener / data-action", f, strings.TrimSpace(m))
		}
	}
	// The sign-in page is the console shell: every inline <script> in it
	// carries the per-request nonce.
	html := readRepoFile(t, consoleShellHTML)
	for _, tag := range regexp.MustCompile(`<script[^>]*>`).FindAllString(html, -1) {
		if !strings.Contains(tag, " src=") && !strings.Contains(tag, "{{ .Nonce }}") {
			t.Errorf("admin-v2.html has an inline <script> without the CSP nonce: %s", tag)
		}
	}
	routes := readRepoFile(t, "cmd/api/console_routes.go")
	login := section(t, "console_routes.go", routes, `router.GET("/admin/login", func(c *gin.Context) {`, "\n\t})")
	if !strings.Contains(login, `middleware.RenderHTML(c, http.StatusOK, "admin-v2.html", nil)`) {
		t.Error("console_routes.go: /admin/login must render the console shell through RenderHTML (the CSP nonce path)")
	}
}

// TestPasskeyUI_NamesNeverInnerHTML: passkey names are user-controlled, so
// they reach the page only as React text.
func TestPasskeyUI_NamesNeverInnerHTML(t *testing.T) {
	for name, body := range map[string]string{
		"LoginApp.tsx":                    readRepoFile(t, loginAppTSX),
		"security-panels.tsx PasskeyCard": passkeyCard(t),
		"SystemWorkspace.tsx":             readRepoFile(t, systemWorkspace),
	} {
		if strings.Contains(body, "dangerouslySetInnerHTML") || strings.Contains(body, "innerHTML") {
			t.Errorf("%s must not set HTML (passkey and user names are user-controlled)", name)
		}
	}
	app := readRepoFile(t, loginAppTSX)
	notices := section(t, "LoginApp.tsx PasskeyNotices", app, "function PasskeyNotices(", "Review passkeys")
	if !strings.Contains(notices, "{String(n?.name || 'Passkey')}") {
		t.Error("LoginApp.tsx: passkey notice names must be rendered as React text")
	}
	if !strings.Contains(passkeyCard(t), "{pk.name || 'Passkey'}") {
		t.Error("security-panels.tsx: passkey names must be rendered as React text")
	}
}

// TestPasskeyUI_CSRFAndSessionReissue: every admin passkey call rides
// apiFetch, which sets X-CSRF-Token on an admin mutation and, when the
// session was re-issued under it, fetches the new token and retries once.
func TestPasskeyUI_CSRFAndSessionReissue(t *testing.T) {
	api := readRepoFile(t, apiClientTS)
	for _, sig := range []string{
		"if (MUTATION_METHODS.has(method) && path.startsWith('/admin/')) {\n    const token = await getCsrfToken();",
		"headers.set('X-CSRF-Token', token);",
		"const freshToken = await getCsrfToken(true);",
		"headers.set('X-CSRF-Token', freshToken);",
	} {
		if !strings.Contains(api, sig) {
			t.Errorf("api.ts missing %q", sig)
		}
	}

	card := passkeyCard(t)
	if regexp.MustCompile(`[^.\w]fetch\(`).MatchString(card) {
		t.Error("security-panels.tsx PasskeyCard must use apiFetch (CSRF header), not bare fetch")
	}
	for _, sig := range []string{
		"'/admin/api/passkeys',",
		"apiFetch('/admin/api/passkeys/notices/ack', { method: 'POST', body: {} })",
		"apiFetch<Record<string, any>>('/admin/api/passkeys/register/begin', {",
		"apiFetch('/admin/api/passkeys/register/finish', {",
		"apiFetch(`/admin/api/passkeys/${renameTarget.id}`, {\n        method: 'PUT',",
		"apiFetch(`/admin/api/passkeys/${removeTarget.id}`, {\n          method: 'DELETE',",
	} {
		if !strings.Contains(card, sig) {
			t.Errorf("security-panels.tsx PasskeyCard missing %q", sig)
		}
	}
	users := readRepoFile(t, systemWorkspace)
	if !strings.Contains(users, "apiFetch(`/admin/api/users/${id}/passkeys`, { method: 'DELETE' })") {
		t.Error("SystemWorkspace.tsx: removing a user's passkeys must go through apiFetch")
	}

	// The endpoints the UI calls exist in main.go.
	main := readRepoFile(t, "cmd/api/main.go")
	for _, r := range []string{
		`api.GET("/auth/passkey/config"`,
		`api.POST("/auth/passkey/login/begin"`,
		`api.POST("/auth/passkey/login/finish"`,
		`admin.GET("/api/passkeys"`,
		`admin.POST("/api/passkeys/register/begin"`,
		`admin.POST("/api/passkeys/register/finish"`,
		`admin.POST("/api/passkeys/notices/ack"`,
		`admin.PUT("/api/passkeys/:id"`,
		`admin.DELETE("/api/passkeys/:id"`,
		`admin.DELETE("/api/users/:id/passkeys"`,
	} {
		if !strings.Contains(main, r) {
			t.Errorf("main.go no longer registers %s, which the passkey UI calls", r)
		}
	}
}

// TestPasskeyUI_ChangePasswordSendsRemovePasskeys: both change-password forms
// (the forced rotation and the Profile page's) send remove_passkeys from a box
// that is ticked by default.
func TestPasskeyUI_ChangePasswordSendsRemovePasskeys(t *testing.T) {
	for _, f := range []string{stepUpDialog, systemWorkspace} {
		src := readRepoFile(t, f)
		if !strings.Contains(src, "const [removePasskeys, setRemovePasskeys] = useState(true);") {
			t.Errorf("%s: the 'Also remove all my passkeys' box must be ticked by default", f)
		}
		if !strings.Contains(src, "remove_passkeys: passkeys === 'disabled' ? false : removePasskeys,") {
			t.Errorf("%s: the password change must send remove_passkeys", f)
		}
	}
}

// TestPasskeyUI_NoBrowserStorage: no passkey state (or anything else) in
// localStorage / sessionStorage from the passkey code.
func TestPasskeyUI_NoBrowserStorage(t *testing.T) {
	app := readRepoFile(t, loginAppTSX)
	pkSignIn := section(t, "LoginApp.tsx PasskeySignIn", app, "function PasskeySignIn(", "function PasskeyNotices(")
	for name, body := range map[string]string{
		"security-panels.tsx PasskeyCard": passkeyCard(t),
		"passkey-login.ts":                readRepoFile(t, passkeyLoginTS),
		"webauthn.ts":                     readRepoFile(t, webauthnTS),
		"LoginApp.tsx PasskeySignIn":      pkSignIn,
	} {
		if strings.Contains(body, "localStorage") || strings.Contains(body, "sessionStorage") || strings.Contains(body, "document.cookie") {
			t.Errorf("%s must not touch browser storage or cookies", name)
		}
	}
}

// TestPasskeyUI_ReissueHoldsAuthRedirect: removing a passkey re-issues the
// caller's own session, so the call runs with the 401 redirect held: a
// background poll landing before the re-issued cookie cannot yank the tab to
// /admin/login.
func TestPasskeyUI_ReissueHoldsAuthRedirect(t *testing.T) {
	api := readRepoFile(t, apiClientTS)
	if !strings.Contains(api, "if (res.status === 401 && !options.skipAuthRedirect && !authRedirectSuppressed()) {") {
		t.Error("apiFetch no longer honours the auth-redirect hold on 401")
	}
	if !strings.Contains(api, "return suppressAuthRedirect || authRedirectHolds > 0;") {
		t.Error("authRedirectSuppressed must honour both setSuppressAuthRedirect and active holds")
	}
	// The hold is withAuthRedirectHold, which releases it in a finally
	// whatever the call does (pinned below and by the vitest suite).
	hold := section(t, "api.ts withAuthRedirectHold", api, "export async function withAuthRedirectHold<T>(", "\n}\n")
	for _, sig := range []string{
		// A counter, so overlapping holds cannot release each other.
		"authRedirectHolds += 1;",
		"return await call();",
		"} finally {\n    authRedirectHolds -= 1;",
	} {
		if !strings.Contains(hold, sig) {
			t.Errorf("withAuthRedirectHold missing %q", sig)
		}
	}
	remove := section(t, "security-panels.tsx remove", passkeyCard(t), "const remove = async () => {", "toast({\n        title: 'Passkey removed',")
	held := section(t, "security-panels.tsx remove (held)", remove, "await withAuthRedirectHold(() =>", "),\n      );")
	if !strings.Contains(held, "method: 'DELETE',") {
		t.Error("security-panels.tsx: the passkey DELETE must run while the auth redirect is held")
	}
	// The Users page: removing your OWN passkeys re-issues your session too.
	users := readRepoFile(t, "ui-v2/src/pages/SystemWorkspace.tsx")
	bulk := section(t, "SystemWorkspace.tsx removePasskeysMutation", users, "const removePasskeysMutation = useMutation({", "onSuccess:")
	if !strings.Contains(bulk, "!me || id === me.id ? withAuthRedirectHold(call) : call()") {
		t.Error("SystemWorkspace.tsx: removing your own passkeys must run with the auth redirect held")
	}
}

// TestPasskeyUI_ConfigFetchTimesOut: the config fetch settles (as disabled)
// even when the request hangs, so nothing that waits on it can block
// rendering.
func TestPasskeyUI_ConfigFetchTimesOut(t *testing.T) {
	// The sign-in page's config fetch: a deadline, and every failure (the
	// timeout included) is "disabled".
	ts := readRepoFile(t, passkeyConfigTS)
	fetchCfg := section(t, "passkey-config.ts", ts, "export async function fetchPasskeyLoginConfig()", "\n}\n")
	for _, sig := range []string{
		"apiFetchWithDeadline<PasskeyConfig>(",
		"PASSKEY_CONFIG_TIMEOUT_MS,",
		"skipAuthRedirect: true",
		"} catch {\n    return { enabled: false, origins: [] };",
	} {
		if !strings.Contains(fetchCfg, sig) {
			t.Errorf("fetchPasskeyLoginConfig missing timeout signal %q", sig)
		}
	}
	if !regexp.MustCompile(`(?:export )?const PASSKEY_CONFIG_TIMEOUT_MS = [1-9]_?[0-9]{3};`).MatchString(ts) {
		t.Error("passkey-config.ts: PASSKEY_CONFIG_TIMEOUT_MS must be a few seconds")
	}
}

// TestPasskeyUI_WebAuthnCalledInsideUserGesture: Safari/WebKit refuse
// credentials.get/create outside a user gesture. Login prefetches the begin
// options so the click calls get() directly; the Profile page fetches the
// creation options on one click and calls create() first thing in a second
// click's handler; a refusal after a non-gesture fallback is reported, not
// swallowed.
func TestPasskeyUI_WebAuthnCalledInsideUserGesture(t *testing.T) {
	app := readRepoFile(t, loginAppTSX)
	click := section(t, "LoginApp.tsx", app, "const onClick = () => {", "setWaiting(true);")
	if !strings.Contains(click, "const attempt = login.signIn();") {
		t.Error("LoginApp.tsx passkey click handler must start the sign-in itself (get() must run inside the click)")
	}
	if strings.Contains(click, "await") || strings.Contains(click, ".then(") {
		t.Error("LoginApp.tsx: nothing may be awaited in the click handler before signIn()")
	}
	// A mutation awaits before calling its function, losing the gesture.
	if strings.Contains(app, "useMutation") {
		t.Error("LoginApp.tsx must not run the passkey sign-in through useMutation")
	}
	if !strings.Contains(app, "void controller.current.prefetch();") {
		t.Error("LoginApp.tsx must prefetch the options when the button appears")
	}

	ts := readRepoFile(t, passkeyLoginTS)
	signIn := section(t, "passkey-login.ts", ts, "function signIn(): Promise<PasskeyOutcome> {", "\n  return { prefetch, signIn };")
	gesturePath := section(t, "passkey-login.ts gesture path", signIn, "if (fresh) {", "return prefetch()")
	if !strings.Contains(gesturePath, "return finish(callGet(fresh.publicKey), true);") {
		t.Error("passkey-login.ts: the prefetched path must call get() directly")
	}
	if strings.Contains(gesturePath, ".then(") || strings.Contains(gesturePath, "await") {
		t.Error("passkey-login.ts: nothing may be awaited before get() on the prefetched (gesture) path")
	}
	for _, sig := range []string{
		"deps.now() - p.at < PREFETCH_MAX_AGE_MS",
		"export const PREFETCH_MAX_AGE_MS = 4 * 60 * 1000;",
		"if (inflight) return inflight;",
	} {
		if !strings.Contains(ts, sig) {
			t.Errorf("passkey-login.ts missing %q", sig)
		}
	}

	card := passkeyCard(t)
	create := section(t, "security-panels.tsx createCredential", card, "const createCredential = async () => {", "try {")
	if !strings.Contains(create, "const creation = navigator.credentials.create({ publicKey: pendingCreation });") {
		t.Error("security-panels.tsx: credentials.create() must be called in createCredential before its first await")
	}
	if regexp.MustCompile(`(?m)^\s*[^/\s].*\bawait\b`).MatchString(create) {
		t.Error("security-panels.tsx: nothing may be awaited before credentials.create()")
	}
	if strings.Count(card, "navigator.credentials.create(") != 1 {
		t.Error("security-panels.tsx: credentials.create() must be called only from createCredential")
	}
}
