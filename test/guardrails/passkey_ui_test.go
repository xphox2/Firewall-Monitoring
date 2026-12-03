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
// passkey names never reach innerHTML, admin calls carry the CSRF header,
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

// The sign-in page is the V2 app's LoginApp (ui-v2/src/login); these files
// carry the passkey sign-in the legacy admin-login.js used to.
const (
	loginAppTSX      = "ui-v2/src/login/LoginApp.tsx"
	passkeyLoginTS   = "ui-v2/src/login/passkey-login.ts"
	passkeyConfigTS  = "ui-v2/src/lib/passkey-config.ts"
	webauthnTS       = "ui-v2/src/lib/webauthn.ts"
	consoleShellHTML = "web/admin/admin-v2.html"
)

// TestPasskeyLogin_ButtonGatedByServerConfig: the passkey button renders
// nothing until passkeyLoginUsable() accepted the config fetched from
// /api/auth/passkey/config, and that gate keeps the legacy page's strict
// rules (an empty origins list hides it; secure context and
// credentials.get required).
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
		// An exact origin match, as fwmon-passkey.js's originAllowed
		// (indexOf); the profile's passkeyOriginAllowed folds case and
		// trailing slashes, which is looser than the sign-in gate may be.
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

	// The legacy helper stays for the legacy profile and users pages.
	helperJS := readRepoFile(t, "cmd/api/static/js/fwmon-passkey.js")
	for _, sig := range []string{
		"var CONFIG_URL = '/api/auth/passkey/config';",
		"cfg.enabled === true) && browserSupported() && originAllowed(cfg)",
		"!!window.PublicKeyCredential",
		"window.isSecureContext === true",
		"cfg.origins.indexOf(window.location.origin) !== -1",
		// Any fetch / parse failure means "disabled" — no UI, no error.
		".catch(function () { return { enabled: false, origins: [] }; })",
	} {
		if !strings.Contains(helperJS, sig) {
			t.Errorf("fwmon-passkey.js missing gate signal %q", sig)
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
		"cmd/api/static/js/fwmon-passkey.js",
		"cmd/api/static/js/admin-profile.js",
		"cmd/api/static/js/admin-users.js",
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
	admin := readRepoFile(t, "web/admin/admin.html")
	card := section(t, "admin.html", admin, `id="card-passkeys"`, "</div>\n        </div>")
	if m := inlineHandlerRe.FindString(card); m != "" {
		t.Errorf("admin.html passkeys card contains an inline handler %q", m)
	}
	if !regexp.MustCompile(`id="card-passkeys"\s+hidden`).MatchString(admin) {
		t.Error(`admin.html: #card-passkeys must ship with the hidden attribute (revealed only when passkeys are enabled)`)
	}
}

// TestPasskeyUI_NamesNeverInnerHTML: passkey names are user-controlled.
func TestPasskeyUI_NamesNeverInnerHTML(t *testing.T) {
	profile := readRepoFile(t, "cmd/api/static/js/admin-profile.js")
	pk := section(t, "admin-profile.js", profile, "/* ---------------- Passkeys (WebAuthn)", "function saveProfile(")
	if strings.Contains(pk, "innerHTML") || strings.Contains(pk, "insertAdjacentHTML") || strings.Contains(pk, "outerHTML") {
		t.Error("admin-profile.js passkey section must build the DOM with textContent / createElement, never HTML strings")
	}
	if !strings.Contains(pk, "n.textContent = text;") {
		t.Error("admin-profile.js passkey section: the element helper must set textContent")
	}
	app := readRepoFile(t, loginAppTSX)
	if strings.Contains(app, "dangerouslySetInnerHTML") || strings.Contains(app, "innerHTML") {
		t.Error("LoginApp.tsx must not set HTML (passkey notice names are user-controlled)")
	}
	notices := section(t, "LoginApp.tsx PasskeyNotices", app, "function PasskeyNotices(", "Review passkeys")
	if !strings.Contains(notices, "{String(n?.name || 'Passkey')}") {
		t.Error("LoginApp.tsx: passkey notice names must be rendered as React text")
	}
	users := readRepoFile(t, "cmd/api/static/js/admin-users.js")
	btn := section(t, "admin-users.js", users, "function passkeyButton(u) {", "\n        }\n")
	if !strings.Contains(btn, `data-name="' + esc(u.username) + '"`) || !strings.Contains(btn, `data-id="' + esc(u.id) + '"`) {
		t.Error("admin-users.js passkeyButton must escape the username and id it puts in attributes")
	}
}

// TestPasskeyUI_CSRFAndSessionReissue: every admin passkey call rides
// AC.apiFetch (which sets X-CSRF-Token); responses that re-issue the session
// hand their new CSRF token to AC.setCsrfToken.
func TestPasskeyUI_CSRFAndSessionReissue(t *testing.T) {
	common := readRepoFile(t, "cmd/api/static/js/admin-common.js")
	for _, sig := range []string{
		"'X-CSRF-Token': getCsrfToken(),",
		"function setCsrfToken(t) {",
		"setCsrfToken: setCsrfToken,",
		"promptFields: promptFieldsModal,",
	} {
		if !strings.Contains(common, sig) {
			t.Errorf("admin-common.js missing %q", sig)
		}
	}

	profile := readRepoFile(t, "cmd/api/static/js/admin-profile.js")
	pk := section(t, "admin-profile.js", profile, "/* ---------------- Passkeys (WebAuthn)", "function saveProfile(")
	if regexp.MustCompile(`[^.]fetch\(`).MatchString(pk) {
		t.Error("admin-profile.js passkey section must use AC.apiFetch (CSRF header), not bare fetch")
	}
	for _, sig := range []string{
		"AC.apiFetch(API_BASE + '/passkeys')",
		"AC.apiFetch(API_BASE + '/passkeys/register/begin'",
		"AC.apiFetch(API_BASE + '/passkeys/register/finish'",
		"AC.apiFetch(API_BASE + '/passkeys/notices/ack'",
		"method: 'PUT', body: { name: n }",
		"method: 'DELETE', body: { password: creds.password, totp_code: creds.totp_code }",
		"AC.setCsrfToken(d.csrf_token)",
		"adoptSession(res);",
	} {
		if !strings.Contains(pk, sig) {
			t.Errorf("admin-profile.js passkey section missing %q", sig)
		}
	}

	users := readRepoFile(t, "cmd/api/static/js/admin-users.js")
	rm := section(t, "admin-users.js", users, "'user-remove-passkeys': function (el) {", "'user-delete': function (el) {")
	for _, sig := range []string{
		"AC.confirm(",
		"AC.apiFetch(API_BASE + '/users/' + encodeURIComponent(el.dataset.id) + '/passkeys', { method: 'DELETE' })",
		"AC.setCsrfToken(d.csrf_token)",
	} {
		if !strings.Contains(rm, sig) {
			t.Errorf("admin-users.js remove-passkeys action missing %q", sig)
		}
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
// send remove_passkeys from a checkbox that is ticked by default.
func TestPasskeyUI_ChangePasswordSendsRemovePasskeys(t *testing.T) {
	main := readRepoFile(t, "cmd/api/static/js/admin-main.js")
	if !strings.Contains(main, "remove_passkeys: removePasskeys") {
		t.Error("admin-main.js changePassword must send remove_passkeys")
	}
	admin := readRepoFile(t, "web/admin/admin.html")
	if !regexp.MustCompile(`id="change-password-remove-passkeys"\s+checked`).MatchString(admin) {
		t.Error("admin.html: the profile 'Also remove all my passkeys' box must be checked by default")
	}
	common := readRepoFile(t, "cmd/api/static/js/admin-common.js")
	for _, sig := range []string{"pkBox.checked = true;", "remove_passkeys: pkBox.checked"} {
		if !strings.Contains(common, sig) {
			t.Errorf("admin-common.js forced password change missing %q", sig)
		}
	}
}

// TestPasskeyUI_NoBrowserStorage: no passkey state (or anything else) in
// localStorage / sessionStorage from the passkey code.
func TestPasskeyUI_NoBrowserStorage(t *testing.T) {
	helper := readRepoFile(t, "cmd/api/static/js/fwmon-passkey.js")
	profile := readRepoFile(t, "cmd/api/static/js/admin-profile.js")
	pk := section(t, "admin-profile.js", profile, "/* ---------------- Passkeys (WebAuthn)", "function saveProfile(")
	app := readRepoFile(t, loginAppTSX)
	pkSignIn := section(t, "LoginApp.tsx PasskeySignIn", app, "function PasskeySignIn(", "function PasskeyNotices(")
	for name, body := range map[string]string{
		"fwmon-passkey.js":           helper,
		"admin-profile.js passkeys":  pk,
		"passkey-login.ts":           readRepoFile(t, passkeyLoginTS),
		"webauthn.ts":                readRepoFile(t, webauthnTS),
		"LoginApp.tsx PasskeySignIn": pkSignIn,
	} {
		if strings.Contains(body, "localStorage") || strings.Contains(body, "sessionStorage") || strings.Contains(body, "document.cookie") {
			t.Errorf("%s must not touch browser storage or cookies", name)
		}
	}
}

// TestPasskeyUI_ReissueHoldsAuthRedirect: a request that bumps the caller's
// own token version runs under the 401-redirect hold, so a background poll
// landing before the re-issued cookie cannot yank the tab to /admin/login.
func TestPasskeyUI_ReissueHoldsAuthRedirect(t *testing.T) {
	common := readRepoFile(t, "cmd/api/static/js/admin-common.js")
	hold := section(t, "admin-common.js", common, "function withAuthRedirectHold(fn) {", "\n    }\n")
	for _, sig := range []string{
		"window.__fwmonAuthRedirectHold = true;",
		".finally(function() { window.__fwmonAuthRedirectHold = prev; })",
	} {
		if !strings.Contains(hold, sig) {
			t.Errorf("withAuthRedirectHold missing %q", sig)
		}
	}
	if !strings.Contains(common, "if (window.__fwmonAuthRedirectHold) {") {
		t.Error("apiFetch no longer honours __fwmonAuthRedirectHold on 401")
	}

	profile := readRepoFile(t, "cmd/api/static/js/admin-profile.js")
	del := section(t, "admin-profile.js", profile, "function deletePasskey(btn) {", "function ackPasskeyNotices()")
	held := section(t, "admin-profile.js deletePasskey", del, "AC.withAuthRedirectHold(function () {", "}).then(function (res) {\n                AC.showSuccess")
	for _, sig := range []string{"method: 'DELETE'", "adoptSession(res);"} {
		if !strings.Contains(held, sig) {
			t.Errorf("deletePasskey: %q must run inside AC.withAuthRedirectHold", sig)
		}
	}

	users := readRepoFile(t, "cmd/api/static/js/admin-users.js")
	rm := section(t, "admin-users.js", users, "'user-remove-passkeys': function (el) {", "'user-delete': function (el) {")
	if !strings.Contains(rm, "(self ? AC.withAuthRedirectHold(call) : call())") {
		t.Error("admin-users.js: removing your own passkeys must run under AC.withAuthRedirectHold")
	}
	call := section(t, "admin-users.js call", rm, "var call = function () {", "\n                    };")
	if !strings.Contains(call, "AC.setCsrfToken(d.csrf_token)") {
		t.Error("admin-users.js: the CSRF token must be adopted inside the held call")
	}
}

// TestPasskeyUI_ConfigFetchTimesOut: getConfig settles (as disabled) even when
// the request hangs, so nothing that waits on it can block rendering.
func TestPasskeyUI_ConfigFetchTimesOut(t *testing.T) {
	js := readRepoFile(t, "cmd/api/static/js/fwmon-passkey.js")
	cfg := section(t, "fwmon-passkey.js", js, "function getConfig() {", "return configPromise;")
	for _, sig := range []string{
		"new AbortController()",
		"ctrl.abort();",
		"signal: ctrl ? ctrl.signal : undefined",
		"Promise.race([request, timeout])",
		".catch(function () { return { enabled: false, origins: [] }; })",
	} {
		if !strings.Contains(cfg, sig) {
			t.Errorf("getConfig missing timeout signal %q", sig)
		}
	}
	if !regexp.MustCompile(`var CONFIG_TIMEOUT_MS = [1-9][0-9]{3};`).MatchString(js) {
		t.Error("fwmon-passkey.js: CONFIG_TIMEOUT_MS must be a few seconds")
	}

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
	if !regexp.MustCompile(`export const PASSKEY_CONFIG_TIMEOUT_MS = [1-9]_?[0-9]{3};`).MatchString(ts) {
		t.Error("passkey-config.ts: PASSKEY_CONFIG_TIMEOUT_MS must be a few seconds")
	}
}

// TestPasskeyUI_WebAuthnCalledInsideUserGesture: Safari/WebKit refuse
// credentials.get/create outside a user gesture. Login prefetches the begin
// options so the click calls get() directly; profile add calls create() from
// a dialog button's synchronous run(); a refusal after a non-gesture fallback
// is reported, not swallowed.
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

	common := readRepoFile(t, "cmd/api/static/js/admin-common.js")
	if !strings.Contains(common, "btn.addEventListener('click', function() { cleanup(b.run ? b.run() : b.value); });") {
		t.Error("dialogModal: a button's run() must be called synchronously in its click handler")
	}
	profile := readRepoFile(t, "cmd/api/static/js/admin-profile.js")
	add := section(t, "admin-profile.js", profile, "function addPasskey() {", "function renamePasskey(btn) {")
	run := section(t, "admin-profile.js addPasskey", add, "run: function () {", "}\n                });")
	if !strings.Contains(run, "navigator.credentials.create({ publicKey: PK.creationOptions(pk) })") {
		t.Error("admin-profile.js: credentials.create() must be called from AC.gestureModal's run()")
	}
	if strings.Count(add, "navigator.credentials.create(") != 1 {
		t.Error("admin-profile.js: credentials.create() must be called only from the gesture dialog")
	}
}
