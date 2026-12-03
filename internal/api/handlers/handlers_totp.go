package handlers

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"image/png"
	"log"
	"net/http"
	"time"

	"firewall-mon/internal/api/response"
	"firewall-mon/internal/auth"
	"firewall-mon/internal/database"
	"firewall-mon/internal/httputil"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TOTP 2FA (P0-3). Enrollment endpoints are self-service (any role, own
// account only — selfServiceRoutes map); the per-user reset is admin-only.
// The login second step (TOTPLogin) is pre-session and lives on the public
// /api/auth group behind the login rate limiter.

const recoveryCodeCount = 10

// totpCodeAlreadyUsedMsg is returned when a valid TOTP code has already been
// spent within its validity window (shared replay guard) — the same text the
// reveal/purge step-up uses.
const totpCodeAlreadyUsedMsg = "Authenticator code already used — wait for the next code"

// validateTOTPCode checks a 6-digit code against the shared secret with ±1
// period of clock skew (RFC 6238 recommendation).
func validateTOTPCode(code, secret string) bool {
	if secret == "" || code == "" {
		return false
	}
	ok, err := totp.ValidateCustom(code, secret, time.Now(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	return err == nil && ok
}

// newRecoveryCodes mints N human-typable single-use codes (32 hex chars = 128
// bits). The pre-fix 5-byte code was 40 bits, brute-forceable on a GPU in
// minutes; 16 bytes makes an offline brute-force of the stored SHA-256 hash
// infeasible regardless of hashing cost.
func newRecoveryCodes(n int) ([]string, error) {
	codes := make([]string, n)
	for i := range codes {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		codes[i] = hex.EncodeToString(b[:])
	}
	return codes, nil
}

type totpLoginRequest struct {
	Code string `json:"code" binding:"required,min=6,max=32"`
}

// TOTPLogin is the second authentication step (POST /api/auth/totp): it
// exchanges a pending_2fa token plus a valid TOTP or recovery code for a real
// session. Failures count toward the SAME lockout bucket as password failures,
// so the second factor can't be brute-forced on a fresh budget.
func (h *Handler) TOTPLogin(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	var req totpLoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("code is required"))
		return
	}

	pending, err := c.Cookie("pending_2fa")
	if err != nil {
		c.JSON(http.StatusUnauthorized, response.Error("No pending login — start over"))
		return
	}
	claims, err := h.authManager.ValidateToken(pending)
	if err != nil || claims.Stage != auth.StageTOTP {
		c.JSON(http.StatusUnauthorized, response.Error("Pending login expired — start over"))
		return
	}

	ip := c.ClientIP()
	userAgent := c.Request.UserAgent()
	if len(userAgent) > 512 {
		userAgent = userAgent[:512]
	}
	// recordAttempt writes this login's login_attempts row under method
	// "totp" — the password step of a 2FA account writes none (Login), so
	// every outcome of the second factor (wrong, replayed or locked code,
	// invalid pending login, refused or issued session) is visible in the
	// history with the same fields as a password attempt.
	recordAttempt := func(success bool) {
		if dbErr := db.SaveLoginAttempt(&models.LoginAttempt{
			Timestamp: time.Now(),
			Username:  claims.Username,
			IPAddress: ip,
			Success:   success,
			UserAgent: userAgent,
			Method:    strPtr(loginMethodTOTP),
		}); dbErr != nil {
			log.Printf("Failed to save login attempt: %v", dbErr)
		}
	}

	if h.authManager.IsLocked(claims.Username, ip) {
		recordAttempt(false)
		c.JSON(http.StatusTooManyRequests, response.Error("Account temporarily locked due to too many failed attempts"))
		return
	}

	admin, err := db.GetAdminByUsername(claims.Username)
	// The row must be the very account the pending token was minted for: a
	// username now owned by a different id (deleted and re-created) is not it.
	if err != nil || admin == nil || admin.ID != claims.UserID || admin.Disabled || !admin.TOTPEnabled {
		recordAttempt(false)
		c.JSON(http.StatusUnauthorized, response.Error("Pending login invalid — start over"))
		return
	}

	// TOTP code first (with the shared replay guard); recovery code as the
	// fallback path.
	authenticated := false
	if validateTOTPCode(req.Code, admin.TOTPSecret) {
		// A valid code that was already spent (here or on any other TOTP
		// action) proves possession of the factor, so it is not counted as a
		// guessing failure — but it is refused.
		if !h.authManager.MarkTOTPSlotUsed(admin.ID, req.Code) {
			recordAttempt(false)
			c.JSON(http.StatusUnauthorized, response.Error(totpCodeAlreadyUsedMsg))
			return
		}
		authenticated = true
	}
	if !authenticated {
		// A recovery code consumed here stays consumed even if completeLogin
		// then fails (DB error, or the account was disabled in the meantime):
		// fail closed rather than un-burn a credential. The user still holds
		// the other codes, and an admin can reset 2FA (ResetUser2FA).
		used, cerr := db.ConsumeRecoveryCode(admin.ID, database.HashAPIToken(req.Code))
		if cerr != nil {
			recordAttempt(false)
			httputil.InternalError(c, "Failed to verify recovery code", cerr)
			return
		}
		authenticated = used
	}
	if !authenticated {
		h.authManager.RecordFailure(claims.Username, ip)
		recordAttempt(false)
		c.JSON(http.StatusUnauthorized, response.Error("Invalid code"))
		return
	}

	h.authManager.ClearFailures(claims.Username, ip)
	recordAttempt(h.completeLogin(c, db, admin.ID, loginMethodTOTP))
}

type totpSetupRequest struct {
	Password string `json:"password" binding:"required"`
}

// Setup2FA starts enrollment for the calling account: re-authenticates the
// password (a hijacked session must not be able to swap the second factor),
// generates the shared secret, stores it encrypted with enabled=false, and
// returns the otpauth URI + base32 secret for the authenticator app.
func (h *Handler) Setup2FA(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	var req totpSetupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("password is required"))
		return
	}
	// Session-only, rate-limited, by the session's own id (handlers_reauth.go).
	admin := h.reauthPassword(c, db, req.Password, "Password is incorrect")
	if admin == nil {
		return
	}

	// AUDIT-199: SetAdminTOTP below writes enabled=false, so re-running setup
	// against an ENROLLED account would silently strip the second factor with
	// the password alone — exactly the downgrade Disable2FA exists to prevent
	// (it demands password AND a current code). Reject instead of staging: the
	// console never offers setup while enrolled (the Profile page's 2FA card
	// shows only Disable then), and admin-driven resets go through the separate
	// /users/:id/reset-2fa route.
	if admin.TOTPEnabled {
		c.JSON(http.StatusConflict, response.Error("Two-factor authentication is already enabled. Disable it first (password + current code) to re-enroll."))
		return
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Firewall-Mon",
		AccountName: admin.Username,
	})
	if err != nil {
		httputil.InternalError(c, "Failed to generate TOTP secret", err)
		return
	}
	encSecret, err := db.EncryptField(key.Secret())
	if err != nil {
		// D-12: never persist the TOTP shared secret as plaintext.
		httputil.InternalError(c, "Failed to store TOTP secret", err)
		return
	}
	if err := db.SetAdminTOTP(admin.ID, encSecret, false); err != nil {
		httputil.InternalError(c, "Failed to store TOTP secret", err)
		return
	}
	// qr_png (v0.11.16 MFA wizard): the otpauth URI as a scannable QR,
	// rendered server-side via the otp lib's bundled barcode generator (no
	// new deps, no extra route — the QR lives and dies with this response,
	// which already carries the secret as text). Failure is non-fatal: the
	// client falls back to manual entry.
	qrB64 := ""
	if img, err := key.Image(220, 220); err == nil {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err == nil {
			qrB64 = base64.StdEncoding.EncodeToString(buf.Bytes())
		}
	}
	c.JSON(http.StatusOK, response.Success(gin.H{
		"secret":      key.Secret(),
		"otpauth_url": key.URL(),
		"qr_png":      qrB64,
	}))
}

type totpCodeRequest struct {
	Code string `json:"code" binding:"required,min=6,max=32"`
}

// Verify2FA completes enrollment: the first valid code proves the
// authenticator holds the secret, so 2FA flips on, recovery codes are minted
// (shown once), and every existing session is revoked — the next login
// exercises the new flow.
func (h *Handler) Verify2FA(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	var req totpCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("code is required"))
		return
	}
	// Session-only, by the session's own id (handlers_reauth.go): an API
	// token must not be able to finish an enrollment on its creator's account.
	admin := h.loadSessionAccount(c, db)
	if admin == nil {
		return
	}
	// Re-verifying an ENROLLED account would re-mint (replace) its recovery
	// codes on a session alone; like Setup2FA, refuse — disable first.
	if admin.TOTPEnabled {
		c.JSON(http.StatusConflict, response.Error("Two-factor authentication is already enabled. Disable it first (password + current code) to re-enroll."))
		return
	}
	// The row holds the secret encrypted; an empty decryption (nothing staged,
	// or the key is unavailable) validates no code — fail closed.
	secret := db.DecryptField(admin.TOTPSecret)
	if secret == "" {
		c.JSON(http.StatusBadRequest, response.Error("No pending 2FA setup — run setup first"))
		return
	}
	// M-2: rate-limit the code verification per account like every other re-auth
	// step — a TOTP code is only 6 digits, so guessing must be bounded even
	// though codes rotate every 30 s.
	if !h.reauth.Allow(admin.ID) {
		c.JSON(http.StatusTooManyRequests, response.Error(reauthLimitedMsg))
		return
	}
	if !validateTOTPCode(req.Code, secret) {
		c.JSON(http.StatusBadRequest, response.Error("Invalid code — check your authenticator app"))
		return
	}
	if !h.authManager.MarkTOTPSlotUsed(admin.ID, req.Code) {
		c.JSON(http.StatusBadRequest, response.Error(totpCodeAlreadyUsedMsg))
		return
	}

	codes, err := newRecoveryCodes(recoveryCodeCount)
	if err != nil {
		httputil.InternalError(c, "Failed to generate recovery codes", err)
		return
	}
	hashes := make([]string, len(codes))
	for i, code := range codes {
		hashes[i] = database.HashAPIToken(code)
	}
	if err := db.ReplaceRecoveryCodes(admin.ID, hashes); err != nil {
		httputil.InternalError(c, "Failed to store recovery codes", err)
		return
	}
	// admin.TOTPSecret is the stored ciphertext — written back as is.
	if err := db.SetAdminTOTP(admin.ID, admin.TOTPSecret, true); err != nil {
		httputil.InternalError(c, "Failed to enable 2FA", err)
		return
	}
	// Revoke existing sessions — the user re-authenticates with the new flow.
	if err := db.IncrementAdminTokenVersion(admin.ID); err != nil {
		log.Printf("Failed to bump token version after 2FA enable: %v", err)
	}
	c.JSON(http.StatusOK, response.Success(gin.H{
		"enabled": true,
		// Shown once; only hashes are stored.
		"recovery_codes": codes,
		"message":        "Two-factor authentication enabled. You will be asked to log in again.",
	}))
}

type totpDisableRequest struct {
	Password string `json:"password" binding:"required"`
	Code     string `json:"code" binding:"required,min=6,max=32"`
}

// Disable2FA turns 2FA off for the calling account. Requires BOTH the
// password and a current code (or recovery code) — possession of a session
// alone is not enough to strip the second factor.
func (h *Handler) Disable2FA(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	var req totpDisableRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("password and code are required"))
		return
	}
	// Session-only, rate-limited, by the session's own id (handlers_reauth.go).
	admin := h.reauthPassword(c, db, req.Password, "Password is incorrect")
	if admin == nil {
		return
	}
	// Shared replay guard: a code already spent on login (or any other TOTP
	// action) within its validity window is not accepted here. (Not
	// reauthTOTP: a recovery code is accepted here, and nothing is owed when
	// 2FA is not enabled.)
	codeOK := validateTOTPCode(req.Code, db.DecryptField(admin.TOTPSecret))
	if codeOK && !h.authManager.MarkTOTPSlotUsed(admin.ID, req.Code) {
		c.JSON(http.StatusForbidden, response.Error(totpCodeAlreadyUsedMsg))
		return
	}
	if !codeOK {
		used, cerr := db.ConsumeRecoveryCode(admin.ID, database.HashAPIToken(req.Code))
		if cerr != nil {
			httputil.InternalError(c, "Failed to verify code", cerr)
			return
		}
		codeOK = used
	}
	if !codeOK {
		c.JSON(http.StatusForbidden, response.Error("Invalid code"))
		return
	}
	if err := db.ClearAdminTOTP(admin.ID); err != nil {
		httputil.InternalError(c, "Failed to disable 2FA", err)
		return
	}
	if err := db.IncrementAdminTokenVersion(admin.ID); err != nil {
		log.Printf("Failed to bump token version after 2FA disable: %v", err)
	}
	c.JSON(http.StatusOK, response.Success(gin.H{"enabled": false}))
}

// ResetUser2FA (admin-only) clears another account's 2FA — the recovery path
// when an operator loses both the authenticator and the recovery codes — and
// deletes all of its passkeys (D-RESET).
func (h *Handler) ResetUser2FA(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, _, ok := h.loadUserParam(c)
	if !ok {
		return
	}
	// D-RESET: one transaction clears TOTP + recovery codes, deletes every
	// passkey and bumps token_version.
	if _, err := db.ResetAdminCredentials(id, database.AdminReset{ClearTOTP: true}); err != nil {
		httputil.InternalError(c, "Failed to reset 2FA", err)
		return
	}
	h.discardRegistration(id)
	c.JSON(http.StatusOK, response.Success(gin.H{"reset": id}))
}
