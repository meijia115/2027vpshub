package app

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func panelTOTPCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1, Skew: 0,
	})
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	return code
}

func wrongPanelTOTPCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code := panelTOTPCode(t, secret, at)
	last := code[len(code)-1]
	replacement := byte('0')
	if last == '0' {
		replacement = '1'
	}
	return code[:len(code)-1] + string(replacement)
}

func recoveryStrings(t *testing.T, response apiResponse) []string {
	t.Helper()
	values, ok := response.data["recovery_codes"].([]any)
	if !ok {
		t.Fatalf("response has no recovery_codes array: %s", response.body)
	}
	codes := make([]string, 0, len(values))
	for _, value := range values {
		code, ok := value.(string)
		if !ok {
			t.Fatalf("non-string recovery code in response: %#v", value)
		}
		codes = append(codes, code)
	}
	return codes
}

func normalizeDisplayedRecovery(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
}

func requireNoActiveCookie(t *testing.T, response apiResponse, name string) {
	t.Helper()
	if cookie := response.cookie(name); cookie != nil && cookie.Value != "" && cookie.MaxAge >= 0 {
		t.Fatalf("response still carries an active %s cookie: value-length=%d max-age=%d", name, len(cookie.Value), cookie.MaxAge)
	}
}

func addSensitive(store *[]string, values ...string) {
	for _, value := range values {
		if len(value) >= 6 {
			*store = append(*store, value)
		}
	}
}

func addRecoverySecrets(store *[]string, codes []string) {
	for _, code := range codes {
		addSensitive(store, code, normalizeDisplayedRecovery(code))
	}
}

func addResponseSecrets(store *[]string, response apiResponse) {
	for _, cookie := range response.cookies {
		addSensitive(store, cookie.Value)
	}
}

// TestRealHTTPM2AcceptanceFlow exercises the complete M2 story over real TCP
// HTTP: local initialization, browser-like cookie jar, anonymous CSRF,
// password login, pending/confirmed TOTP, password+TOTP login, recovery-code
// single use, password change, recovery regeneration, disable, and log/DB
// plaintext checks.
func TestRealHTTPM2AcceptanceFlow(t *testing.T) {
	panel := newTestPanel(t, func(cfg *testPanelConfig) {
		cfg.mutate = func(policy *auth.SecurityPolicy) {
			// The story deliberately includes many wrong-secret checks. Keep
			// this instance's lockout threshold above that cumulative count;
			// temporary lockout itself is tested separately with a low threshold.
			policy.LockoutThreshold = 15
		}
	})
	b := newBrowser(t, panel)
	var logsSensitive []string
	var storageSensitive []string
	const wrongPassword = "Wrong-Password-99!"
	const newPassword = "New-Correct-Horse-77!"
	addSensitive(&logsSensitive, testPanelPassword, wrongPassword, newPassword)
	addSensitive(&storageSensitive, testPanelPassword, wrongPassword, newPassword)

	// Unknown paths and the root do not reveal or serve the panel UI.
	requireStatus(t, b.raw(http.MethodGet, "/", nil, "", nil), http.StatusNotFound)
	requireStatus(t, b.raw(http.MethodGet, panel.prefix+"-guess/", nil, "", nil), http.StatusNotFound)
	ui := b.raw(http.MethodGet, panel.prefix+"/", nil, "", nil)
	requireStatus(t, ui, http.StatusOK)
	if !strings.Contains(string(ui.body), "中文登录页标记") {
		t.Fatal("configured entry did not serve the embedded login UI")
	}
	if ui.header.Get("Cache-Control") != "no-cache" || ui.header.Get("X-Frame-Options") != "DENY" ||
		!strings.Contains(ui.header.Get("Content-Security-Policy"), "default-src 'self'") ||
		ui.header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("entry UI security/cache headers are incomplete: %v", ui.header)
	}

	// Every protected API is denied before authentication, including unknown
	// paths, so an anonymous caller cannot probe authenticated routes.
	requireErrorCode(t, b.do(http.MethodGet, "session", nil, nil), http.StatusUnauthorized, auth.CodeUnauthorized)
	for _, rest := range []string{"auth/logout", "security/password", "security/totp/setup", "security/totp/confirm",
		"security/totp/disable", "security/recovery-codes/regenerate", "unknown-endpoint"} {
		response := b.do(http.MethodPost, rest, map[string]any{}, nil)
		requireErrorCode(t, response, http.StatusUnauthorized, auth.CodeUnauthorized)
	}

	contextResponse := b.context()
	requireStatus(t, contextResponse, http.StatusOK)
	if contextResponse.header.Get("Cache-Control") != "no-store" {
		t.Fatal("auth context response is cacheable")
	}
	preauth := contextResponse.cookie(preauthCookieName)
	if preauth == nil || preauth.Value != b.csrf || !preauth.HttpOnly || preauth.SameSite != http.SameSiteStrictMode ||
		preauth.Path != panel.prefix+"/api/auth" || preauth.MaxAge != 1800 || preauth.Secure {
		t.Fatalf("unexpected pre-auth cookie: %+v", preauth)
	}
	addSensitive(&logsSensitive, preauth.Value)

	// Login mutations reject missing/wrong CSRF, foreign origins, absent
	// Origin/Referer, and explicitly cross-site browser requests.
	noCSRF := b.do(http.MethodPost, "auth/login", map[string]string{"username": testPanelUsername, "password": testPanelPassword}, func(r *http.Request) {
		r.Header.Del(csrfHeaderName)
	})
	requireErrorCode(t, noCSRF, http.StatusForbidden, "csrf_invalid")
	wrongCSRF := b.do(http.MethodPost, "auth/login", map[string]string{"username": testPanelUsername, "password": testPanelPassword}, func(r *http.Request) {
		r.Header.Set(csrfHeaderName, "not-the-csrf-token")
	})
	requireErrorCode(t, wrongCSRF, http.StatusForbidden, "csrf_invalid")
	foreignOrigin := b.do(http.MethodPost, "auth/login", map[string]string{"username": testPanelUsername, "password": testPanelPassword}, func(r *http.Request) {
		r.Header.Set("Origin", "https://attacker.example")
	})
	requireErrorCode(t, foreignOrigin, http.StatusForbidden, "origin_invalid")
	missingOrigin := b.do(http.MethodPost, "auth/login", map[string]string{"username": testPanelUsername, "password": testPanelPassword}, func(r *http.Request) {
		r.Header.Del("Origin")
	})
	requireErrorCode(t, missingOrigin, http.StatusForbidden, "origin_invalid")
	crossSite := b.do(http.MethodPost, "auth/login", map[string]string{"username": testPanelUsername, "password": testPanelPassword}, func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	})
	requireErrorCode(t, crossSite, http.StatusForbidden, "origin_invalid")
	requireErrorCode(t, b.do(http.MethodGet, "session", nil, nil), http.StatusUnauthorized, auth.CodeUnauthorized)

	// Referer is accepted as the fallback origin proof when Origin is absent.
	wrongPasswordResponse := b.do(http.MethodPost, "auth/login", map[string]string{"username": testPanelUsername, "password": wrongPassword}, func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Set("Referer", b.origin+panel.prefix+"/")
	})
	requireErrorCode(t, wrongPasswordResponse, http.StatusUnauthorized, auth.CodeInvalidCredentials)
	unknownAccount := b.login("no-such-account", wrongPassword)
	requireErrorCode(t, unknownAccount, http.StatusUnauthorized, auth.CodeInvalidCredentials)
	if !bytes.Equal(wrongPasswordResponse.body, unknownAccount.body) {
		t.Fatalf("wrong password and unknown account responses differ: %q vs %q", wrongPasswordResponse.body, unknownAccount.body)
	}
	addSensitive(&logsSensitive, wrongPassword)

	// Correct password creates a fresh session with strict cookie attributes.
	loginResponse := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, loginResponse, http.StatusOK)
	if ok, _ := loginResponse.data["ok"].(bool); !ok {
		t.Fatalf("login response missing ok: %s", loginResponse.body)
	}
	if requires, _ := loginResponse.data["requires_totp"].(bool); requires {
		t.Fatalf("password-only login unexpectedly requested TOTP: %s", loginResponse.body)
	}
	addResponseSecrets(&logsSensitive, loginResponse)
	sessionCookie := loginResponse.cookie(sessionCookieName)
	if sessionCookie == nil || sessionCookie.Value == "" || !sessionCookie.HttpOnly || sessionCookie.Secure ||
		sessionCookie.SameSite != http.SameSiteStrictMode || sessionCookie.Path != panel.prefix+"/api" || sessionCookie.MaxAge != 3600 {
		t.Fatalf("unexpected session cookie: %+v", sessionCookie)
	}
	if strings.Contains(string(loginResponse.body), sessionCookie.Value) {
		t.Fatal("session token was echoed in the JSON response body")
	}
	addSensitive(&logsSensitive, sessionCookie.Value)
	sessionResponse := requireSessionOK(t, b)
	if sessionResponse.data["username"] != testPanelUsername || sessionResponse.data["totp_enabled"] != false ||
		sessionResponse.data["totp_pending"] != false || sessionResponse.data["recovery_codes_remaining"] != float64(0) ||
		sessionResponse.data["idle_timeout_seconds"] != float64(300) || sessionResponse.data["absolute_timeout_seconds"] != float64(3600) {
		t.Fatalf("unexpected initial session overview: %s", sessionResponse.body)
	}
	if b.csrf == "" || b.csrf == sessionCookie.Value {
		t.Fatal("session CSRF token is missing or equals the session cookie secret")
	}
	addSensitive(&logsSensitive, b.csrf)
	if sessionResponse.header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(sessionResponse.header.Get("Content-Security-Policy"), "default-src 'self'") ||
		sessionResponse.header.Get("X-Content-Type-Options") != "nosniff" || sessionResponse.header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("API response is missing security/cache headers")
	}

	// Authenticated mutations enforce session CSRF and same-origin uniformly.
	noSessionCSRF := b.do(http.MethodPost, "auth/logout", map[string]any{}, func(r *http.Request) { r.Header.Del(csrfHeaderName) })
	requireErrorCode(t, noSessionCSRF, http.StatusForbidden, "csrf_invalid")
	wrongSessionCSRF := b.do(http.MethodPost, "auth/logout", map[string]any{}, func(r *http.Request) { r.Header.Set(csrfHeaderName, "wrong-session-csrf") })
	requireErrorCode(t, wrongSessionCSRF, http.StatusForbidden, "csrf_invalid")
	foreignSessionOrigin := b.do(http.MethodPost, "auth/logout", map[string]any{}, func(r *http.Request) { r.Header.Set("Origin", "http://attacker.example") })
	requireErrorCode(t, foreignSessionOrigin, http.StatusForbidden, "origin_invalid")
	requireStatus(t, b.session(), http.StatusOK)
	unknownNoCSRF := b.do(http.MethodPost, "unknown-endpoint", map[string]any{}, func(r *http.Request) { r.Header.Del(csrfHeaderName) })
	requireErrorCode(t, unknownNoCSRF, http.StatusForbidden, "csrf_invalid")
	requireErrorCode(t, b.do(http.MethodPost, "unknown-endpoint", map[string]any{}, nil), http.StatusNotFound, "not_found")
	wrongMethod := b.do(http.MethodGet, "auth/logout", nil, nil)
	requireErrorCode(t, wrongMethod, http.StatusMethodNotAllowed, "method_not_allowed")
	if wrongMethod.header.Get("Allow") != http.MethodPost {
		t.Fatalf("Allow header = %q, want POST", wrongMethod.header.Get("Allow"))
	}

	// JSON-only requests: wrong Content-Type, malformed JSON, unknown fields,
	// trailing values, and oversized bodies are rejected without mutation.
	passwordPath := panel.prefix + "/api/security/password"
	withSessionCSRF := func(r *http.Request) {
		r.Header.Set("Origin", b.origin)
		r.Header.Set(csrfHeaderName, b.csrf)
	}
	requireErrorCode(t, b.raw(http.MethodPost, passwordPath, strings.NewReader(`{"current_password":"x","new_password":"y"}`), "text/plain; charset=utf-8", withSessionCSRF), http.StatusUnsupportedMediaType, auth.CodeInvalidRequest)
	requireErrorCode(t, b.raw(http.MethodPost, passwordPath, strings.NewReader(`{"current_password":`), "application/json", withSessionCSRF), http.StatusBadRequest, auth.CodeInvalidRequest)
	requireErrorCode(t, b.raw(http.MethodPost, passwordPath, strings.NewReader(`{"current_password":"x","new_password":"y","unexpected":"z"}`), "application/json", withSessionCSRF), http.StatusBadRequest, auth.CodeInvalidRequest)
	requireErrorCode(t, b.raw(http.MethodPost, passwordPath, strings.NewReader(`{"current_password":"x","new_password":"y"} {}`), "application/json", withSessionCSRF), http.StatusBadRequest, auth.CodeInvalidRequest)
	requireErrorCode(t, b.raw(http.MethodPost, passwordPath, strings.NewReader(strings.Repeat("A", maxJSONBodyBytes+100)), "application/json", withSessionCSRF), http.StatusBadRequest, auth.CodeInvalidRequest)
	requireStatus(t, b.session(), http.StatusOK)

	// TOTP setup requires the current password; a wrong one changes nothing.
	wrongSetup := b.do(http.MethodPost, "security/totp/setup", map[string]string{"password": wrongPassword}, nil)
	requireErrorCode(t, wrongSetup, http.StatusBadRequest, auth.CodeCurrentPasswordInvalid)
	if after := requireSessionOK(t, b); after.data["totp_enabled"] != false || after.data["totp_pending"] != false {
		t.Fatal("wrong re-authentication created pending TOTP state")
	}
	setupResponse := b.do(http.MethodPost, "security/totp/setup", map[string]string{"password": testPanelPassword}, nil)
	requireStatus(t, setupResponse, http.StatusOK)
	if setupResponse.header.Get("Cache-Control") != "no-store" {
		t.Fatal("TOTP setup response is cacheable")
	}
	secret, _ := setupResponse.data["secret"].(string)
	uri, _ := setupResponse.data["otpauth_uri"].(string)
	qr, _ := setupResponse.data["qr_data_url"].(string)
	if len(secret) != 32 || !strings.HasPrefix(uri, "otpauth://totp/") || !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("unexpected TOTP setup response: secret-len=%d uri=%q qr-len=%d", len(secret), uri, len(qr))
	}
	if strings.Contains(string(setupResponse.body), testPanelPassword) {
		t.Fatal("TOTP setup response echoed the current password")
	}
	addSensitive(&logsSensitive, secret)
	addSensitive(&storageSensitive, secret)
	pendingOverview := requireSessionOK(t, b)
	if pendingOverview.data["totp_enabled"] != false || pendingOverview.data["totp_pending"] != true {
		t.Fatalf("unconfirmed setup was treated as enabled: %s", pendingOverview.body)
	}

	// A second independent browser can still log in with password only while
	// the first browser's TOTP setup is pending.
	secondBrowser := newBrowser(t, panel)
	pendingLogin := secondBrowser.login(testPanelUsername, testPanelPassword)
	requireStatus(t, pendingLogin, http.StatusOK)
	if pending, _ := pendingLogin.data["requires_totp"].(bool); pending {
		t.Fatal("pending TOTP locked out password-only login")
	}
	pendingSession := requireSessionOK(t, secondBrowser)
	if pendingSession.data["totp_enabled"] != false {
		t.Fatal("second browser saw pending TOTP as enabled")
	}
	requireStatus(t, secondBrowser.logout(), http.StatusOK)

	// Confirming with a wrong code does not enable TOTP or create recovery codes.
	wrongConfirm := b.do(http.MethodPost, "security/totp/confirm", map[string]string{"code": wrongPanelTOTPCode(t, secret, panel.clock.Now())}, nil)
	requireErrorCode(t, wrongConfirm, http.StatusBadRequest, auth.CodeSecondFactorInvalid)
	stillPending := requireSessionOK(t, b)
	if stillPending.data["totp_enabled"] != false || stillPending.data["recovery_codes_remaining"] != float64(0) {
		t.Fatal("wrong confirmation code enabled TOTP or generated recovery codes")
	}
	confirmCode := panelTOTPCode(t, secret, panel.clock.Now())
	confirmResponse := b.do(http.MethodPost, "security/totp/confirm", map[string]string{"code": confirmCode}, nil)
	requireStatus(t, confirmResponse, http.StatusOK)
	recoveryCodes := recoveryStrings(t, confirmResponse)
	if len(recoveryCodes) != 10 {
		t.Fatalf("recovery code count = %d, want 10", len(recoveryCodes))
	}
	addSensitive(&logsSensitive, confirmCode)
	addRecoverySecrets(&logsSensitive, recoveryCodes)
	addRecoverySecrets(&storageSensitive, recoveryCodes)
	enabledOverview := requireSessionOK(t, b)
	if enabledOverview.data["totp_enabled"] != true || enabledOverview.data["totp_pending"] != false || enabledOverview.data["recovery_codes_remaining"] != float64(10) {
		t.Fatalf("TOTP was not enabled after confirmation: %s", enabledOverview.body)
	}

	// Normal logout revokes the server session; the old cookie no longer works.
	oldSessionToken := sessionCookie.Value
	logoutResponse := b.logout()
	requireStatus(t, logoutResponse, http.StatusOK)
	requireNoActiveCookie(t, logoutResponse, sessionCookieName)
	requireErrorCode(t, b.do(http.MethodGet, "session", nil, nil), http.StatusUnauthorized, auth.CodeUnauthorized)
	replayedOldCookie := b.raw(http.MethodGet, panel.prefix+"/api/session", nil, "", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: oldSessionToken})
	})
	requireErrorCode(t, replayedOldCookie, http.StatusUnauthorized, auth.CodeUnauthorized)

	// Password login now returns only a short-lived HttpOnly challenge cookie.
	secondLogin := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, secondLogin, http.StatusOK)
	if requires, _ := secondLogin.data["requires_totp"].(bool); !requires {
		t.Fatalf("2FA-enabled login did not require TOTP: %s", secondLogin.body)
	}
	addResponseSecrets(&logsSensitive, secondLogin)
	challengeCookie := secondLogin.cookie(loginCookieName)
	if challengeCookie == nil || challengeCookie.Value == "" || !challengeCookie.HttpOnly || challengeCookie.Secure ||
		challengeCookie.SameSite != http.SameSiteStrictMode || challengeCookie.Path != panel.prefix+"/api/auth" || challengeCookie.MaxAge != 300 {
		t.Fatalf("unexpected login challenge cookie: %+v", challengeCookie)
	}
	if secondLogin.cookie(sessionCookieName) != nil && secondLogin.cookie(sessionCookieName).Value != "" && secondLogin.cookie(sessionCookieName).MaxAge >= 0 {
		t.Fatal("password-only first step issued an active session cookie")
	}
	addSensitive(&logsSensitive, challengeCookie.Value)
	requireErrorCode(t, b.do(http.MethodGet, "session", nil, nil), http.StatusUnauthorized, auth.CodeUnauthorized)
	noCSRFSecondFactor := b.do(http.MethodPost, "auth/totp", map[string]string{"code": confirmCode}, func(r *http.Request) { r.Header.Del(csrfHeaderName) })
	requireErrorCode(t, noCSRFSecondFactor, http.StatusForbidden, "csrf_invalid")
	requireErrorCode(t, b.do(http.MethodGet, "session", nil, nil), http.StatusUnauthorized, auth.CodeUnauthorized)
	// Reusing the confirmation code inside the same validity window is rejected.
	replay := b.secondFactor(confirmCode)
	requireErrorCode(t, replay, http.StatusUnauthorized, auth.CodeTOTPInvalid)
	requireErrorCode(t, b.do(http.MethodGet, "session", nil, nil), http.StatusUnauthorized, auth.CodeUnauthorized)
	panel.clock.Advance(30 * time.Second)
	nextCode := panelTOTPCode(t, secret, panel.clock.Now())
	totpLogin := b.secondFactor(nextCode)
	requireStatus(t, totpLogin, http.StatusOK)
	if used, _ := totpLogin.data["used_recovery_code"].(bool); used {
		t.Fatal("TOTP login was reported as recovery-code login")
	}
	addSensitive(&logsSensitive, nextCode)
	addResponseSecrets(&logsSensitive, totpLogin)
	requireNoActiveCookie(t, totpLogin, loginCookieName)
	afterTOTP := requireSessionOK(t, b)
	if afterTOTP.data["totp_enabled"] != true || afterTOTP.data["recovery_codes_remaining"] != float64(10) {
		t.Fatalf("unexpected session after TOTP login: %s", afterTOTP.body)
	}
	addSensitive(&logsSensitive, b.csrf)
	requireStatus(t, b.logout(), http.StatusOK)

	// Recovery code login works once, reports remaining count, and a reused
	// code fails before another unused code completes the same challenge.
	thirdLogin := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, thirdLogin, http.StatusOK)
	if requires, _ := thirdLogin.data["requires_totp"].(bool); !requires {
		t.Fatal("2FA-enabled login skipped challenge for recovery-code test")
	}
	addResponseSecrets(&logsSensitive, thirdLogin)
	recoveryLogin := b.secondFactor(recoveryCodes[0])
	requireStatus(t, recoveryLogin, http.StatusOK)
	if used, _ := recoveryLogin.data["used_recovery_code"].(bool); !used || recoveryLogin.data["remaining_recovery_codes"] != float64(9) {
		t.Fatalf("unexpected first recovery-code login: %s", recoveryLogin.body)
	}
	addResponseSecrets(&logsSensitive, recoveryLogin)
	recoverySession := requireSessionOK(t, b)
	if recoverySession.data["recovery_codes_remaining"] != float64(9) {
		t.Fatalf("session overview remaining recovery codes = %v, want 9", recoverySession.data["recovery_codes_remaining"])
	}
	addSensitive(&logsSensitive, b.csrf)
	requireStatus(t, b.logout(), http.StatusOK)
	fourthLogin := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, fourthLogin, http.StatusOK)
	addResponseSecrets(&logsSensitive, fourthLogin)
	recoveryReuse := b.secondFactor(recoveryCodes[0])
	requireErrorCode(t, recoveryReuse, http.StatusUnauthorized, auth.CodeTOTPInvalid)
	recoveryLogin2 := b.secondFactor(recoveryCodes[1])
	requireStatus(t, recoveryLogin2, http.StatusOK)
	if used, _ := recoveryLogin2.data["used_recovery_code"].(bool); !used || recoveryLogin2.data["remaining_recovery_codes"] != float64(8) {
		t.Fatalf("unexpected second recovery-code login: %s", recoveryLogin2.body)
	}
	addResponseSecrets(&logsSensitive, recoveryLogin2)
	recoveryOverview := requireSessionOK(t, b)
	if recoveryOverview.data["recovery_codes_remaining"] != float64(8) {
		t.Fatalf("remaining recovery codes = %v, want 8", recoveryOverview.data["recovery_codes_remaining"])
	}
	addSensitive(&logsSensitive, b.csrf)

	// Password change requires the current password, revokes this browser's
	// session, rejects the old password, and requires the new password + TOTP.
	requireErrorCode(t, b.do(http.MethodPost, "security/password", map[string]string{"current_password": wrongPassword, "new_password": newPassword}, nil),
		http.StatusBadRequest, auth.CodeCurrentPasswordInvalid)
	requireStatus(t, b.session(), http.StatusOK)
	changeResponse := b.do(http.MethodPost, "security/password", map[string]string{"current_password": testPanelPassword, "new_password": newPassword}, nil)
	requireStatus(t, changeResponse, http.StatusOK)
	if relogin, _ := changeResponse.data["relogin_required"].(bool); !relogin {
		t.Fatalf("password change response did not require re-login: %s", changeResponse.body)
	}
	requireNoActiveCookie(t, changeResponse, sessionCookieName)
	b.csrf = ""
	requireErrorCode(t, b.do(http.MethodGet, "session", nil, nil), http.StatusUnauthorized, auth.CodeUnauthorized)
	oldPasswordLogin := b.login(testPanelUsername, testPanelPassword)
	requireErrorCode(t, oldPasswordLogin, http.StatusUnauthorized, auth.CodeInvalidCredentials)
	newPasswordLogin := b.login(testPanelUsername, newPassword)
	requireStatus(t, newPasswordLogin, http.StatusOK)
	if requires, _ := newPasswordLogin.data["requires_totp"].(bool); !requires {
		t.Fatal("password change disabled TOTP or skipped second factor")
	}
	addResponseSecrets(&logsSensitive, newPasswordLogin)
	panel.clock.Advance(30 * time.Second)
	afterChangeCode := panelTOTPCode(t, secret, panel.clock.Now())
	afterChangeLogin := b.secondFactor(afterChangeCode)
	requireStatus(t, afterChangeLogin, http.StatusOK)
	addSensitive(&logsSensitive, afterChangeCode)
	addResponseSecrets(&logsSensitive, afterChangeLogin)
	requireSessionOK(t, b)
	addSensitive(&logsSensitive, b.csrf)

	// Regenerating recovery codes re-verifies password + second factor, shows
	// the new set once, invalidates the old set, and keeps the caller's session.
	requireErrorCode(t, b.do(http.MethodPost, "security/recovery-codes/regenerate", map[string]string{"password": wrongPassword, "code": afterChangeCode}, nil),
		http.StatusBadRequest, auth.CodeCurrentPasswordInvalid)
	requireErrorCode(t, b.do(http.MethodPost, "security/recovery-codes/regenerate", map[string]string{"password": newPassword, "code": wrongPanelTOTPCode(t, secret, panel.clock.Now())}, nil),
		http.StatusBadRequest, auth.CodeSecondFactorInvalid)
	panel.clock.Advance(30 * time.Second)
	regenCode := panelTOTPCode(t, secret, panel.clock.Now())
	regenResponse := b.do(http.MethodPost, "security/recovery-codes/regenerate", map[string]string{"password": newPassword, "code": regenCode}, nil)
	requireStatus(t, regenResponse, http.StatusOK)
	newRecoveryCodes := recoveryStrings(t, regenResponse)
	if len(newRecoveryCodes) != 10 {
		t.Fatalf("regenerated recovery code count = %d, want 10", len(newRecoveryCodes))
	}
	addSensitive(&logsSensitive, regenCode)
	addRecoverySecrets(&logsSensitive, newRecoveryCodes)
	addRecoverySecrets(&storageSensitive, newRecoveryCodes)
	if overview := requireSessionOK(t, b); overview.data["recovery_codes_remaining"] != float64(10) {
		t.Fatalf("remaining recovery codes after regeneration = %v, want 10", overview.data["recovery_codes_remaining"])
	}
	requireStatus(t, b.logout(), http.StatusOK)
	fifthLogin := b.login(testPanelUsername, newPassword)
	requireStatus(t, fifthLogin, http.StatusOK)
	if requires, _ := fifthLogin.data["requires_totp"].(bool); !requires {
		t.Fatal("new password login skipped TOTP before regeneration check")
	}
	addResponseSecrets(&logsSensitive, fifthLogin)
	oldRecovery := b.secondFactor(recoveryCodes[2])
	requireErrorCode(t, oldRecovery, http.StatusUnauthorized, auth.CodeTOTPInvalid)
	newRecovery := b.secondFactor(newRecoveryCodes[0])
	requireStatus(t, newRecovery, http.StatusOK)
	if used, _ := newRecovery.data["used_recovery_code"].(bool); !used || newRecovery.data["remaining_recovery_codes"] != float64(9) {
		t.Fatalf("new recovery code did not work with remaining 9: %s", newRecovery.body)
	}
	addResponseSecrets(&logsSensitive, newRecovery)
	requireSessionOK(t, b)
	addSensitive(&logsSensitive, b.csrf)

	// Disabling TOTP requires password + current second factor, clears all
	// TOTP/recovery material and sessions, and restores password-only login.
	requireErrorCode(t, b.do(http.MethodPost, "security/totp/disable", map[string]string{"password": wrongPassword, "code": wrongPanelTOTPCode(t, secret, panel.clock.Now())}, nil),
		http.StatusBadRequest, auth.CodeCurrentPasswordInvalid)
	requireErrorCode(t, b.do(http.MethodPost, "security/totp/disable", map[string]string{"password": newPassword, "code": wrongPanelTOTPCode(t, secret, panel.clock.Now())}, nil),
		http.StatusBadRequest, auth.CodeSecondFactorInvalid)
	panel.clock.Advance(30 * time.Second)
	disableCode := panelTOTPCode(t, secret, panel.clock.Now())
	disableResponse := b.do(http.MethodPost, "security/totp/disable", map[string]string{"password": newPassword, "code": disableCode}, nil)
	requireStatus(t, disableResponse, http.StatusOK)
	if relogin, _ := disableResponse.data["relogin_required"].(bool); !relogin {
		t.Fatalf("disable response did not require re-login: %s", disableResponse.body)
	}
	addSensitive(&logsSensitive, disableCode)
	requireNoActiveCookie(t, disableResponse, sessionCookieName)
	b.csrf = ""
	requireErrorCode(t, b.do(http.MethodGet, "session", nil, nil), http.StatusUnauthorized, auth.CodeUnauthorized)
	finalLogin := b.login(testPanelUsername, newPassword)
	requireStatus(t, finalLogin, http.StatusOK)
	if requires, _ := finalLogin.data["requires_totp"].(bool); requires {
		t.Fatalf("TOTP still required after disable: %s", finalLogin.body)
	}
	addResponseSecrets(&logsSensitive, finalLogin)
	finalOverview := requireSessionOK(t, b)
	if finalOverview.data["totp_enabled"] != false || finalOverview.data["totp_pending"] != false || finalOverview.data["recovery_codes_remaining"] != float64(0) {
		t.Fatalf("2FA material still present after disable: %s", finalOverview.body)
	}
	addSensitive(&logsSensitive, b.csrf)
	targetURL, _ := url.Parse(b.origin)
	for _, cookie := range b.client.Jar.Cookies(targetURL) {
		addSensitive(&logsSensitive, cookie.Value)
	}
	requireStatus(t, b.logout(), http.StatusOK)

	// Structured request/audit logs must omit the entry path, query strings,
	// unknown paths, and every password/hash/token/TOTP/recovery secret.
	logText := panel.logs.String()
	if strings.Contains(logText, panel.entry) {
		t.Fatal("configured entry path leaked into structured logs")
	}
	if !strings.Contains(logText, "/{entry}/api/auth/login") || !strings.Contains(logText, "security audit") {
		t.Fatal("expected redacted request logs and structured security audit events are missing")
	}
	for _, secret := range logsSensitive {
		if len(secret) < 6 {
			continue
		}
		if strings.Contains(logText, secret) {
			t.Fatalf("sensitive value (length %d) leaked into structured logs", len(secret))
		}
	}
	// Raw database/WAL bytes must not contain long plaintext secrets either.
	var storage bytes.Buffer
	for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
		path := filepath.Join(panel.dataDir, name)
		data, err := os.ReadFile(path)
		if err == nil {
			storage.Write(data)
		} else if !os.IsNotExist(err) {
			t.Fatalf("read %s: %v", path, err)
		}
	}
	for _, secret := range storageSensitive {
		if len(secret) < 16 {
			continue
		}
		if bytes.Contains(storage.Bytes(), []byte(secret)) {
			t.Fatalf("long sensitive value (length %d) found in plaintext database/WAL bytes", len(secret))
		}
	}
}
