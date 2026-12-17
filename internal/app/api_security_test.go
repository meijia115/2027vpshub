package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
)

func TestEveryProtectedMutationRequiresSessionCSRFAndSameOrigin(t *testing.T) {
	panel := newTestPanel(t, nil)
	b := newBrowser(t, panel)
	login := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, login, http.StatusOK)
	requireSessionOK(t, b)
	originalCSRF := b.csrf
	operations := []struct {
		rest    string
		payload map[string]string
	}{
		{"auth/logout", map[string]string{}},
		{"security/password", map[string]string{"current_password": testPanelPassword, "new_password": "New-Correct-Horse-77!"}},
		{"security/totp/setup", map[string]string{"password": testPanelPassword}},
		{"security/totp/confirm", map[string]string{"code": "000000"}},
		{"security/totp/disable", map[string]string{"password": testPanelPassword, "code": "000000"}},
		{"security/recovery-codes/regenerate", map[string]string{"password": testPanelPassword, "code": "000000"}},
	}
	for _, operation := range operations {
		t.Run(operation.rest, func(t *testing.T) {
			missing := b.do(http.MethodPost, operation.rest, operation.payload, func(r *http.Request) {
				r.Header.Del(csrfHeaderName)
			})
			requireErrorCode(t, missing, http.StatusForbidden, "csrf_invalid")
			wrong := b.do(http.MethodPost, operation.rest, operation.payload, func(r *http.Request) {
				r.Header.Set(csrfHeaderName, "wrong-csrf")
			})
			requireErrorCode(t, wrong, http.StatusForbidden, "csrf_invalid")
			noOrigin := b.do(http.MethodPost, operation.rest, operation.payload, func(r *http.Request) {
				r.Header.Del("Origin")
				r.Header.Del("Referer")
			})
			requireErrorCode(t, noOrigin, http.StatusForbidden, "origin_invalid")
			foreign := b.do(http.MethodPost, operation.rest, operation.payload, func(r *http.Request) {
				r.Header.Set("Origin", "http://attacker.test")
			})
			requireErrorCode(t, foreign, http.StatusForbidden, "origin_invalid")
			sameSite := b.do(http.MethodPost, operation.rest, operation.payload, func(r *http.Request) {
				r.Header.Set("Sec-Fetch-Site", "same-site")
			})
			requireErrorCode(t, sameSite, http.StatusForbidden, "origin_invalid")
			b.csrf = originalCSRF
		})
	}
	// None of the rejected requests changed the account, session, or 2FA state.
	session := requireSessionOK(t, b)
	if session.data["totp_enabled"] != false || session.data["totp_pending"] != false || session.data["recovery_codes_remaining"] != float64(0) {
		t.Fatalf("rejected mutations changed security state: %s", session.body)
	}
	if _, err := panel.svc.Login(t.Context(), testPanelUsername, testPanelPassword, "203.0.113.200", ""); err != nil {
		t.Fatalf("rejected mutations changed the password: %v", err)
	}

	// Public second-factor login uses the same pre-auth CSRF and origin rules.
	noCSRF := b.do(http.MethodPost, "auth/totp", map[string]string{"code": "000000"}, func(r *http.Request) {
		if b.csrf != "" {
			r.Header.Del(csrfHeaderName)
		}
	})
	requireErrorCode(t, noCSRF, http.StatusForbidden, "csrf_invalid")
	foreign := b.do(http.MethodPost, "auth/totp", map[string]string{"code": "000000"}, func(r *http.Request) {
		r.Header.Set("Origin", "https://attacker.test")
	})
	requireErrorCode(t, foreign, http.StatusForbidden, "origin_invalid")
}

func TestEntryPathBypassAttemptsAndAnonymousProtectedAPIs(t *testing.T) {
	panel := newTestPanel(t, nil)
	b := newBrowser(t, panel)
	login := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, login, http.StatusOK)
	sessionCookie := login.cookie(sessionCookieName)
	if sessionCookie == nil {
		t.Fatal("login did not issue session cookie")
	}
	direct := func(method, path string, authenticated bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "http://panel.test"+path, nil)
		request.Host = "panel.test"
		if authenticated {
			request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie.Value})
		}
		recorder := httptest.NewRecorder()
		panel.handler.ServeHTTP(recorder, request)
		return recorder
	}
	bypasses := []string{
		"/",
		"/api/session",
		"/" + panel.entry + "/api/session/extra",
		"/" + panel.entry + "/api/session/",
		"/" + panel.entry + "/API/session",
		"/" + strings.ToUpper(panel.entry) + "/api/session",
		"/" + panel.entry + "//api/session",
		"/" + panel.entry + "/./api/session",
		"/" + panel.entry + "/x/../api/session",
		"/" + panel.entry + "/api/../api/session",
		"/favicon.svg/../" + panel.entry + "/api/session",
		"/healthz/../" + panel.entry + "/api/session",
		"/" + panel.entry,
		"/" + panel.entry + "-suffix/",
	}
	for _, path := range bypasses {
		if recorder := direct(http.MethodGet, path, true); recorder.Code != http.StatusNotFound {
			t.Errorf("authenticated GET bypass candidate %q status = %d, want 404", path, recorder.Code)
		}
		if recorder := direct(http.MethodPost, path, false); recorder.Code != http.StatusNotFound && recorder.Code != http.StatusUnauthorized {
			t.Errorf("anonymous POST bypass candidate %q status = %d, want 404 or 401", path, recorder.Code)
		}
	}
	// Public read-only routes remain available without the entry path or login.
	if recorder := direct(http.MethodGet, "/healthz", false); recorder.Code != http.StatusOK {
		t.Errorf("anonymous /healthz status = %d, want 200", recorder.Code)
	}
	if recorder := direct(http.MethodGet, "/favicon.svg", false); recorder.Code != http.StatusOK {
		t.Errorf("anonymous /favicon.svg status = %d, want 200", recorder.Code)
	}
	if recorder := serveRequest(t, panel.handler, http.MethodGet, "/assets/app-abc123.js"); recorder.Code != http.StatusOK {
		t.Errorf("anonymous hashed asset status = %d, want 200", recorder.Code)
	}
	// Only auth/context is public under the entry's API prefix. Every other
	// path, known or unknown, rejects an unauthenticated caller first.
	public := []string{"session", "overview", "auth/logout", "auth/login", "auth/totp", "security/password",
		"security/totp/setup", "security/totp/confirm", "security/totp/disable",
		"security/recovery-codes/regenerate", "does-not-exist"}
	for _, rest := range public {
		method := http.MethodPost
		path := panel.prefix + "/api/" + rest
		if rest == "session" || rest == "overview" {
			method = http.MethodGet
		}
		if rest == "auth/login" || rest == "auth/totp" {
			// These POST routes are public but still need pre-auth CSRF; with
			// no token they must be forbidden, never processed.
			path = panel.prefix + "/api/" + rest
		}
		request := httptest.NewRequest(method, "http://panel.test"+path, strings.NewReader(`{}`))
		request.Host = "panel.test"
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "http://panel.test")
		recorder := httptest.NewRecorder()
		panel.handler.ServeHTTP(recorder, request)
		if rest == "auth/login" || rest == "auth/totp" {
			if recorder.Code != http.StatusForbidden {
				t.Errorf("anonymous %s %s without CSRF status = %d, want 403", method, path, recorder.Code)
			}
		} else if recorder.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s %s status = %d, want 401", method, path, recorder.Code)
		}
	}
	// The encoded-slash spelling of the configured entry is still the same
	// protected API (not a public alias); without a session it is rejected.
	encoded := httptest.NewRequest(http.MethodGet, "http://panel.test/"+panel.entry+"%2fapi%2fsession", nil)
	encoded.Host = "panel.test"
	encodedRecorder := httptest.NewRecorder()
	panel.handler.ServeHTTP(encodedRecorder, encoded)
	if encodedRecorder.Code != http.StatusUnauthorized && encodedRecorder.Code != http.StatusNotFound {
		t.Errorf("encoded-slash anonymous bypass status = %d, want 401/404", encodedRecorder.Code)
	}
}

func TestHTTPSFixtureSetsSecureCookiesAndHSTS(t *testing.T) {
	panel := newTestPanel(t, func(cfg *testPanelConfig) { cfg.secure = true })
	b := newBrowser(t, panel, true)
	contextResponse := b.context()
	requireStatus(t, contextResponse, http.StatusOK)
	preauth := contextResponse.cookie(preauthCookieName)
	if preauth == nil || !preauth.Secure || !preauth.HttpOnly || preauth.SameSite != http.SameSiteStrictMode || preauth.Path != panel.prefix+"/api/auth" {
		t.Fatalf("HTTPS pre-auth cookie is not Secure/HttpOnly/Strict/scoped: %+v", preauth)
	}
	if hsts := contextResponse.header.Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Fatalf("HTTPS context response missing HSTS: %q", hsts)
	}
	login := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, login, http.StatusOK)
	sessionCookie := login.cookie(sessionCookieName)
	if sessionCookie == nil || !sessionCookie.Secure || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode || sessionCookie.Path != panel.prefix+"/api" {
		t.Fatalf("HTTPS session cookie is not Secure/HttpOnly/Strict/scoped: %+v", sessionCookie)
	}
	if hsts := login.header.Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Fatalf("HTTPS login response missing HSTS: %q", hsts)
	}
	requireSessionOK(t, b)
	// Enabling 2FA lets us observe the login-challenge cookie under HTTPS too.
	setupResponse := b.do(http.MethodPost, "security/totp/setup", map[string]string{"password": testPanelPassword}, nil)
	requireStatus(t, setupResponse, http.StatusOK)
	secret, _ := setupResponse.data["secret"].(string)
	confirmResponse := b.do(http.MethodPost, "security/totp/confirm", map[string]string{"code": panelTOTPCode(t, secret, panel.clock.Now())}, nil)
	requireStatus(t, confirmResponse, http.StatusOK)
	requireStatus(t, b.logout(), http.StatusOK)
	secondLogin := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, secondLogin, http.StatusOK)
	challenge := secondLogin.cookie(loginCookieName)
	if challenge == nil || !challenge.Secure || !challenge.HttpOnly || challenge.SameSite != http.SameSiteStrictMode || challenge.Path != panel.prefix+"/api/auth" || challenge.MaxAge != 300 {
		t.Fatalf("HTTPS login challenge cookie is not Secure/HttpOnly/Strict/scoped: %+v", challenge)
	}
}

func TestHTTPLoginTemporaryLockoutAndAutomaticRecovery(t *testing.T) {
	panel := newTestPanel(t, func(cfg *testPanelConfig) {
		cfg.mutate = func(policy *auth.SecurityPolicy) {
			policy.LockoutThreshold = 2
			policy.LockoutDurationSeconds = 2
			policy.FailureWindowSeconds = 60
		}
	})
	b := newBrowser(t, panel)
	first := b.login(testPanelUsername, "Wrong-Password-99!")
	requireErrorCode(t, first, http.StatusUnauthorized, auth.CodeInvalidCredentials)
	requireNoActiveCookie(t, first, sessionCookieName)
	second := b.login(testPanelUsername, "Wrong-Password-99!")
	requireErrorCode(t, second, http.StatusTooManyRequests, auth.CodeRateLimited)
	if second.header.Get("Retry-After") == "" || second.data["retry_after_seconds"] == nil {
		t.Fatalf("429 response missing retry information: headers=%v data=%v", second.header, second.data)
	}
	blocked := b.login(testPanelUsername, testPanelPassword)
	requireErrorCode(t, blocked, http.StatusTooManyRequests, auth.CodeRateLimited)
	requireNoActiveCookie(t, blocked, sessionCookieName)
	panel.clock.Advance(2 * time.Second)
	recovered := b.login(testPanelUsername, testPanelPassword)
	requireStatus(t, recovered, http.StatusOK)
	if requires, _ := recovered.data["requires_totp"].(bool); requires {
		t.Fatal("unexpected TOTP requirement in lock recovery test")
	}
	if cookie := recovered.cookie(sessionCookieName); cookie == nil || cookie.Value == "" || cookie.MaxAge <= 0 {
		t.Fatal("login after temporary lock expiry did not establish a persistent session cookie")
	}
	requireSessionOK(t, b)
}

func TestRequestLogsRedactEntryQueryUnknownPathAndPassword(t *testing.T) {
	panel := newTestPanel(t, nil)
	b := newBrowser(t, panel)
	requireStatus(t, b.raw(http.MethodGet, "/", nil, "", nil), http.StatusNotFound)
	requireStatus(t, b.raw(http.MethodGet, panel.prefix+"/?query-secret=do-not-log-this", nil, "", nil), http.StatusOK)
	requireStatus(t, b.context(), http.StatusOK)
	wrong := b.do(http.MethodPost, "auth/login?token=query-token-value", map[string]string{
		"username": testPanelUsername, "password": "Wrong-Password-99!",
	}, nil)
	requireErrorCode(t, wrong, http.StatusUnauthorized, auth.CodeInvalidCredentials)
	requireStatus(t, b.raw(http.MethodGet, "/unknown/"+panel.entry+"/api/session?raw-query=secret-query-value", nil, "", nil), http.StatusNotFound)
	logs := panel.logs.String()
	for _, forbidden := range []string{panel.entry, "do-not-log-this", "query-token-value", "secret-query-value", "Wrong-Password-99!", testPanelPassword} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("request/audit logs leaked %q", forbidden)
		}
	}
	for _, expected := range []string{"/{entry}/", "/{entry}/api/auth/context", "/{entry}/api/auth/login", "/{unmatched}"} {
		if !strings.Contains(logs, expected) {
			t.Errorf("sanitized log is missing %q; logs=%s", expected, logs)
		}
	}
}
