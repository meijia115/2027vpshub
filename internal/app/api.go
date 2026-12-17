package app

import (
	"errors"
	"net/http"
	"strings"

	"github.com/meijia115/2027vpshub/internal/auth"
)

type loginRequest struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	CaptchaToken string `json:"captcha_token"`
}

type loginSecondFactorRequest struct {
	Code string `json:"code"`
}

type reauthRequest struct {
	Password string `json:"password"`
}

type secondFactorVerifyRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

type confirmTOTPRequest struct {
	Code string `json:"code"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// serveAPI is deny-by-default. Only GET auth/context and POST auth/login and
// auth/totp are reachable anonymously, and those POSTs still require a
// signed pre-auth CSRF token plus a same-origin Origin/Referer. Every other API
// path (including unknown paths) first requires a live server-side session;
// every authenticated mutation additionally requires the session CSRF token.
func (h *handler) serveAPI(w http.ResponseWriter, r *http.Request, rest string) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case rest == "auth/context" && r.Method == http.MethodGet:
		h.handleAuthContext(w, r)
		return
	case rest == "auth/login" && r.Method == http.MethodPost:
		if !h.requireSameOrigin(w, r) || !h.requirePreauthCSRF(w, r) {
			return
		}
		h.handleLogin(w, r)
		return
	case rest == "auth/totp" && r.Method == http.MethodPost:
		if !h.requireSameOrigin(w, r) || !h.requirePreauthCSRF(w, r) {
			return
		}
		h.handleLoginSecondFactor(w, r)
		return
	}

	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		writeAPIError(w, http.StatusUnauthorized, auth.CodeUnauthorized, "未登录或登录已过期，请重新登录")
		return
	}
	session, err := h.svc.Authenticate(r.Context(), cookie.Value)
	if err != nil {
		h.clearSessionCookie(w)
		h.writeServiceError(w, "authenticate session", err)
		return
	}
	if isUnsafeMethod(r.Method) {
		if !h.requireSameOrigin(w, r) || !h.requireSessionCSRF(w, r, session) {
			return
		}
	}
	switch {
	case rest == "session" && r.Method == http.MethodGet:
		h.handleSession(w, r, session)
	case rest == "auth/logout" && r.Method == http.MethodPost:
		h.handleLogout(w, r, session, cookie.Value)
	case rest == "security/password" && r.Method == http.MethodPost:
		h.handleChangePassword(w, r, session)
	case rest == "security/totp/setup" && r.Method == http.MethodPost:
		h.handleTOTPSetup(w, r, session)
	case rest == "security/totp/confirm" && r.Method == http.MethodPost:
		h.handleTOTPConfirm(w, r, session, cookie.Value)
	case rest == "security/totp/disable" && r.Method == http.MethodPost:
		h.handleTOTPDisable(w, r, session)
	case rest == "security/recovery-codes/regenerate" && r.Method == http.MethodPost:
		h.handleRegenerateRecoveryCodes(w, r, session, cookie.Value)
	case rest == "dashboard/overview" && r.Method == http.MethodGet:
		h.handleDashboardOverview(w, r)
	case rest == "system/bbr" && r.Method == http.MethodPost:
		h.handleSystemBBR(w, r)
	case rest == "system/swap" && r.Method == http.MethodPost:
		h.handleSystemSwap(w, r)
	case strings.HasPrefix(rest, "services/"):
		parts := strings.Split(strings.TrimPrefix(rest, "services/"), "/")
		if len(parts) == 2 && parts[1] == "logs" && r.Method == http.MethodGet {
			h.handleServiceLogs(w, r, parts[0])
			return
		}
		if len(parts) == 2 && r.Method == http.MethodPost {
			h.handleServiceAction(w, r, parts[0], parts[1])
			return
		}
		writeAPIError(w, http.StatusNotFound, "not_found", "接口不存在")
	case rest == "settings/account-entry" && r.Method == http.MethodGet:
		h.handleAccountEntryGet(w, r, session)
	case rest == "settings/account-entry" && r.Method == http.MethodPut:
		h.handleAccountEntryPut(w, r, session)
	case rest == "settings/security" && r.Method == http.MethodGet:
		h.handleSecurityGet(w, r, session)
	case rest == "settings/security" && r.Method == http.MethodPut:
		h.handleSecurityPut(w, r, session)
	case rest == "settings/security" && r.Method == http.MethodPost:
		h.handleSecurityPost(w, r)
	case rest == "settings/firewall" && r.Method == http.MethodGet:
		h.handleFirewallGet(w, r)
	case rest == "settings/firewall" && r.Method == http.MethodPost:
		h.handleFirewallPost(w, r)
	case rest == "settings/firewall" && r.Method == http.MethodDelete:
		h.handleFirewallDelete(w, r)
	case rest == "settings/smtp" && r.Method == http.MethodGet:
		h.handleSMTPGet(w, r)
	case rest == "settings/smtp" && r.Method == http.MethodPut:
		h.handleSMTPPut(w, r)
	case rest == "settings/smtp" && r.Method == http.MethodPost:
		h.handleSMTPTest(w, r)
	default:
		if allowed, ok := allowedAPIMethod(rest); ok {
			w.Header().Set("Allow", allowed)
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "请求方法不受支持")
			return
		}
		writeAPIError(w, http.StatusNotFound, "not_found", "接口不存在")
	}
}

func allowedAPIMethod(rest string) (string, bool) {
	switch rest {
	case "auth/context", "session", "dashboard/overview":
		return http.MethodGet, true
	case "auth/login", "auth/totp", "auth/logout", "security/password", "security/totp/setup",
		"security/totp/confirm", "security/totp/disable", "security/recovery-codes/regenerate",
		"system/bbr", "system/swap":
		return http.MethodPost, true
	case "settings/account-entry":
		return "GET, PUT", true
	case "settings/security", "settings/smtp":
		return "GET, PUT, POST", true
	case "settings/firewall":
		return "GET, POST, DELETE", true
	default:
		return "", false
	}
}

func (h *handler) handleAuthContext(w http.ResponseWriter, r *http.Request) {
	token, expires, err := h.svc.IssuePreauthToken()
	if err != nil {
		h.writeServiceError(w, "issue pre-authentication CSRF token", err)
		return
	}
	captcha, _ := h.svc.CaptchaInfo(r.Context())
	h.setPreauthCookie(w, token, expires)
	writeJSON(w, http.StatusOK, struct {
		CSRFToken        string                 `json:"csrf_token"`
		ExpiresInSeconds int                    `json:"expires_in_seconds"`
		Captcha          auth.PublicCaptchaInfo `json:"captcha"`
	}{CSRFToken: token, ExpiresInSeconds: expires, Captcha: captcha})
}

func (h *handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var request loginRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	if err := h.svc.VerifyLoginCaptcha(r.Context(), request.CaptchaToken, requestClientIP(r)); err != nil {
		h.writeServiceError(w, "verify login captcha", err)
		return
	}
	existingSession := ""
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		existingSession = cookie.Value
	}
	result, err := h.svc.Login(r.Context(), request.Username, request.Password, requestClientIP(r), existingSession)
	if err != nil {
		h.writeServiceError(w, "password login", err)
		return
	}
	if result.RequiresTOTP {
		// A fresh login always starts a new session after the second factor.
		// Clear any previous browser session now; the service also revokes the
		// presented token when issuing this challenge.
		h.clearSessionCookie(w)
		h.setLoginChallengeCookie(w, result.ChallengeToken)
		writeJSON(w, http.StatusOK, struct {
			OK           bool `json:"ok"`
			RequiresTOTP bool `json:"requires_totp"`
		}{OK: true, RequiresTOTP: true})
		return
	}
	h.setSessionCookie(w, result.Token)
	h.clearLoginChallengeCookie(w)
	writeJSON(w, http.StatusOK, struct {
		OK           bool `json:"ok"`
		RequiresTOTP bool `json:"requires_totp"`
	}{OK: true, RequiresTOTP: false})
}

func (h *handler) handleLoginSecondFactor(w http.ResponseWriter, r *http.Request) {
	challengeCookie, err := r.Cookie(loginCookieName)
	if err != nil || challengeCookie.Value == "" {
		h.clearLoginChallengeCookie(w)
		writeAPIError(w, http.StatusUnauthorized, auth.CodeChallengeInvalid, "登录验证已过期，请重新输入密码")
		return
	}
	var request loginSecondFactorRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	existingSession := ""
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		existingSession = cookie.Value
	}
	result, err := h.svc.VerifySecondFactor(r.Context(), challengeCookie.Value, strings.TrimSpace(request.Code), requestClientIP(r), existingSession)
	if err != nil {
		var authErr *auth.Error
		if errors.As(err, &authErr) && authErr.Code == auth.CodeChallengeInvalid {
			h.clearLoginChallengeCookie(w)
		}
		h.writeServiceError(w, "second-factor login", err)
		return
	}
	h.setSessionCookie(w, result.Token)
	h.clearLoginChallengeCookie(w)
	writeJSON(w, http.StatusOK, struct {
		OK                     bool `json:"ok"`
		UsedRecoveryCode       bool `json:"used_recovery_code"`
		RemainingRecoveryCodes int  `json:"remaining_recovery_codes"`
	}{OK: true, UsedRecoveryCode: result.UsedRecoveryCode, RemainingRecoveryCodes: result.RemainingRecoveryCodes})
}

func (h *handler) handleSession(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) {
	overview, err := h.svc.SessionOverview(r.Context(), session.UserID)
	if err != nil {
		h.writeServiceError(w, "load session overview", err)
		return
	}
	policy := h.svc.Policy()
	writeJSON(w, http.StatusOK, struct {
		Authenticated          bool   `json:"authenticated"`
		Username               string `json:"username"`
		CSRFToken              string `json:"csrf_token"`
		TOTPEnabled            bool   `json:"totp_enabled"`
		TOTPPending            bool   `json:"totp_pending"`
		RecoveryCodesRemaining int    `json:"recovery_codes_remaining"`
		IdleTimeoutSeconds     int    `json:"idle_timeout_seconds"`
		AbsoluteTimeoutSeconds int    `json:"absolute_timeout_seconds"`
		LockoutThreshold       int    `json:"lockout_threshold"`
		LockoutDurationSeconds int    `json:"lockout_duration_seconds"`
		SessionExpiresAt       int64  `json:"session_expires_at"`
	}{
		Authenticated:          true,
		Username:               session.Username,
		CSRFToken:              session.CSRFToken,
		TOTPEnabled:            overview.TOTPEnabled,
		TOTPPending:            overview.TOTPPending,
		RecoveryCodesRemaining: overview.RecoveryCodesRemaining,
		IdleTimeoutSeconds:     policy.IdleTimeoutSeconds,
		AbsoluteTimeoutSeconds: policy.AbsoluteTimeoutSeconds,
		LockoutThreshold:       policy.LockoutThreshold,
		LockoutDurationSeconds: policy.LockoutDurationSeconds,
		SessionExpiresAt:       session.ExpiresAt.Unix(),
	})
}

func (h *handler) handleLogout(w http.ResponseWriter, r *http.Request, session auth.SessionInfo, rawToken string) {
	if err := h.svc.Logout(r.Context(), rawToken, requestClientIP(r)); err != nil {
		h.writeServiceError(w, "logout", err)
		return
	}
	h.clearSessionCookie(w)
	h.clearLoginChallengeCookie(w)
	writeJSON(w, http.StatusOK, struct {
		OK bool `json:"ok"`
	}{OK: true})
}

func (h *handler) handleChangePassword(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) {
	var request changePasswordRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	if err := h.svc.ChangePassword(r.Context(), session.UserID, request.CurrentPassword, request.NewPassword, requestClientIP(r)); err != nil {
		h.writeServiceError(w, "change administrator password", err)
		return
	}
	// ChangePassword revoked every session, including this one.
	h.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, struct {
		OK              bool `json:"ok"`
		ReloginRequired bool `json:"relogin_required"`
	}{OK: true, ReloginRequired: true})
}

func (h *handler) handleTOTPSetup(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) {
	var request reauthRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	setup, err := h.svc.SetupTOTP(r.Context(), session.UserID, request.Password, requestClientIP(r))
	if err != nil {
		h.writeServiceError(w, "begin TOTP setup", err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Secret     string `json:"secret"`
		OtpauthURI string `json:"otpauth_uri"`
		QRDataURL  string `json:"qr_data_url"`
	}{Secret: setup.Secret, OtpauthURI: setup.OtpauthURI, QRDataURL: setup.QRDataURL})
}

func (h *handler) handleTOTPConfirm(w http.ResponseWriter, r *http.Request, session auth.SessionInfo, rawSessionToken string) {
	var request confirmTOTPRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	codes, err := h.svc.ConfirmTOTP(r.Context(), session.UserID, strings.TrimSpace(request.Code), requestClientIP(r), rawSessionToken)
	if err != nil {
		h.writeServiceError(w, "confirm TOTP setup", err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		OK            bool     `json:"ok"`
		RecoveryCodes []string `json:"recovery_codes"`
	}{OK: true, RecoveryCodes: codes})
}

func (h *handler) handleTOTPDisable(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) {
	var request secondFactorVerifyRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	if err := h.svc.DisableTOTP(r.Context(), session.UserID, request.Password, strings.TrimSpace(request.Code), requestClientIP(r)); err != nil {
		h.writeServiceError(w, "disable TOTP", err)
		return
	}
	h.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, struct {
		OK              bool `json:"ok"`
		ReloginRequired bool `json:"relogin_required"`
	}{OK: true, ReloginRequired: true})
}

func (h *handler) handleRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request, session auth.SessionInfo, rawSessionToken string) {
	var request secondFactorVerifyRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	codes, err := h.svc.RegenerateRecoveryCodes(r.Context(), session.UserID, request.Password, strings.TrimSpace(request.Code), requestClientIP(r), rawSessionToken)
	if err != nil {
		h.writeServiceError(w, "regenerate recovery codes", err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		OK            bool     `json:"ok"`
		RecoveryCodes []string `json:"recovery_codes"`
	}{OK: true, RecoveryCodes: codes})
}
