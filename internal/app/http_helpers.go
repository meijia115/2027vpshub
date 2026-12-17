package app

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
)

const (
	sessionCookieName = "vpshub_session"
	preauthCookieName = "vpshub_preauth"
	loginCookieName   = "vpshub_login"
	csrfHeaderName    = "X-CSRF-Token"
	maxJSONBodyBytes  = 16 << 10
)

func (h *handler) apiCookiePath() string {
	return "/" + h.svc.EntryPath() + "/api"
}

func (h *handler) authCookiePath() string {
	return "/" + h.svc.EntryPath() + "/api/auth"
}

func (h *handler) setCookie(w http.ResponseWriter, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *handler) clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0).UTC(),
		HttpOnly: true,
		Secure:   h.secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *handler) setSessionCookie(w http.ResponseWriter, token string) {
	h.setCookie(w, sessionCookieName, token, h.apiCookiePath(), h.svc.Policy().AbsoluteTimeoutSeconds)
}

func (h *handler) clearSessionCookie(w http.ResponseWriter) {
	h.clearCookie(w, sessionCookieName, h.apiCookiePath())
}

func (h *handler) setPreauthCookie(w http.ResponseWriter, token string, maxAge int) {
	h.setCookie(w, preauthCookieName, token, h.authCookiePath(), maxAge)
}

func (h *handler) setLoginChallengeCookie(w http.ResponseWriter, token string) {
	h.setCookie(w, loginCookieName, token, h.authCookiePath(), 5*60)
}

func (h *handler) clearLoginChallengeCookie(w http.ResponseWriter) {
	h.clearCookie(w, loginCookieName, h.authCookiePath())
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{Error: message, Code: code})
}

func (h *handler) writeServiceError(w http.ResponseWriter, operation string, err error) {
	var authErr *auth.Error
	if !errors.As(err, &authErr) {
		h.logger.Error("panel operation failed", "operation", operation, "error", err)
		writeAPIError(w, http.StatusInternalServerError, auth.CodeInternal, "服务暂时不可用，请稍后重试")
		return
	}
	status := http.StatusBadRequest
	switch authErr.Code {
	case auth.CodeInternal:
		// Only the underlying diagnostic goes to the server log. It is never
		// included in the HTTP response and never contains request secrets.
		h.logger.Error("panel operation failed", "operation", operation, "error", authErr.Err)
		writeAPIError(w, http.StatusInternalServerError, auth.CodeInternal, "服务暂时不可用，请稍后重试")
		return
	case auth.CodeInvalidCredentials, auth.CodeChallengeInvalid, auth.CodeTOTPInvalid, auth.CodeUnauthorized:
		status = http.StatusUnauthorized
	case auth.CodeRateLimited:
		status = http.StatusTooManyRequests
		if authErr.RetryAfterSeconds > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(authErr.RetryAfterSeconds))
			writeJSON(w, status, struct {
				Error             string `json:"error"`
				Code              string `json:"code"`
				RetryAfterSeconds int    `json:"retry_after_seconds"`
			}{Error: authErr.Message, Code: authErr.Code, RetryAfterSeconds: authErr.RetryAfterSeconds})
			return
		}
	case auth.CodeTOTPAlreadyEnabled, auth.CodeTOTPNotPending, auth.CodeTOTPNotEnabled, auth.CodeConflict:
		status = http.StatusConflict
	case auth.CodeCurrentPasswordInvalid, auth.CodeWeakPassword, auth.CodePasswordReuse,
		auth.CodeSecondFactorInvalid, auth.CodeInvalidRequest, auth.CodeInvalidUsername, auth.CodeInvalidEntryPath:
		status = http.StatusBadRequest
	case auth.CodeAlreadyInitialized:
		status = http.StatusConflict
	default:
		h.logger.Error("unclassified authentication error", "operation", operation, "code", authErr.Code)
		writeAPIError(w, http.StatusInternalServerError, auth.CodeInternal, "服务暂时不可用，请稍后重试")
		return
	}
	writeAPIError(w, status, authErr.Code, authErr.Message)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, destination any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		writeAPIError(w, http.StatusUnsupportedMediaType, auth.CodeInvalidRequest, "请求格式必须是 JSON")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeAPIError(w, http.StatusBadRequest, auth.CodeInvalidRequest, "请求内容不正确")
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, auth.CodeInvalidRequest, "请求内容不正确")
		return false
	}
	return true
}

func requestClientIP(r *http.Request) string {
	address := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(address); err == nil && host != "" {
		return host
	}
	if address == "" {
		return "unknown"
	}
	return address
}

func isUnsafeMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead
}

func constantTimeStringEqual(left, right string) bool {
	if len(left) == 0 || len(right) == 0 || len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func singleHeaderValue(r *http.Request, name string) (string, bool) {
	values := r.Header.Values(name)
	if len(values) != 1 {
		return "", false
	}
	return strings.TrimSpace(values[0]), true
}

// normalizedAuthority canonicalizes scheme default ports and host case for
// Origin/Referer comparison. The request target Host is checked verbatim so a
// value containing path/query syntax can never match.
func normalizedAuthority(scheme, authority string) (string, bool) {
	scheme = strings.ToLower(scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if authority == "" || strings.ContainsAny(authority, "/?#@\\ \t\r\n") {
		return "", false
	}
	parsed, err := url.Parse(scheme + "://" + authority)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", false
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "|" + host + "|" + port, true
}

func (h *handler) sameOriginRequest(r *http.Request) bool {
	expectedScheme := "http"
	if r.TLS != nil {
		expectedScheme = "https"
	}
	requestAuthority, ok := normalizedAuthority(expectedScheme, r.Host)
	if !ok {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	if len(origins) == 1 {
		raw := strings.TrimSpace(origins[0])
		if raw == "" || strings.EqualFold(raw, "null") {
			return false
		}
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return false
		}
		originAuthority, ok := normalizedAuthority(parsed.Scheme, parsed.Host)
		if !ok || originAuthority != requestAuthority {
			return false
		}
	} else {
		refRaw, ok := singleHeaderValue(r, "Referer")
		if !ok || refRaw == "" {
			return false
		}
		parsed, err := url.Parse(refRaw)
		if err != nil || parsed.Opaque != "" || parsed.User != nil {
			return false
		}
		refererAuthority, ok := normalizedAuthority(parsed.Scheme, parsed.Host)
		if !ok || refererAuthority != requestAuthority {
			return false
		}
	}
	if values := r.Header.Values("Sec-Fetch-Site"); len(values) > 0 {
		if len(values) != 1 || !strings.EqualFold(strings.TrimSpace(values[0]), "same-origin") {
			return false
		}
	}
	return true
}

func (h *handler) requireSameOrigin(w http.ResponseWriter, r *http.Request) bool {
	if !h.sameOriginRequest(r) {
		writeAPIError(w, http.StatusForbidden, "origin_invalid", "请求来源校验失败，请直接从面板页面重试")
		return false
	}
	return true
}

func (h *handler) requireSessionCSRF(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) bool {
	provided, ok := singleHeaderValue(r, csrfHeaderName)
	if !ok || !constantTimeStringEqual(provided, session.CSRFToken) {
		writeAPIError(w, http.StatusForbidden, "csrf_invalid", "请求校验失败，请刷新页面后重试")
		return false
	}
	return true
}

func (h *handler) requirePreauthCSRF(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie(preauthCookieName)
	if err != nil || cookie.Value == "" || !h.svc.ValidatePreauthToken(cookie.Value) {
		writeAPIError(w, http.StatusForbidden, "csrf_invalid", "请求校验失败，请刷新页面后重试")
		return false
	}
	provided, ok := singleHeaderValue(r, csrfHeaderName)
	if !ok || !constantTimeStringEqual(provided, cookie.Value) {
		writeAPIError(w, http.StatusForbidden, "csrf_invalid", "请求校验失败，请刷新页面后重试")
		return false
	}
	return true
}
