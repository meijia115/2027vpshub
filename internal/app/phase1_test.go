package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/sysinfo"
)

func loginTestSession(t *testing.T, ts http.Handler, prefix string, captchaToken string) ([]*http.Cookie, string) {
	t.Helper()
	reqCtx := httptest.NewRequest(http.MethodGet, prefix+"/api/auth/context", nil)
	recCtx := httptest.NewRecorder()
	ts.ServeHTTP(recCtx, reqCtx)
	if recCtx.Code != http.StatusOK {
		t.Fatalf("auth/context = %d: %s", recCtx.Code, recCtx.Body.String())
	}
	var ctxResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(recCtx.Body.Bytes(), &ctxResp)
	cookies := recCtx.Result().Cookies()

	payload, _ := json.Marshal(map[string]any{
		"username":      "admin",
		"password":      "StrongPass!2026",
		"captcha_token": captchaToken,
	})
	reqLogin := httptest.NewRequest(http.MethodPost, prefix+"/api/auth/login", bytes.NewReader(payload))
	reqLogin.TLS = &tls.ConnectionState{}
	reqLogin.Host = "127.0.0.1:23456"
	reqLogin.Header.Set("Origin", "https://127.0.0.1:23456")
	reqLogin.Header.Set("Content-Type", "application/json")
	reqLogin.Header.Set("X-CSRF-Token", ctxResp.CSRFToken)
	for _, c := range cookies {
		reqLogin.AddCookie(c)
	}
	recLogin := httptest.NewRecorder()
	ts.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("auth/login = %d: %s", recLogin.Code, recLogin.Body.String())
	}
	sessCookies := recLogin.Result().Cookies()

	reqSess := httptest.NewRequest(http.MethodGet, prefix+"/api/session", nil)
	for _, c := range sessCookies {
		reqSess.AddCookie(c)
	}
	recSess := httptest.NewRecorder()
	ts.ServeHTTP(recSess, reqSess)
	if recSess.Code != http.StatusOK {
		t.Fatalf("session = %d: %s", recSess.Code, recSess.Body.String())
	}
	var sessResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(recSess.Body.Bytes(), &sessResp)
	return sessCookies, sessResp.CSRFToken
}

func doAuthedJSON(t *testing.T, h http.Handler, method, target string, cookies []*http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.TLS = &tls.ConnectionState{}
	req.Host = "127.0.0.1:23456"
	req.Header.Set("Origin", "https://127.0.0.1:23456")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPhase1APIsAndGuards(t *testing.T) {
	ctx := context.Background()
	dataDir := filepath.Join(t.TempDir(), "panel-data")
	const entry = "phase1-test-entry"
	if _, err := auth.Initialize(ctx, auth.InitOptions{
		DataDir:   dataDir,
		Username:  "admin",
		Password:  "StrongPass!2026",
		EntryPath: entry,
	}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	svc, err := auth.Open(ctx, auth.OpenOptions{DataDir: dataDir})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer svc.Close()

	// Mock Turnstile server for test-before-enable captcha.
	mockCaptcha := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		ok := r.FormValue("response") == "good-token" && r.FormValue("secret") == "sec-123"
		_ = json.NewEncoder(w).Encode(map[string]bool{"success": ok})
	}))
	defer mockCaptcha.Close()
	v := auth.NewCaptchaVerifier(mockCaptcha.Client())
	v.TurnstileURL = mockCaptcha.URL
	svc.SetCaptchaVerifier(v)

	webFS := fstest.MapFS{
		"index.html":         {Data: []byte("<html>ok</html>")},
		"assets/app.js":      {Data: []byte("console.log('ok');")},
		"assets/favicon.svg": {Data: []byte("<svg></svg>")},
	}
	h, err := NewHandler("0.5.0-test", webFS, true, nil, svc)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	prefix := "/" + entry
	cookies, csrf := loginTestSession(t, h, prefix, "")

	// 1. Dashboard overview matches frozen contract.
	rec := doAuthedJSON(t, h, http.MethodGet, prefix+"/api/dashboard/overview", cookies, csrf, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard/overview = %d: %s", rec.Code, rec.Body.String())
	}
	var dash map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &dash); err != nil {
		t.Fatalf("decode dashboard: %v", err)
	}
	for _, key := range []string{"host", "gauges", "summary", "traffic", "services", "quick", "alerts"} {
		if _, ok := dash[key]; !ok {
			t.Fatalf("dashboard/overview missing key %q", key)
		}
	}

	// 2. Account-entry: cannot close IP direct without bound domain.
	rec = doAuthedJSON(t, h, http.MethodPut, prefix+"/api/settings/account-entry", cookies, csrf, map[string]any{
		"ip_direct_mode": "closed",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when closing IP direct without domain, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Firewall anti-lockout: allow 8080 works, deny 22 fails, delete locked fails.
	rec = doAuthedJSON(t, h, http.MethodGet, prefix+"/api/settings/firewall", cookies, csrf, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("firewall GET = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(t, h, http.MethodPost, prefix+"/api/settings/firewall", cookies, csrf, map[string]any{
		"proto": "tcp", "port_range": "22", "action": "deny", "comment": "bad",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected anti-lockout rejection for port 22, got %d", rec.Code)
	}
	rec = doAuthedJSON(t, h, http.MethodPost, prefix+"/api/settings/firewall", cookies, csrf, map[string]any{
		"proto": "tcp", "port_range": "8080", "action": "allow", "comment": "web",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("firewall POST allow 8080 = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(t, h, http.MethodDelete, prefix+"/api/settings/firewall?id=1", cookies, csrf, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected locked rule delete rejection, got %d", rec.Code)
	}

	// 4. Security: Captcha test-before-enable enforcement.
	rec = doAuthedJSON(t, h, http.MethodPut, prefix+"/api/settings/security", cookies, csrf, map[string]any{
		"captcha": map[string]any{
			"enabled":    true,
			"provider":   "turnstile",
			"site_key":   "site-123",
			"secret":     "sec-123",
			"test_token": "bad-token",
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected bad captcha token to block enabling, got %d", rec.Code)
	}
	rec = doAuthedJSON(t, h, http.MethodPut, prefix+"/api/settings/security", cookies, csrf, map[string]any{
		"captcha": map[string]any{
			"enabled":    true,
			"provider":   "turnstile",
			"site_key":   "site-123",
			"secret":     "sec-123",
			"test_token": "good-token",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable captcha with valid test_token = %d: %s", rec.Code, rec.Body.String())
	}

	// Login now requires captcha_token.
	loginTestSession(t, h, prefix, "good-token")

	// 5. IP-direct enforcement + openip boot_id validation.
	domain := "panel.example.com"
	rec = doAuthedJSON(t, h, http.MethodPut, prefix+"/api/settings/account-entry", cookies, csrf, map[string]any{
		"bound_domain":   domain,
		"ip_direct_mode": "closed",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bind domain and close IP direct = %d: %s", rec.Code, rec.Body.String())
	}
	// IP request should be blocked (403) while bound_domain works, and /healthz still works.
	reqIP := httptest.NewRequest(http.MethodGet, prefix+"/", nil)
	reqIP.Host = "198.51.100.1:23456"
	recIP := httptest.NewRecorder()
	h.ServeHTTP(recIP, reqIP)
	if recIP.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for IP when ip_direct_mode=closed, got %d", recIP.Code)
	}
	reqDom := httptest.NewRequest(http.MethodGet, prefix+"/", nil)
	reqDom.Host = "panel.example.com"
	recDom := httptest.NewRecorder()
	h.ServeHTTP(recDom, reqDom)
	if recDom.Code != http.StatusOK {
		t.Fatalf("expected 200 for bound_domain, got %d", recDom.Code)
	}

	// Verify openip boot_id check logic directly.
	openipFile := filepath.Join(t.TempDir(), "openip.json")
	if err := sysinfo.WriteOpenIPState(openipFile, sysinfo.OpenIPState{
		BootID: "wrong-boot-id", OpenedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(10 * time.Minute).Unix(), Minutes: 10,
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := sysinfo.ReadActiveOpenIP(openipFile, time.Now()); ok {
		t.Fatal("stale boot_id must not count as active openip")
	}
	if err := sysinfo.WriteOpenIPState(openipFile, sysinfo.OpenIPState{
		BootID: sysinfo.ReadBootID(), OpenedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(10 * time.Minute).Unix(), Minutes: 10,
	}); err != nil {
		t.Fatal(err)
	}
	if st, ok := sysinfo.ReadActiveOpenIP(openipFile, time.Now()); !ok || st.Minutes != 10 {
		t.Fatalf("expected active openip with matching boot_id, got ok=%v st=%+v", ok, st)
	}
	_ = strings.TrimSpace("")
}
