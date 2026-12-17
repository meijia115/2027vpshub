package app

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func fixtureWebFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":             {Data: []byte("<!doctype html><html lang=zh-CN><body>中文登录页标记</body></html>")},
		"favicon.svg":            {Data: []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")},
		"assets/app-abc123.js":   {Data: []byte("console.log('vpshub')")},
		"assets/app-abc123.css":  {Data: []byte("body{color:#124e45}")},
		"assets/nested-file.txt": {Data: []byte("allowed single-segment asset")},
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func serveRequest(t *testing.T, handler http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestHealthEndpoint(t *testing.T) {
	panel := newTestPanel(t, nil)
	handler, err := NewHandler("0.2.0-m2.test", fixtureWebFS(), false, discardLogger(), panel.svc)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	rec := serveRequest(t, handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var payload struct {
		Status  string `json:"status"`
		Service string `json:"service"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if payload.Status != "ok" || payload.Service != "vpshub" || payload.Version != "0.2.0-m2.test" {
		t.Fatalf("unexpected health payload: %+v", payload)
	}
	if rec := serveRequest(t, handler, http.MethodPost, "/healthz"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz status = %d, want 405", rec.Code)
	}
}

func TestEntryHomeAndSecurityHeaders(t *testing.T) {
	panel := newTestPanel(t, nil)
	handler := panel.handler
	root := serveRequest(t, handler, http.MethodGet, "/")
	if root.Code != http.StatusNotFound {
		t.Fatalf("GET / status = %d, want 404 (login UI must exist only at the configured entry)", root.Code)
	}
	if strings.Contains(root.Body.String(), "中文登录页标记") {
		t.Fatal("root path exposed the embedded login UI")
	}
	rec := serveRequest(t, handler, http.MethodGet, panel.prefix+"/")
	if rec.Code != http.StatusOK {
		t.Fatalf("entry home status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "中文登录页标记") {
		t.Fatal("entry home did not serve embedded index.html")
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("index Cache-Control = %q, want no-cache", got)
	}
	checks := map[string]string{
		"Content-Security-Policy":      "default-src 'self'",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cross-Origin-Opener-Policy":   "same-origin",
	}
	for header, want := range checks {
		if got := rec.Header().Get(header); !strings.Contains(got, want) {
			t.Errorf("%s = %q, want to contain %q", header, got, want)
		}
	}
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("HSTS unexpectedly present on plain HTTP handler: %q", got)
	}
	securePanel := newTestPanel(t, func(cfg *testPanelConfig) { cfg.secure = true })
	secureRec := serveRequest(t, securePanel.handler, http.MethodGet, securePanel.prefix+"/")
	if got := secureRec.Header().Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=") {
		t.Fatalf("HSTS missing when HTTPS is enabled: %q", got)
	}
}

func TestEmbeddedAssetsAndNotFoundRoutes(t *testing.T) {
	panel := newTestPanel(t, nil)
	handler := panel.handler
	rec := serveRequest(t, handler, http.MethodGet, "/assets/app-abc123.js")
	if rec.Code != http.StatusOK || rec.Body.String() != "console.log('vpshub')" {
		t.Fatalf("asset response status=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("asset Cache-Control = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "javascript") {
		t.Fatalf("asset Content-Type = %q", got)
	}
	if rec := serveRequest(t, handler, http.MethodGet, "/favicon.svg"); rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("favicon status=%d Content-Type=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, target := range []string{"/assets/missing.js", "/assets/nested/file.js", "/assets/..%2Findex.html", "/does-not-exist", "/assets/", "/assets", panel.prefix, panel.prefix + "/login"} {
		if rec := serveRequest(t, handler, http.MethodGet, target); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", target, rec.Code)
		}
	}
}

func TestSafeAssetName(t *testing.T) {
	accepted := []string{"index-abc_123.js", "index-DajsCfbV.css", "font.woff2"}
	for _, name := range accepted {
		if !safeAssetName(name) {
			t.Errorf("safeAssetName(%q) = false, want true", name)
		}
	}
	rejected := []string{"", ".hidden", "..", "../index.html", `..\index.html`, "a/b.js", "a b.js", "名字.js", "a%2Fb.js", strings.Repeat("a", 129)}
	for _, name := range rejected {
		if safeAssetName(name) {
			t.Errorf("safeAssetName(%q) = true, want false", name)
		}
	}
}

func TestNewHandlerRejectsMissingServiceAndEmbeddedIndex(t *testing.T) {
	if _, err := NewHandler("test", fixtureWebFS(), false, discardLogger(), nil); err == nil {
		t.Fatal("NewHandler succeeded without an authentication service")
	}
	panel := newTestPanel(t, nil)
	if _, err := NewHandler("test", fstest.MapFS{}, false, discardLogger(), panel.svc); err == nil {
		t.Fatal("NewHandler succeeded without embedded index.html")
	}
}

func TestRecoverPanicsHidesDetailsAndKeepsServing(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	h := &handler{logger: logger, entry: testPanelEntry, entryPrefix: "/" + testPanelEntry}
	panicking := h.recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("do-not-log-this-sensitive-value")
	}))
	rec := serveRequest(t, panicking, http.MethodGet, "/"+testPanelEntry+"/api/boom")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "sensitive") || strings.Contains(rec.Body.String(), "panic") {
		t.Fatalf("response leaked panic detail: %q", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "internal server error") {
		t.Fatalf("missing generic error body: %q", rec.Body.String())
	}
	if logs.Len() == 0 {
		t.Fatal("panic was not logged")
	}
	if strings.Contains(logs.String(), "do-not-log-this-sensitive-value") {
		t.Fatal("panic value leaked into logs")
	}
	if strings.Contains(logs.String(), testPanelEntry) {
		t.Fatal("entry path leaked into panic log")
	}
}

func TestSafeLogPathNeverIncludesEntryOrUnknownPath(t *testing.T) {
	h := &handler{entry: testPanelEntry, entryPrefix: "/" + testPanelEntry}
	cases := map[string]string{
		"/healthz":                               "/healthz",
		"/":                                      "/",
		"/assets/index-abc.js":                   "/assets/{asset}",
		"/" + testPanelEntry + "/":               "/{entry}/",
		"/" + testPanelEntry + "/api/auth/login": "/{entry}/api/auth/login",
		"/" + testPanelEntry + "/api/overview":   "/{entry}/api/overview",
		"/" + testPanelEntry + "/api/security/password":      "/{entry}/api/security/password",
		"/" + testPanelEntry + "/api/session/unknown-secret": "/{entry}/api/{other}",
		"/" + testPanelEntry + "/some-secret-page":           "/{entry}/{other}",
		"/" + testPanelEntry + "-guess":                      "/{unmatched}",
		"/raw-secret-entry/api/session":                      "/{unmatched}",
	}
	for path, want := range cases {
		if got := h.safeLogPath(path); got != want {
			t.Errorf("safeLogPath(%q) = %q, want %q", path, got, want)
		}
		if strings.Contains(h.safeLogPath(path), testPanelEntry) {
			t.Errorf("safeLogPath(%q) leaked the entry path", path)
		}
	}
}
