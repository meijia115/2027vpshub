package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/sysinfo"
)

const (
	testPanelUsername = "admin"
	testPanelPassword = "Correct-Horse-42!"
	testPanelEntry    = "panel-test-entry-123"
)

var testPanelBaseTime = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

type panelClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *panelClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *panelClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testPanelConfig struct {
	secure   bool
	mutate   func(*auth.SecurityPolicy)
	overview overviewSource
}

type testPanel struct {
	handler http.Handler
	svc     *auth.Service
	clock   *panelClock
	entry   string
	prefix  string
	dataDir string
	policy  auth.SecurityPolicy
	logs    *syncBuffer
	hasher  *auth.Hasher
}

func newTestPanel(t *testing.T, configure func(*testPanelConfig)) *testPanel {
	t.Helper()
	clock := &panelClock{now: testPanelBaseTime}
	cfg := testPanelConfig{}
	if configure != nil {
		configure(&cfg)
	}
	policy := auth.SecurityPolicy{
		IdleTimeoutSeconds:     300,
		AbsoluteTimeoutSeconds: 3600,
		LockoutThreshold:       5,
		LockoutDurationSeconds: 2,
		FailureWindowSeconds:   60,
		MaxOTPAttempts:         3,
	}
	if cfg.mutate != nil {
		cfg.mutate(&policy)
	}
	hasher, err := auth.NewHasher(auth.Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltBytes: 16, KeyBytes: 32}, 2)
	if err != nil {
		t.Fatalf("auth.NewHasher: %v", err)
	}
	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	dataDir := filepath.Join(t.TempDir(), "panel-data")
	if _, err := auth.Initialize(context.Background(), auth.InitOptions{
		DataDir: dataDir, Username: testPanelUsername, Password: testPanelPassword, EntryPath: testPanelEntry,
		Policy: &policy, Now: clock.Now, Hasher: hasher, Logger: logger,
	}); err != nil {
		t.Fatalf("auth.Initialize: %v", err)
	}
	svc, err := auth.Open(context.Background(), auth.OpenOptions{
		DataDir: dataDir, Now: clock.Now, Hasher: hasher, Logger: logger,
	})
	if err != nil {
		t.Fatalf("auth.Open: %v", err)
	}
	overview := cfg.overview
	if overview == nil {
		overview = sysinfo.NewHostCollector()
	}
	handler, err := newHandler("0.2.0-test", fixtureWebFS(), cfg.secure, logger, svc, overview)
	if err != nil {
		_ = svc.Close()
		t.Fatalf("NewHandler: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return &testPanel{
		handler: handler, svc: svc, clock: clock, entry: testPanelEntry, prefix: "/" + testPanelEntry,
		dataDir: dataDir, policy: policy, logs: logs, hasher: hasher,
	}
}

type apiResponse struct {
	status  int
	header  http.Header
	body    []byte
	data    map[string]any
	cookies []*http.Cookie
}

func (r apiResponse) cookie(name string) *http.Cookie {
	for _, cookie := range r.cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

type browser struct {
	t      *testing.T
	panel  *testPanel
	server *httptest.Server
	client *http.Client
	origin string
	csrf   string
}

func newBrowser(t *testing.T, panel *testPanel, secureTLS ...bool) *browser {
	t.Helper()
	useTLS := len(secureTLS) > 0 && secureTLS[0]
	var server *httptest.Server
	var client *http.Client
	if useTLS {
		server = httptest.NewTLSServer(panel.handler)
		client = server.Client()
	} else {
		server = httptest.NewServer(panel.handler)
		client = &http.Client{}
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	client.Jar = jar
	client.Timeout = 5 * time.Second
	t.Cleanup(server.Close)
	return &browser{t: t, panel: panel, server: server, client: client, origin: server.URL}
}

func (b *browser) do(method, rest string, payload any, configure func(*http.Request)) apiResponse {
	b.t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			b.t.Fatalf("json.Marshal request: %v", err)
		}
		body = bytes.NewReader(raw)
	}
	target := b.origin + b.panel.prefix + "/api/" + rest
	request, err := http.NewRequest(method, target, body)
	if err != nil {
		b.t.Fatalf("http.NewRequest: %v", err)
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if isUnsafeMethod(method) {
		request.Header.Set("Origin", b.origin)
		if b.csrf != "" {
			request.Header.Set(csrfHeaderName, b.csrf)
		}
	}
	if configure != nil {
		configure(request)
	}
	response, err := b.client.Do(request)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, rest, err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		b.t.Fatalf("read response body: %v", err)
	}
	result := apiResponse{status: response.StatusCode, header: response.Header.Clone(), body: raw, cookies: response.Cookies()}
	if len(raw) > 0 && strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(raw, &result.data); err != nil {
			b.t.Fatalf("decode JSON response (%d) %q: %v", response.StatusCode, raw, err)
		}
	}
	return result
}

func (b *browser) raw(method, path string, body io.Reader, contentType string, configure func(*http.Request)) apiResponse {
	b.t.Helper()
	request, err := http.NewRequest(method, b.origin+path, body)
	if err != nil {
		b.t.Fatalf("http.NewRequest raw: %v", err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if isUnsafeMethod(method) {
		request.Header.Set("Origin", b.origin)
	}
	if configure != nil {
		configure(request)
	}
	response, err := b.client.Do(request)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	result := apiResponse{status: response.StatusCode, header: response.Header.Clone(), body: raw, cookies: response.Cookies()}
	if len(raw) > 0 && strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		_ = json.Unmarshal(raw, &result.data)
	}
	return result
}

func requireStatus(t *testing.T, response apiResponse, want int) {
	t.Helper()
	if response.status != want {
		t.Fatalf("HTTP status = %d, want %d; body=%s", response.status, want, response.body)
	}
}

func requireErrorCode(t *testing.T, response apiResponse, status int, code string) {
	t.Helper()
	requireStatus(t, response, status)
	if got, _ := response.data["code"].(string); got != code {
		t.Fatalf("error code = %q, want %q; body=%s", got, code, response.body)
	}
}

func (b *browser) context() apiResponse {
	b.t.Helper()
	response := b.do(http.MethodGet, "auth/context", nil, nil)
	requireStatus(b.t, response, http.StatusOK)
	token, _ := response.data["csrf_token"].(string)
	if token == "" {
		b.t.Fatalf("auth/context returned no CSRF token: %s", response.body)
	}
	b.csrf = token
	return response
}

func (b *browser) login(username, password string) apiResponse {
	b.t.Helper()
	if b.csrf == "" {
		b.context()
	}
	return b.do(http.MethodPost, "auth/login", map[string]string{"username": username, "password": password}, nil)
}

func (b *browser) secondFactor(code string) apiResponse {
	b.t.Helper()
	return b.do(http.MethodPost, "auth/totp", map[string]string{"code": code}, nil)
}

func (b *browser) session() apiResponse {
	b.t.Helper()
	response := b.do(http.MethodGet, "session", nil, nil)
	if response.status == http.StatusOK {
		token, _ := response.data["csrf_token"].(string)
		b.csrf = token
	}
	return response
}

func (b *browser) logout() apiResponse {
	b.t.Helper()
	response := b.do(http.MethodPost, "auth/logout", map[string]any{}, nil)
	if response.status == http.StatusOK {
		b.csrf = ""
	}
	return response
}

func requireSessionOK(t *testing.T, b *browser) apiResponse {
	t.Helper()
	response := b.session()
	requireStatus(t, response, http.StatusOK)
	if authenticated, _ := response.data["authenticated"].(bool); !authenticated {
		t.Fatalf("session response not authenticated: %s", response.body)
	}
	if b.csrf == "" {
		t.Fatal("session response did not yield a CSRF token")
	}
	return response
}

func originOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return parsed.Scheme + "://" + parsed.Host
}
