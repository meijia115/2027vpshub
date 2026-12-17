package app

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/sysinfo"
)

type stubOverviewSource struct {
	mu       sync.Mutex
	snapshot sysinfo.Snapshot
	err      error
	calls    int
}

func (s *stubOverviewSource) Sample(ctx context.Context) (sysinfo.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if err := ctx.Err(); err != nil {
		return sysinfo.Snapshot{}, err
	}
	if s.err != nil {
		return sysinfo.Snapshot{}, s.err
	}
	return s.snapshot, nil
}

func (s *stubOverviewSource) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func overviewTestSnapshot() sysinfo.Snapshot {
	cpuPercent := 37.5
	load1, load5, load15 := 0.4, 0.3, 0.2
	memoryPercent, swapPercent := 42.0, 25.0
	diskPercent := 20.0
	rx, tx := 12.5, 3.5
	uptime := uint64(3661)
	address := "203.0.113.10"
	return sysinfo.Snapshot{
		GeneratedAt:         "2026-12-17T12:00:00Z",
		RefreshAfterSeconds: 5,
		CPU: sysinfo.CPUInfo{
			State: sysinfo.StateOK, Percent: &cpuPercent, Cores: 4,
			Load1: &load1, Load5: &load5, Load15: &load15,
		},
		Memory: sysinfo.MemoryInfo{
			State: sysinfo.StateOK, TotalBytes: 4 << 30, UsedBytes: 4 << 30 * 42 / 100,
			AvailableBytes: 4 << 30 * 58 / 100, Percent: &memoryPercent,
			Swap: sysinfo.SwapInfo{State: sysinfo.SwapOK, TotalBytes: 1 << 30, UsedBytes: 1 << 28, Percent: swapPercent},
		},
		Disks: []sysinfo.DiskInfo{{
			Mount: "/", State: sysinfo.StateOK, TotalBytes: 1000, UsedBytes: 200, AvailableBytes: 800, Percent: &diskPercent,
		}},
		Network: sysinfo.NetworkInfo{
			State: sysinfo.StateOK, RXBytesPerSecond: &rx, TXBytesPerSecond: &tx, SampledAt: stringPointer("2026-12-17T12:00:00Z"),
		},
		System:   sysinfo.SystemInfo{State: sysinfo.StateOK, Architecture: "amd64", UptimeSeconds: &uptime},
		PublicIP: sysinfo.PublicIPInfo{State: sysinfo.PublicIPOK, Address: &address},
	}
}

func stringPointer(value string) *string {
	return &value
}

func overviewFloatPointer(value float64) *float64 {
	return &value
}

func requireNoOverviewLeak(t *testing.T, response apiResponse, panel *testPanel, b *browser) {
	t.Helper()
	body := string(response.body)
	for _, secret := range []string{panel.entry, testPanelPassword, b.csrf} {
		if secret != "" && strings.Contains(body, secret) {
			t.Fatalf("overview response leaked a configured secret or session value")
		}
	}
}

func TestOverviewRequiresSessionAndIsStrictlyReadOnly(t *testing.T) {
	source := &stubOverviewSource{snapshot: overviewTestSnapshot()}
	panel := newTestPanel(t, func(cfg *testPanelConfig) { cfg.overview = source })
	b := newBrowser(t, panel)

	// Deny-by-default: authentication happens before routing/method handling.
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodHead, http.MethodOptions} {
		response := b.do(method, "overview", nil, nil)
		requireStatus(t, response, http.StatusUnauthorized)
		if response.header.Get("Cache-Control") != "no-store" {
			t.Errorf("anonymous %s overview Cache-Control = %q, want no-store", method, response.header.Get("Cache-Control"))
		}
		if !strings.HasPrefix(response.header.Get("Content-Type"), "application/json") {
			t.Errorf("anonymous %s overview Content-Type = %q, want JSON", method, response.header.Get("Content-Type"))
		}
		if method != http.MethodHead {
			requireErrorCode(t, response, http.StatusUnauthorized, auth.CodeUnauthorized)
			if code, _ := response.data["code"].(string); code != auth.CodeUnauthorized {
				t.Errorf("anonymous %s overview code = %q", method, code)
			}
		}
	}
	if source.callCount() != 0 {
		t.Fatalf("anonymous requests reached the overview collector %d times", source.callCount())
	}

	requireStatus(t, b.login(testPanelUsername, testPanelPassword), http.StatusOK)
	requireSessionOK(t, b)

	// M2's existing mutation guard still applies before method rejection: a
	// POST without the session CSRF token is a 403, never a data read.
	withoutCSRF := b.do(http.MethodPost, "overview", map[string]any{}, func(r *http.Request) {
		r.Header.Del(csrfHeaderName)
	})
	requireErrorCode(t, withoutCSRF, http.StatusForbidden, "csrf_invalid")

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		response := b.do(method, "overview", map[string]any{}, nil)
		requireErrorCode(t, response, http.StatusMethodNotAllowed, "method_not_allowed")
		if response.header.Get("Allow") != http.MethodGet {
			t.Errorf("%s overview Allow = %q, want GET", method, response.header.Get("Allow"))
		}
		if response.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s overview Cache-Control = %q, want no-store", method, response.header.Get("Cache-Control"))
		}
		if !strings.HasPrefix(response.header.Get("Content-Type"), "application/json") {
			t.Errorf("%s overview Content-Type = %q, want JSON", method, response.header.Get("Content-Type"))
		}
	}
	head := b.do(http.MethodHead, "overview", nil, nil)
	requireStatus(t, head, http.StatusMethodNotAllowed)
	if head.header.Get("Allow") != http.MethodGet || head.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("HEAD overview headers = %v, want Allow GET and no-store", head.header)
	}
	if len(head.body) != 0 {
		t.Fatalf("HEAD overview returned a body: %q", head.body)
	}

	// The exact route only: no sibling, trailing-slash or case-folded alias.
	for _, rest := range []string{"overview/", "overview/extra", "Overview", "overview-extra"} {
		response := b.do(http.MethodGet, rest, nil, nil)
		requireErrorCode(t, response, http.StatusNotFound, "not_found")
		if response.header.Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s Cache-Control = %q, want no-store", rest, response.header.Get("Cache-Control"))
		}
	}
	if source.callCount() != 0 {
		t.Fatalf("rejected methods/paths reached the overview collector %d times", source.callCount())
	}

	// A successful GET needs the live session cookie but no CSRF header and no
	// request body. It returns the read-only snapshot with JSON/no-store.
	response := b.do(http.MethodGet, "overview", nil, nil)
	requireStatus(t, response, http.StatusOK)
	if source.callCount() != 1 {
		t.Fatalf("successful overview collector calls = %d, want 1", source.callCount())
	}
	if response.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("overview Cache-Control = %q, want no-store", response.header.Get("Cache-Control"))
	}
	if !strings.HasPrefix(response.header.Get("Content-Type"), "application/json") {
		t.Fatalf("overview Content-Type = %q", response.header.Get("Content-Type"))
	}
	if !strings.Contains(response.header.Get("Content-Security-Policy"), "default-src 'self'") ||
		response.header.Get("X-Content-Type-Options") != "nosniff" || response.header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("overview is missing existing security headers: %v", response.header)
	}
	requireNoOverviewLeak(t, response, panel, b)
	if response.data["refresh_after_seconds"] != float64(5) || response.data["generated_at"] != "2026-12-17T12:00:00Z" {
		t.Fatalf("overview metadata unexpected: %s", response.body)
	}
	cpu, ok := response.data["cpu"].(map[string]any)
	if !ok || cpu["state"] != "ok" || cpu["percent"] != 37.5 || cpu["cores"] != float64(4) {
		t.Fatalf("unexpected CPU payload: %s", response.body)
	}
	disks, ok := response.data["disks"].([]any)
	if !ok || len(disks) != 1 {
		t.Fatalf("unexpected disks payload: %s", response.body)
	}
	disk, _ := disks[0].(map[string]any)
	if disk["mount"] != "/" || disk["percent"] != float64(20) || disk["state"] != "ok" {
		t.Fatalf("unexpected root disk payload: %s", response.body)
	}
	allowedTopLevel := map[string]bool{
		"generated_at": true, "refresh_after_seconds": true, "cpu": true, "memory": true,
		"disks": true, "network": true, "system": true, "public_ip": true,
	}
	for key := range response.data {
		if !allowedTopLevel[key] {
			t.Errorf("overview exposed an unexpected top-level field %q", key)
		}
	}

	// Logout revokes the session server-side; the former cookie can no longer
	// read overview data and must not increase collector calls.
	targetURL, err := url.Parse(b.origin + panel.prefix + "/api/")
	if err != nil {
		t.Fatalf("parse test origin: %v", err)
	}
	var oldSessionCookie *http.Cookie
	for _, cookie := range b.client.Jar.Cookies(targetURL) {
		if cookie.Name == sessionCookieName {
			oldSessionCookie = cookie
		}
	}
	if oldSessionCookie == nil || oldSessionCookie.Value == "" {
		t.Fatal("login did not leave a session cookie in the browser jar")
	}
	requireStatus(t, b.logout(), http.StatusOK)
	afterLogout := b.do(http.MethodGet, "overview", nil, nil)
	requireErrorCode(t, afterLogout, http.StatusUnauthorized, auth.CodeUnauthorized)
	if afterLogout.header.Get("Cache-Control") != "no-store" {
		t.Fatal("logged-out overview response is missing no-store")
	}
	replayed := b.raw(http.MethodGet, panel.prefix+"/api/overview", nil, "", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: oldSessionCookie.Value})
	})
	requireErrorCode(t, replayed, http.StatusUnauthorized, auth.CodeUnauthorized)
	if source.callCount() != 1 {
		t.Fatalf("logged-out overview reached the collector: calls=%d", source.callCount())
	}
}

func TestOverviewReturnsPartialDataNullsAndPrivateIPPlaceholder(t *testing.T) {
	memoryPercent := 90.0
	diskPercent := 20.0
	now := "2026-12-17T12:30:00Z"
	snapshot := sysinfo.Snapshot{
		GeneratedAt:         now,
		RefreshAfterSeconds: 5,
		CPU: sysinfo.CPUInfo{
			State: sysinfo.StateSampling, Percent: nil, Cores: 2,
			Load1: overviewFloatPointer(0.75), Load5: nil, Load15: overviewFloatPointer(0.25),
		},
		Memory: sysinfo.MemoryInfo{
			State: sysinfo.StateWarning, TotalBytes: 1000, UsedBytes: 900, AvailableBytes: 100,
			Percent: &memoryPercent, HighUsage: true,
			Swap: sysinfo.SwapInfo{State: sysinfo.SwapMissing},
		},
		Disks: []sysinfo.DiskInfo{
			{Mount: "/", State: sysinfo.StateOK, TotalBytes: 1000, UsedBytes: 200, AvailableBytes: 800, Percent: &diskPercent},
			{Mount: "/var/www", State: sysinfo.StateUnavailable},
		},
		Network:  sysinfo.NetworkInfo{State: sysinfo.StateSampling, SampledAt: &now},
		System:   sysinfo.SystemInfo{State: sysinfo.StateUnavailable, Architecture: "arm64"},
		PublicIP: sysinfo.PublicIPInfo{State: sysinfo.PublicIPDisabled},
	}
	source := &stubOverviewSource{snapshot: snapshot}
	panel := newTestPanel(t, func(cfg *testPanelConfig) { cfg.overview = source })
	b := newBrowser(t, panel)
	requireStatus(t, b.login(testPanelUsername, testPanelPassword), http.StatusOK)
	requireSessionOK(t, b)

	response := b.do(http.MethodGet, "overview", nil, nil)
	requireStatus(t, response, http.StatusOK)
	requireNoOverviewLeak(t, response, panel, b)
	cpu, _ := response.data["cpu"].(map[string]any)
	if cpu["state"] != "sampling" || cpu["percent"] != nil || cpu["load_5"] != nil || cpu["load_1"] != 0.75 {
		t.Fatalf("sampling CPU should keep null rate and available load values: %s", response.body)
	}
	memory, _ := response.data["memory"].(map[string]any)
	swap, _ := memory["swap"].(map[string]any)
	if memory["state"] != "warning" || memory["high_usage"] != true || memory["percent"] != 90.0 ||
		swap["state"] != "missing" || swap["total_bytes"] != float64(0) {
		t.Fatalf("memory warning/missing Swap shape unexpected: %s", response.body)
	}
	disks, _ := response.data["disks"].([]any)
	if len(disks) != 2 {
		t.Fatalf("future disk list was not preserved: %s", response.body)
	}
	secondDisk, _ := disks[1].(map[string]any)
	if secondDisk["mount"] != "/var/www" || secondDisk["state"] != "unavailable" || secondDisk["percent"] != nil {
		t.Fatalf("unavailable disk shape unexpected: %s", response.body)
	}
	network, _ := response.data["network"].(map[string]any)
	if network["state"] != "sampling" || network["rx_bytes_per_second"] != nil || network["tx_bytes_per_second"] != nil || network["sampled_at"] != now {
		t.Fatalf("network sampling shape unexpected: %s", response.body)
	}
	system, _ := response.data["system"].(map[string]any)
	if system["state"] != "unavailable" || system["architecture"] != "arm64" || system["uptime_seconds"] != nil {
		t.Fatalf("unavailable system shape unexpected: %s", response.body)
	}
	publicIP, _ := response.data["public_ip"].(map[string]any)
	if publicIP["state"] != "disabled" || publicIP["address"] != nil {
		t.Fatalf("privacy-preserving public IP shape unexpected: %s", response.body)
	}
}

func TestOverviewCollectorFailureReturnsGenericChineseError(t *testing.T) {
	source := &stubOverviewSource{err: errors.New("open /opt/vpshub/private-collector.go:123: internal stack trace marker")}
	panel := newTestPanel(t, func(cfg *testPanelConfig) { cfg.overview = source })
	b := newBrowser(t, panel)
	requireStatus(t, b.login(testPanelUsername, testPanelPassword), http.StatusOK)
	requireSessionOK(t, b)

	response := b.do(http.MethodGet, "overview", nil, nil)
	requireErrorCode(t, response, http.StatusInternalServerError, auth.CodeInternal)
	if response.data["error"] != "服务暂时不可用，请稍后重试" {
		t.Fatalf("collector failure error message = %v, want generic Chinese message", response.data["error"])
	}
	if response.header.Get("Cache-Control") != "no-store" ||
		!strings.HasPrefix(response.header.Get("Content-Type"), "application/json") {
		t.Fatalf("collector failure response headers = %v", response.header)
	}
	body := string(response.body)
	for _, forbidden := range []string{"/opt/", "private-collector", "stack trace", "panic", "goroutine", "collector.go"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("collector error response leaked %q: %s", forbidden, body)
		}
	}
	if strings.Contains(body, panel.entry) {
		t.Fatal("collector error response leaked the configured entry path")
	}
	if source.callCount() != 1 {
		t.Fatalf("collector error calls = %d, want 1", source.callCount())
	}
}

func TestNewHandlerRejectsMissingOverviewSource(t *testing.T) {
	panel := newTestPanel(t, nil)
	if _, err := newHandler("test", fixtureWebFS(), false, discardLogger(), panel.svc, nil); err == nil {
		t.Fatal("newHandler succeeded without an overview source")
	}
}

func TestOverviewWithProductionHostCollectorReturnsSnapshot(t *testing.T) {
	// This uses the same sysinfo.NewHostCollector wiring as NewHandler without
	// asserting host-specific values. It therefore exercises real Linux syscalls
	// and /sys readers on CI, while non-Linux hosts must return the same JSON
	// shape with honest unavailable states.
	panel := newTestPanel(t, nil)
	b := newBrowser(t, panel)
	requireStatus(t, b.login(testPanelUsername, testPanelPassword), http.StatusOK)
	requireSessionOK(t, b)

	response := b.do(http.MethodGet, "overview", nil, nil)
	requireStatus(t, response, http.StatusOK)
	if response.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("production overview Cache-Control = %q, want no-store", response.header.Get("Cache-Control"))
	}
	if !strings.HasPrefix(response.header.Get("Content-Type"), "application/json") {
		t.Fatalf("production overview Content-Type = %q", response.header.Get("Content-Type"))
	}
	for _, key := range []string{"generated_at", "refresh_after_seconds", "cpu", "memory", "disks", "network", "system", "public_ip"} {
		if _, ok := response.data[key]; !ok {
			t.Errorf("production overview is missing %q", key)
		}
	}
	if response.data["refresh_after_seconds"] != float64(5) || response.data["generated_at"] == "" {
		t.Fatalf("production overview metadata unexpected: %s", response.body)
	}
	disks, ok := response.data["disks"].([]any)
	if !ok || len(disks) == 0 {
		t.Fatalf("production overview disks should always contain the root entry: %s", response.body)
	}
	publicIP, ok := response.data["public_ip"].(map[string]any)
	if !ok || publicIP["state"] != "disabled" || publicIP["address"] != nil {
		t.Fatalf("production overview must not perform a public IP lookup: %s", response.body)
	}
}
