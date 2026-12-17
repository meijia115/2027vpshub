package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
)

func writeSelfSignedCert(t *testing.T) (string, string, *x509.Certificate) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "VPS Hub M1 test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ephemeral test key: %v", err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write test certificate: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write ephemeral test key: %v", err)
	}
	return certPath, keyPath, certificate
}

func waitForAddress(t *testing.T, ready <-chan net.Addr) string {
	t.Helper()
	select {
	case addr := <-ready:
		return addr.String()
	case <-time.After(5 * time.Second):
		t.Fatal("server did not report a listening address")
		return ""
	}
}

func initializeServerDir(t *testing.T) string {
	t.Helper()
	hasher, err := auth.NewHasher(auth.Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltBytes: 16, KeyBytes: 32}, 2)
	if err != nil {
		t.Fatalf("auth.NewHasher: %v", err)
	}
	policy := auth.DefaultPolicy()
	policy.IdleTimeoutSeconds = 300
	policy.AbsoluteTimeoutSeconds = 3600
	dir := filepath.Join(t.TempDir(), "panel-data")
	if _, err := auth.Initialize(context.Background(), auth.InitOptions{
		DataDir: dir, Username: testPanelUsername, Password: testPanelPassword, EntryPath: testPanelEntry,
		Policy: &policy, Hasher: hasher, Now: (&panelClock{now: time.Now()}).Now,
	}); err != nil {
		t.Fatalf("auth.Initialize: %v", err)
	}
	return dir
}

func stopAndWait(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error during graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

func TestRunHTTPSAndGracefulShutdown(t *testing.T) {
	certPath, keyPath, cert := writeSelfSignedCert(t)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	dataDir := initializeServerDir(t)
	go func() {
		done <- Run(ctx, Config{
			ListenAddr:      "127.0.0.1:0",
			TLSCertFile:     certPath,
			TLSKeyFile:      keyPath,
			DataDir:         dataDir,
			ShutdownTimeout: 2 * time.Second,
		}, "https-test-version", slog.New(slog.NewTextHandler(io.Discard, nil)), ready)
	}()
	addr := waitForAddress(t, ready)

	roots := x509.NewCertPool()
	roots.AddCert(cert)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		}},
	}
	response, err := client.Get("https://" + addr + "/healthz")
	if err != nil {
		stopAndWait(t, cancel, done)
		t.Fatalf("HTTPS health request: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		stopAndWait(t, cancel, done)
		t.Fatalf("read HTTPS response: %v", readErr)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"version":"https-test-version"`) {
		stopAndWait(t, cancel, done)
		t.Fatalf("unexpected HTTPS health response: status=%d body=%q", response.StatusCode, string(body))
	}
	if response.TLS == nil || response.TLS.Version < tls.VersionTLS12 {
		stopAndWait(t, cancel, done)
		t.Fatalf("HTTPS response did not negotiate TLS 1.2+: %+v", response.TLS)
	}
	if got := response.Header.Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=") {
		stopAndWait(t, cancel, done)
		t.Fatalf("HSTS header missing: %q", got)
	}

	home, err := client.Get("https://" + addr + "/" + testPanelEntry + "/")
	if err == nil {
		homeBody, _ := io.ReadAll(home.Body)
		_ = home.Body.Close()
		if home.StatusCode != http.StatusOK || !strings.Contains(string(homeBody), "<div id=\"app\"></div>") {
			t.Errorf("embedded frontend did not load over HTTPS: status=%d", home.StatusCode)
		}
	} else {
		t.Errorf("HTTPS home request: %v", err)
	}
	root, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Errorf("HTTPS root request: %v", err)
	} else {
		_, _ = io.Copy(io.Discard, root.Body)
		_ = root.Body.Close()
		if root.StatusCode != http.StatusNotFound {
			t.Errorf("HTTPS root status = %d, want 404", root.StatusCode)
		}
	}
	stopAndWait(t, cancel, done)

	if _, err := client.Get("https://" + addr + "/healthz"); err == nil {
		t.Fatal("HTTPS listener still accepted connections after graceful shutdown")
	}
}

func TestRunHTTP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	dataDir := initializeServerDir(t)
	go func() {
		done <- Run(ctx, Config{ListenAddr: "127.0.0.1:0", DataDir: dataDir, ShutdownTimeout: time.Second}, "http-test-version", slog.New(slog.NewTextHandler(io.Discard, nil)), ready)
	}()
	addr := waitForAddress(t, ready)
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		stopAndWait(t, cancel, done)
		t.Fatalf("HTTP health request: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS != nil || !strings.Contains(string(body), `"status":"ok"`) {
		stopAndWait(t, cancel, done)
		t.Fatalf("unexpected HTTP health response: status=%d body=%q", response.StatusCode, string(body))
	}
	if got := response.Header.Get("Strict-Transport-Security"); got != "" {
		t.Errorf("HTTP response must not send HSTS, got %q", got)
	}
	stopAndWait(t, cancel, done)
}

func TestRunRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{"empty listen", Config{}},
		{"missing data dir", Config{ListenAddr: "127.0.0.1:0"}},
		{"cert without key", Config{ListenAddr: "127.0.0.1:0", TLSCertFile: "only-cert.pem"}},
		{"key without cert", Config{ListenAddr: "127.0.0.1:0", TLSKeyFile: "only-key.pem"}},
		{"negative timeout", Config{ListenAddr: "127.0.0.1:0", ShutdownTimeout: -time.Second}},
		{"missing TLS files", Config{ListenAddr: "127.0.0.1:0", TLSCertFile: "nope-cert.pem", TLSKeyFile: "nope-key.pem"}},
	}
	for _, tc := range tests {
		if err := Run(context.Background(), tc.cfg, "test", discardLogger(), nil); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
	if err := Run(nil, Config{ListenAddr: "127.0.0.1:0"}, "test", discardLogger(), nil); err == nil {
		t.Error("nil context: expected error, got nil")
	}
	if err := Run(context.Background(), Config{ListenAddr: "256.256.256.256:99999"}, "test", discardLogger(), nil); err == nil {
		t.Error("invalid listen address: expected error, got nil")
	}
}
