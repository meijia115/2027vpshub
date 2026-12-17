package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	testUsername = "admin"
	testPassword = "Correct-Horse-42!"
	testEntry    = "test-entry-path"
)

var baseTestTime = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: baseTestTime}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func testHasher(t *testing.T) *Hasher {
	t.Helper()
	hasher, err := NewHasher(Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltBytes: 16, KeyBytes: 32}, 2)
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	return hasher
}

func testPolicy() SecurityPolicy {
	return SecurityPolicy{
		IdleTimeoutSeconds:     300,
		AbsoluteTimeoutSeconds: 3600,
		LockoutThreshold:       5,
		LockoutDurationSeconds: 2,
		FailureWindowSeconds:   60,
		MaxOTPAttempts:         3,
	}
}

type testEnv struct {
	svc    *Service
	dir    string
	clock  *fakeClock
	logs   *lockedBuffer
	logger *slog.Logger
	hasher *Hasher
	init   InitResult
}

func newTestEnv(t *testing.T, mutate func(*InitOptions), sinks ...AlertSink) *testEnv {
	t.Helper()
	clock := newFakeClock()
	policy := testPolicy()
	hasher := testHasher(t)
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	dir := filepath.Join(t.TempDir(), "panel-data")
	options := InitOptions{
		DataDir:   dir,
		Username:  testUsername,
		Password:  testPassword,
		EntryPath: testEntry,
		Policy:    &policy,
		Now:       clock.Now,
		Hasher:    hasher,
		Logger:    logger,
	}
	if mutate != nil {
		mutate(&options)
	}
	result, err := Initialize(context.Background(), options)
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	svc, err := Open(context.Background(), OpenOptions{
		DataDir: result.DataDir,
		Now:     clock.Now,
		Hasher:  hasher,
		Logger:  logger,
		Sinks:   sinks,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return &testEnv{svc: svc, dir: result.DataDir, clock: clock, logs: logs, logger: logger, hasher: hasher, init: result}
}

func totpCodeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1, Skew: 0,
	})
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	return code
}

func wrongTOTPCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code := totpCodeAt(t, secret, at)
	last := code[len(code)-1]
	replacement := byte('0')
	if last == '0' {
		replacement = '1'
	}
	return code[:len(code)-1] + string(replacement)
}

func requireAuthCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", code)
	}
	authErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected *auth.Error code %q, got %T: %v", code, err, err)
	}
	if authErr.Code != code {
		t.Fatalf("error code = %q, want %q (message %q, underlying %v)", authErr.Code, code, authErr.Message, authErr.Err)
	}
}

func auditTypes(t *testing.T, svc *Service) []string {
	t.Helper()
	rows, err := svc.db.Query(`SELECT event_type FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatalf("query audit events: %v", err)
	}
	defer rows.Close()
	var types []string
	for rows.Next() {
		var eventType string
		if err := rows.Scan(&eventType); err != nil {
			t.Fatalf("scan audit event: %v", err)
		}
		types = append(types, eventType)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate audit events: %v", err)
	}
	return types
}

func requireAuditContains(t *testing.T, svc *Service, wanted ...EventType) {
	t.Helper()
	seen := make(map[string]bool)
	for _, eventType := range auditTypes(t, svc) {
		seen[eventType] = true
	}
	for _, eventType := range wanted {
		if !seen[string(eventType)] {
			t.Errorf("audit log is missing event %q; present=%v", eventType, auditTypes(t, svc))
		}
	}
}

func queryInt(t *testing.T, svc *Service, query string, args ...any) int {
	t.Helper()
	var value int
	if err := svc.db.QueryRow(query, args...).Scan(&value); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return value
}

func rawFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func digest(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

func hexOf(raw []byte) string { return hex.EncodeToString(raw) }

func sessionCount(t *testing.T, svc *Service, activeOnly bool) int {
	t.Helper()
	query := `SELECT COUNT(*) FROM sessions`
	if activeOnly {
		query += ` WHERE revoked_at IS NULL`
	}
	return queryInt(t, svc, query)
}

func describeError(err error) string {
	if err == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%T(%v)", err, err)
}
