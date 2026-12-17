package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestInitializeIsAtomicPrivateRepeatableAndHasNoPlaintextPassword(t *testing.T) {
	env := newTestEnv(t, nil)
	if env.init.Username != testUsername || env.init.EntryPath != testEntry {
		t.Fatalf("unexpected init result: %+v", env.init)
	}
	for _, name := range []string{"panel.db", "master.key"} {
		if info, err := os.Stat(filepath.Join(env.dir, name)); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("initialized file %s missing or not regular: %v", name, err)
		}
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(env.dir); info.Mode().Perm() != 0o700 {
			t.Fatalf("data directory mode = %o, want 700", info.Mode().Perm())
		}
		for _, name := range []string{"panel.db", "master.key"} {
			if info, _ := os.Stat(filepath.Join(env.dir, name)); info.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
			}
		}
	}
	storedHash, err := getSetting(context.Background(), env.svc.db, settingEntryPath)
	if err != nil || storedHash != testEntry {
		t.Fatalf("stored entry = %q, %v", storedHash, err)
	}
	var passwordHash string
	if err := env.svc.db.QueryRow(`SELECT password_hash FROM admins WHERE id=1`).Scan(&passwordHash); err != nil {
		t.Fatalf("read password hash: %v", err)
	}
	if passwordHash == testPassword || strings.Contains(passwordHash, testPassword) || !strings.HasPrefix(passwordHash, "$argon2id$") {
		t.Fatal("password was not stored as a salted Argon2id hash")
	}
	if strings.Contains(env.logs.String(), testPassword) {
		t.Fatal("initialization log contains the administrator password")
	}
	// A second initialization must fail without changing the directory.
	policy := testPolicy()
	_, err = Initialize(context.Background(), InitOptions{
		DataDir: env.dir, Username: "someone-else", Password: "Other-Correct-Horse-88!",
		EntryPath: "other-entry-path", Policy: &policy, Hasher: env.hasher, Logger: env.logger,
	})
	requireAuthCode(t, err, CodeAlreadyInitialized)
	var stillUsername string
	if err := env.svc.db.QueryRow(`SELECT username FROM admins WHERE id=1`).Scan(&stillUsername); err != nil || stillUsername != testUsername {
		t.Fatalf("original admin changed after refused re-init: %q, %v", stillUsername, err)
	}
	if _, err := env.svc.Login(context.Background(), testUsername, testPassword, "203.0.113.10", ""); err != nil {
		t.Fatalf("original credentials stopped working after refused re-init: %v", err)
	}
	requireAuditContains(t, env.svc, EventAdminInitialized)

	// Refuse an existing non-empty directory and leave its contents untouched.
	existing := t.TempDir()
	marker := filepath.Join(existing, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatalf("WriteFile marker: %v", err)
	}
	_, err = Initialize(context.Background(), InitOptions{
		DataDir: existing, Username: testUsername, Password: testPassword, Policy: &policy, Hasher: env.hasher,
	})
	requireAuthCode(t, err, CodeAlreadyInitialized)
	if got, err := os.ReadFile(marker); err != nil || string(got) != "keep" {
		t.Fatalf("existing directory content changed: %q, %v", got, err)
	}

	// Validation failures happen before any filesystem change.
	missing := filepath.Join(t.TempDir(), "not-created")
	_, err = Initialize(context.Background(), InitOptions{
		DataDir: missing, Username: testUsername, Password: "short", Policy: &policy, Hasher: env.hasher,
	})
	requireAuthCode(t, err, CodeWeakPassword)
	if _, statErr := os.Stat(missing); !os.IsNotExist(statErr) {
		t.Fatalf("invalid initialization left a data directory behind: %v", statErr)
	}
	// A missing master key is never regenerated automatically.
	if err := env.svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	keyPath := filepath.Join(env.dir, "master.key")
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("remove test master key: %v", err)
	}
	if _, err := Open(context.Background(), OpenOptions{DataDir: env.dir, Hasher: env.hasher}); err == nil {
		t.Fatal("Open succeeded without master.key")
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatal("Open regenerated a missing master key")
	}
}

func TestInitializeEmptyEntryPathGeneratesRandomPath(t *testing.T) {
	env := newTestEnv(t, func(options *InitOptions) { options.EntryPath = "" })
	if len(env.svc.EntryPath()) != 24 {
		t.Fatalf("generated entry length = %d, want 24", len(env.svc.EntryPath()))
	}
	if err := ValidateEntryPath(env.svc.EntryPath()); err != nil {
		t.Fatalf("generated entry path invalid: %v", err)
	}
	if strings.Contains(env.logs.String(), env.svc.EntryPath()) {
		t.Fatal("entry path leaked into structured logs")
	}
}

func TestLoginSessionRotationIdleAbsoluteExpiryAndLogout(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	const ip = "203.0.113.5"
	for name, credentials := range map[string][2]string{
		"wrong-password":  {testUsername, "Wrong-Password-99!"},
		"unknown-account": {"nobody-here", "Wrong-Password-99!"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := env.svc.Login(ctx, credentials[0], credentials[1], ip, "")
			requireAuthCode(t, err, CodeInvalidCredentials)
		})
	}
	// Use a different source for the main flow so prior failures do not count
	// toward this source's bucket in short-window tests.
	const mainIP = "203.0.113.6"
	result, err := env.svc.Login(ctx, strings.ToUpper(testUsername), testPassword, mainIP, "")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if result.RequiresTOTP || result.Token == "" || len(result.Token) < 43 {
		t.Fatalf("unexpected login result: %+v", result)
	}
	var tokenHash []byte
	if err := env.svc.db.QueryRow(`SELECT token_hash FROM sessions LIMIT 1`).Scan(&tokenHash); err != nil {
		t.Fatalf("read session hash: %v", err)
	}
	if !bytes.Equal(tokenHash, digest(result.Token)) || string(tokenHash) == result.Token {
		t.Fatal("session cookie token was not stored as its SHA-256 digest")
	}
	if strings.Contains(env.logs.String(), result.Token) {
		t.Fatal("session token leaked into logs")
	}
	info, err := env.svc.Authenticate(ctx, result.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if info.Username != testUsername || info.CSRFToken == "" || info.CSRFToken == result.Token {
		t.Fatalf("unexpected session info: user=%q csrf-length=%d", info.Username, len(info.CSRFToken))
	}
	if got, err := env.svc.issueForTest(info.CSRFToken); err != nil || got {
		t.Fatalf("CSRF token unexpectedly matched a stored session token: matched=%v err=%v", got, err)
	}
	// Idle time slides while requests keep arriving.
	env.clock.Advance(200 * time.Second)
	if _, err := env.svc.Authenticate(ctx, result.Token); err != nil {
		t.Fatalf("session expired before idle timeout: %v", err)
	}
	env.clock.Advance(301 * time.Second)
	if _, err := env.svc.Authenticate(ctx, result.Token); err == nil {
		t.Fatal("idle-expired session still authenticated")
	} else {
		requireAuthCode(t, err, CodeUnauthorized)
	}
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM sessions WHERE revoked_at IS NOT NULL`); got != 1 {
		t.Fatalf("idle-expired sessions marked revoked = %d, want 1", got)
	}

	// Absolute expiry applies even when activity keeps the idle timer fresh.
	absoluteStart := env.clock.Now()
	token, err := env.svc.Login(ctx, testUsername, testPassword, mainIP, "")
	if err != nil {
		t.Fatalf("Login for absolute expiry: %v", err)
	}
	if _, err := env.svc.Authenticate(ctx, token.Token); err != nil {
		t.Fatalf("new session invalid: %v", err)
	}
	for i := 0; i < 23; i++ {
		env.clock.Advance(150 * time.Second)
		if _, err := env.svc.Authenticate(ctx, token.Token); err != nil {
			t.Fatalf("session expired before absolute timeout at +%ds: %v", int(env.clock.Now().Sub(absoluteStart)/time.Second), err)
		}
	}
	if env.clock.Now().Sub(absoluteStart) != 3450*time.Second {
		t.Fatalf("test clock setup wrong: %s", env.clock.Now().Sub(absoluteStart))
	}
	env.clock.Advance(150 * time.Second)
	if _, err := env.svc.Authenticate(ctx, token.Token); err == nil {
		t.Fatal("session survived its absolute expiry")
	} else {
		requireAuthCode(t, err, CodeUnauthorized)
	}

	// Logout is immediate server-side revocation, not only cookie deletion.
	login, err := env.svc.Login(ctx, testUsername, testPassword, mainIP, "")
	if err != nil {
		t.Fatalf("Login for logout: %v", err)
	}
	if _, err := env.svc.Authenticate(ctx, login.Token); err != nil {
		t.Fatalf("session before logout invalid: %v", err)
	}
	if err := env.svc.Logout(ctx, login.Token, mainIP); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := env.svc.Authenticate(ctx, login.Token); err == nil {
		t.Fatal("logged-out session still authenticated")
	}
	if err := env.svc.Logout(ctx, login.Token, mainIP); err != nil {
		t.Fatalf("second Logout should be idempotent: %v", err)
	}

	// Session fixation defense: logging in with a presented session always
	// issues a different token and revokes the old one.
	first, err := env.svc.Login(ctx, testUsername, testPassword, mainIP, "")
	if err != nil {
		t.Fatalf("Login first: %v", err)
	}
	second, err := env.svc.Login(ctx, testUsername, testPassword, mainIP, first.Token)
	if err != nil {
		t.Fatalf("Login second: %v", err)
	}
	if first.Token == second.Token {
		t.Fatal("login reused the presented session token")
	}
	if _, err := env.svc.Authenticate(ctx, first.Token); err == nil {
		t.Fatal("presented session token was not revoked on re-login")
	}
	if _, err := env.svc.Authenticate(ctx, second.Token); err != nil {
		t.Fatalf("replacement session invalid: %v", err)
	}
	requireAuditContains(t, env.svc, EventLoginFailed, EventLoginSucceeded, EventLogout)
	for _, plaintext := range []string{testPassword, "Wrong-Password-99!", first.Token, second.Token} {
		if strings.Contains(env.logs.String(), plaintext) {
			t.Fatal("sensitive credential appeared in structured logs")
		}
	}
}

// issueForTest only documents that the session CSRF token is not itself a
// stored session token; it is removed by the compiler if unused.
func (s *Service) issueForTest(csrf string) (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE token_hash = ?`, []byte(csrf)).Scan(&count)
	return count > 0, err
}

func TestPasswordChangeRevokesEverySessionAndEnforcesPolicy(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	const ip = "203.0.113.7"
	first, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil {
		t.Fatalf("Login first: %v", err)
	}
	second, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil {
		t.Fatalf("Login second: %v", err)
	}
	requireAuthCode(t, env.svc.ChangePassword(ctx, 1, "Wrong-Current-42!", "New-Correct-Horse-77!", ip), CodeCurrentPasswordInvalid)
	if _, err := env.svc.Authenticate(ctx, first.Token); err != nil {
		t.Fatalf("wrong current password revoked a session: %v", err)
	}
	requireAuthCode(t, env.svc.ChangePassword(ctx, 1, testPassword, "short", ip), CodeWeakPassword)
	requireAuthCode(t, env.svc.ChangePassword(ctx, 1, testPassword, testPassword, ip), CodePasswordReuse)
	const newPassword = "New-Correct-Horse-77!"
	if err := env.svc.ChangePassword(ctx, 1, testPassword, newPassword, ip); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	for _, token := range []string{first.Token, second.Token} {
		if _, err := env.svc.Authenticate(ctx, token); err == nil {
			t.Fatal("old session survived password change")
		}
	}
	if got := sessionCount(t, env.svc, true); got != 0 {
		t.Fatalf("active sessions after password change = %d, want 0", got)
	}
	_, err = env.svc.Login(ctx, testUsername, testPassword, ip, "")
	requireAuthCode(t, err, CodeInvalidCredentials)
	if _, err := env.svc.Login(ctx, testUsername, newPassword, ip, ""); err != nil {
		t.Fatalf("new password login failed: %v", err)
	}
	requireAuditContains(t, env.svc, EventPasswordChangeFailed, EventPasswordChanged)
	if strings.Contains(env.logs.String(), newPassword) || strings.Contains(env.logs.String(), testPassword) {
		t.Fatal("password leaked into logs during password change")
	}
}

func TestTemporaryLockoutCoversPairAccountAndSourceAndRecovers(t *testing.T) {
	ctx := context.Background()
	t.Run("account and source pair", func(t *testing.T) {
		env := newTestEnv(t, func(options *InitOptions) {
			options.Policy.LockoutThreshold = 2
			options.Policy.LockoutDurationSeconds = 2
			options.Policy.FailureWindowSeconds = 60
		})
		const ip = "203.0.113.20"
		_, err := env.svc.Login(ctx, testUsername, "Wrong-Password-99!", ip, "")
		requireAuthCode(t, err, CodeInvalidCredentials)
		_, err = env.svc.Login(ctx, testUsername, "Wrong-Password-99!", ip, "")
		var limited *Error
		if !errors.As(err, &limited) || limited.Code != CodeRateLimited || limited.RetryAfterSeconds != 2 {
			t.Fatalf("second failure error = %v, want code=rate_limited retry=2", describeError(err))
		}
		before := sessionCount(t, env.svc, true)
		_, err = env.svc.Login(ctx, testUsername, testPassword, ip, "")
		requireAuthCode(t, err, CodeRateLimited)
		if sessionCount(t, env.svc, true) != before {
			t.Fatal("locked login created a session")
		}
		env.clock.Advance(time.Second)
		_, err = env.svc.Login(ctx, testUsername, testPassword, ip, "")
		requireAuthCode(t, err, CodeRateLimited)
		env.clock.Advance(time.Second)
		if _, err := env.svc.Login(ctx, testUsername, testPassword, ip, ""); err != nil {
			t.Fatalf("login did not recover after temporary lock expired: %v", err)
		}
		// A success clears the buckets, so one fresh typo is not immediately a lock.
		_, err = env.svc.Login(ctx, testUsername, "Wrong-Password-99!", ip, "")
		requireAuthCode(t, err, CodeInvalidCredentials)
		requireAuditContains(t, env.svc, EventLoginLocked, EventLoginRateLimited, EventLoginFailed)
		if strings.Contains(env.logs.String(), "Wrong-Password-99!") || strings.Contains(env.logs.String(), ip) {
			t.Fatal("password or raw source IP leaked into logs")
		}
	})

	t.Run("account-global across sources", func(t *testing.T) {
		env := newTestEnv(t, func(options *InitOptions) {
			options.Policy.LockoutThreshold = 2
			options.Policy.LockoutDurationSeconds = 2
		})
		for i := 1; i <= 3; i++ {
			_, err := env.svc.Login(ctx, testUsername, "Wrong-Password-99!", fmt.Sprintf("203.0.113.%d", i), "")
			requireAuthCode(t, err, CodeInvalidCredentials)
		}
		_, err := env.svc.Login(ctx, testUsername, "Wrong-Password-99!", "203.0.113.4", "")
		requireAuthCode(t, err, CodeRateLimited)
		_, err = env.svc.Login(ctx, testUsername, testPassword, "203.0.113.50", "")
		requireAuthCode(t, err, CodeRateLimited)
		env.clock.Advance(3 * time.Second)
		if _, err := env.svc.Login(ctx, testUsername, testPassword, "203.0.113.50", ""); err != nil {
			t.Fatalf("account lock did not expire: %v", err)
		}
	})

	t.Run("source-global across usernames", func(t *testing.T) {
		env := newTestEnv(t, func(options *InitOptions) {
			options.Policy.LockoutThreshold = 2
			options.Policy.LockoutDurationSeconds = 2
		})
		const ip = "203.0.113.77"
		for i := 1; i <= 7; i++ {
			_, err := env.svc.Login(ctx, fmt.Sprintf("user-%c", 'a'+i), "Wrong-Password-99!", ip, "")
			requireAuthCode(t, err, CodeInvalidCredentials)
		}
		_, err := env.svc.Login(ctx, "user-h", "Wrong-Password-99!", ip, "")
		requireAuthCode(t, err, CodeRateLimited)
		_, err = env.svc.Login(ctx, testUsername, testPassword, ip, "")
		requireAuthCode(t, err, CodeRateLimited)
		env.clock.Advance(3 * time.Second)
		if _, err := env.svc.Login(ctx, testUsername, testPassword, ip, ""); err != nil {
			t.Fatalf("source lock did not expire: %v", err)
		}
	})
}

func TestConcurrentSessionsAuthenticateAndLogoutSafely(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	const workers = 12
	tokens := make([]string, workers)
	errs := make(chan error, workers)
	var wait sync.WaitGroup
	for i := 0; i < workers; i++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			result, err := env.svc.Login(ctx, testUsername, testPassword, "203.0.113.90", "")
			if err != nil {
				errs <- err
				return
			}
			tokens[index] = result.Token
		}(i)
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Login: %v", err)
	}
	seen := make(map[string]bool)
	for _, token := range tokens {
		if token == "" || seen[token] {
			t.Fatalf("concurrent login issued empty or duplicate token")
		}
		seen[token] = true
	}
	if got := sessionCount(t, env.svc, true); got != workers {
		t.Fatalf("active concurrent sessions = %d, want %d", got, workers)
	}
	errs = make(chan error, workers)
	for _, token := range tokens {
		wait.Add(1)
		go func(current string) {
			defer wait.Done()
			if _, err := env.svc.Authenticate(ctx, current); err != nil {
				errs <- err
			}
		}(token)
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Authenticate: %v", err)
	}
	// Logout the same token concurrently: exactly one revocation/audit event
	// should observe the live session, and later authentication must fail.
	var logoutGroup sync.WaitGroup
	for i := 0; i < 6; i++ {
		logoutGroup.Add(1)
		go func() {
			defer logoutGroup.Done()
			_ = env.svc.Logout(ctx, tokens[0], "203.0.113.90")
		}()
	}
	logoutGroup.Wait()
	if _, err := env.svc.Authenticate(ctx, tokens[0]); err == nil {
		t.Fatal("concurrently logged-out session still authenticated")
	}
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM audit_events WHERE event_type = ?`, string(EventLogout)); got != 1 {
		t.Fatalf("concurrent logout audit count = %d, want 1", got)
	}
}
