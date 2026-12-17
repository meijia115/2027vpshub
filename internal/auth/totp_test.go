package auth

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func assertRecoverySet(t *testing.T, codes []string) {
	t.Helper()
	if len(codes) != recoveryCodeCount {
		t.Fatalf("recovery code count = %d, want %d", len(codes), recoveryCodeCount)
	}
	seen := make(map[string]bool)
	for _, formatted := range codes {
		normalized, ok := normalizeRecoveryCode(formatted)
		if !ok || len(normalized) != recoveryPlaintextBytes {
			t.Fatalf("malformed recovery code %q", formatted)
		}
		if len(formatted) != recoveryPlaintextBytes+4 {
			t.Fatalf("unexpected recovery display length: %q", formatted)
		}
		if seen[normalized] {
			t.Fatal("recovery code set contains a duplicate")
		}
		seen[normalized] = true
	}
}

func TestMatchTOTPStepHonorsRFCWindowAndRejectsReplay(t *testing.T) {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: totpIssuer, AccountName: testUsername, Period: 30, SecretSize: 20, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}
	secret := key.Secret()
	now := baseTestTime
	currentStep := now.Unix() / 30
	previous := totpCodeAt(t, secret, now.Add(-30*time.Second))
	previous2 := totpCodeAt(t, secret, now.Add(-60*time.Second))
	current := totpCodeAt(t, secret, now)
	next := totpCodeAt(t, secret, now.Add(30*time.Second))
	next2 := totpCodeAt(t, secret, now.Add(60*time.Second))
	if matched, step, replay, err := matchTOTPStep(secret, previous, now, -1); err != nil || !matched || replay || step != currentStep-1 {
		t.Fatalf("previous-step match = %v, %d, %v, %v", matched, step, replay, err)
	}
	if matched, _, _, err := matchTOTPStep(secret, previous2, now, -1); err != nil || matched {
		t.Fatalf("two steps in the past matched: %v, %v", matched, err)
	}
	if matched, step, _, err := matchTOTPStep(secret, current, now, -1); err != nil || !matched || step != currentStep {
		t.Fatalf("current-step match = %v, %d, %v", matched, step, err)
	}
	if matched, step, _, err := matchTOTPStep(secret, next, now, -1); err != nil || !matched || step != currentStep+1 {
		t.Fatalf("next-step match = %v, %d, %v", matched, step, err)
	}
	if matched, _, _, err := matchTOTPStep(secret, next2, now, -1); err != nil || matched {
		t.Fatalf("two steps ahead matched: %v, %v", matched, err)
	}
	if matched, _, replay, err := matchTOTPStep(secret, current, now, currentStep); err != nil || matched || !replay {
		t.Fatalf("same-step replay = %v, %v, %v; want rejected replay", matched, replay, err)
	}
	if matched, _, replay, err := matchTOTPStep(secret, previous, now, currentStep); err != nil || matched || !replay {
		t.Fatalf("older-step replay = %v, %v, %v; want rejected replay", matched, replay, err)
	}
	if matched, step, replay, err := matchTOTPStep(secret, next, now, currentStep); err != nil || !matched || replay || step != currentStep+1 {
		t.Fatalf("next step after current used = %v, %d, %v, %v", matched, step, replay, err)
	}
	for _, malformed := range []string{"", "12345", "1234567", "abcdef", "１２３４５６"} {
		if matched, _, _, err := matchTOTPStep(secret, malformed, now, -1); err != nil || matched {
			t.Errorf("malformed code %q matched: %v, %v", malformed, matched, err)
		}
	}
}

func TestTOTPFullLifecycleRecoveryCodesAndSensitiveDataProtection(t *testing.T) {
	env := newTestEnv(t, func(options *InitOptions) {
		// Several deliberate wrong-code checks occur in this single end-to-end
		// story. Keep the short-term lock threshold above their accumulated
		// count so the story can assert each domain error deterministically;
		// lockout behavior is covered separately.
		options.Policy.LockoutThreshold = 10
	})
	ctx := context.Background()
	const ip = "203.0.113.30"
	var sensitive []string
	sensitive = append(sensitive, testPassword, "Wrong-Password-99!")

	// A wrong password cannot even create pending 2FA state.
	_, err := env.svc.SetupTOTP(ctx, 1, "Wrong-Password-99!", ip)
	requireAuthCode(t, err, CodeCurrentPasswordInvalid)
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM totp_credentials`); got != 0 {
		t.Fatalf("pending TOTP rows after wrong password = %d, want 0", got)
	}
	setup, err := env.svc.SetupTOTP(ctx, 1, testPassword, ip)
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	sensitive = append(sensitive, setup.Secret)
	if len(setup.Secret) != 32 || !strings.HasPrefix(setup.OtpauthURI, "otpauth://totp/") {
		t.Fatalf("unexpected setup material: secret-len=%d uri-prefix=%q", len(setup.Secret), setup.OtpauthURI)
	}
	if !strings.HasPrefix(setup.QRDataURL, "data:image/png;base64,") || len(setup.QRDataURL) < 300 {
		t.Fatalf("QR code data URL is missing or too short")
	}
	var ciphertext []byte
	var confirmed int
	if err := env.svc.db.QueryRow(`SELECT secret_ciphertext, confirmed FROM totp_credentials WHERE user_id=1`).Scan(&ciphertext, &confirmed); err != nil {
		t.Fatalf("read pending TOTP row: %v", err)
	}
	if confirmed != 0 || bytes.Contains(ciphertext, []byte(setup.Secret)) || bytes.Contains(ciphertext, []byte(secretBytesForTest(t, setup.Secret))) {
		t.Fatal("pending TOTP secret is not encrypted or was marked confirmed")
	}
	if _, err := env.svc.SetupTOTP(ctx, 1, testPassword, ip); err != nil {
		t.Fatalf("replacing pending TOTP setup: %v", err)
	}
	// Re-run with the original pending secret so the code below is predictable;
	// the replacement above proves rebinding pending state is harmless.
	setup, err = env.svc.SetupTOTP(ctx, 1, testPassword, ip)
	if err != nil {
		t.Fatalf("SetupTOTP again: %v", err)
	}
	sensitive = append(sensitive, setup.Secret)

	// Pending 2FA must not affect login.
	passwordLogin, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil || passwordLogin.RequiresTOTP || passwordLogin.Token == "" {
		t.Fatalf("pending TOTP affected password login: %+v, %v", passwordLogin, err)
	}
	sensitive = append(sensitive, passwordLogin.Token)
	pendingSession := passwordLogin.Token

	// Confirmation requires the current code; a wrong code does not enable.
	_, err = env.svc.ConfirmTOTP(ctx, 1, wrongTOTPCode(t, setup.Secret, env.clock.Now()), ip, "")
	requireAuthCode(t, err, CodeSecondFactorInvalid)
	if enabled, _ := env.svc.totpEnabled(ctx, 1); enabled {
		t.Fatal("wrong confirmation code enabled TOTP")
	}
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM recovery_codes`); got != 0 {
		t.Fatalf("recovery codes generated before confirmation: %d", got)
	}
	firstCode := totpCodeAt(t, setup.Secret, env.clock.Now())
	recoveryA, err := env.svc.ConfirmTOTP(ctx, 1, firstCode, ip, "")
	if err != nil {
		t.Fatalf("ConfirmTOTP: %v", err)
	}
	assertRecoverySet(t, recoveryA)
	for _, code := range recoveryA {
		normalized, _ := normalizeRecoveryCode(code)
		sensitive = append(sensitive, normalized, code)
	}
	if enabled, _ := env.svc.totpEnabled(ctx, 1); !enabled {
		t.Fatal("confirmed TOTP is not enabled")
	}
	if _, err := env.svc.Authenticate(ctx, pendingSession); err == nil {
		t.Fatal("password-only session from before enabling TOTP survived confirmation")
	}
	overview, err := env.svc.SessionOverview(ctx, 1)
	if err != nil || !overview.TOTPEnabled || overview.TOTPPending || overview.RecoveryCodesRemaining != recoveryCodeCount {
		t.Fatalf("overview after confirmation = %+v, %v", overview, err)
	}
	// Recovery code rows must be keyed one-way digests, not plaintext or raw
	// unsalted hashes of the code.
	rows, err := env.svc.db.Query(`SELECT code_hash FROM recovery_codes WHERE user_id=1`)
	if err != nil {
		t.Fatalf("query recovery hashes: %v", err)
	}
	hashCount := 0
	firstNormalized, _ := normalizeRecoveryCode(recoveryA[0])
	for rows.Next() {
		var hash []byte
		if err := rows.Scan(&hash); err != nil {
			t.Fatalf("scan recovery hash: %v", err)
		}
		hashCount++
		if len(hash) != 32 || bytes.Contains(hash, []byte(firstNormalized)) || bytes.Equal(hash, digest(firstNormalized)) {
			t.Fatal("recovery code stored as plaintext or unsalted digest")
		}
	}
	_ = rows.Close()
	if hashCount != recoveryCodeCount {
		t.Fatalf("stored recovery hashes = %d, want %d", hashCount, recoveryCodeCount)
	}

	// Password alone now returns a one-time challenge, never a session.
	second, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil || !second.RequiresTOTP || second.Token != "" || len(second.ChallengeToken) < 43 {
		t.Fatalf("2FA login first step = %+v, %v", second, err)
	}
	sensitive = append(sensitive, second.ChallengeToken)
	// Replaying the confirmation code in the same validity window fails.
	_, err = env.svc.VerifySecondFactor(ctx, second.ChallengeToken, firstCode, ip, "")
	requireAuthCode(t, err, CodeTOTPInvalid)
	env.clock.Advance(30 * time.Second)
	codeA := totpCodeAt(t, setup.Secret, env.clock.Now())
	completed, err := env.svc.VerifySecondFactor(ctx, second.ChallengeToken, codeA, ip, "")
	if err != nil || completed.Token == "" || completed.UsedRecoveryCode {
		t.Fatalf("VerifySecondFactor TOTP = %+v, %v", completed, err)
	}
	sensitive = append(sensitive, completed.Token, codeA)
	if _, err := env.svc.VerifySecondFactor(ctx, second.ChallengeToken, codeA, ip, ""); err == nil {
		t.Fatal("a consumed login challenge was reusable")
	} else {
		requireAuthCode(t, err, CodeChallengeInvalid)
	}

	// A TOTP step already consumed by a login cannot be replayed by a new
	// password-verified challenge.
	challenge3, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil || !challenge3.RequiresTOTP {
		t.Fatalf("Login for replay: %+v, %v", challenge3, err)
	}
	_, err = env.svc.VerifySecondFactor(ctx, challenge3.ChallengeToken, codeA, ip, "")
	requireAuthCode(t, err, CodeTOTPInvalid)
	// A recovery code is accepted case-insensitively without requiring hyphens,
	// and reports the correct remaining count.
	recoveryInput := strings.ToLower(strings.ReplaceAll(recoveryA[0], "-", ""))
	recoveryLogin, err := env.svc.VerifySecondFactor(ctx, challenge3.ChallengeToken, recoveryInput, ip, "")
	if err != nil || !recoveryLogin.UsedRecoveryCode || recoveryLogin.RemainingRecoveryCodes != 9 || recoveryLogin.Token == "" {
		t.Fatalf("recovery login = %+v, %v", recoveryLogin, err)
	}
	sensitive = append(sensitive, recoveryLogin.Token)

	// The same recovery code fails on reuse. A different unused code succeeds.
	challenge4, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil || !challenge4.RequiresTOTP {
		t.Fatalf("Login for recovery reuse: %+v, %v", challenge4, err)
	}
	_, err = env.svc.VerifySecondFactor(ctx, challenge4.ChallengeToken, recoveryA[0], ip, "")
	requireAuthCode(t, err, CodeTOTPInvalid)
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM recovery_codes WHERE used_at IS NOT NULL`); got != 1 {
		t.Fatalf("used recovery rows after replay = %d, want 1", got)
	}
	recoveryLogin2, err := env.svc.VerifySecondFactor(ctx, challenge4.ChallengeToken, recoveryA[1], ip, "")
	if err != nil || !recoveryLogin2.UsedRecoveryCode || recoveryLogin2.RemainingRecoveryCodes != 8 {
		t.Fatalf("second recovery login = %+v, %v", recoveryLogin2, err)
	}
	sensitive = append(sensitive, recoveryLogin2.Token)

	// A challenge is destroyed after MaxOTPAttempts wrong factors.
	challenge5, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil || !challenge5.RequiresTOTP {
		t.Fatalf("Login for challenge exhaustion: %+v, %v", challenge5, err)
	}
	wrong := wrongTOTPCode(t, setup.Secret, env.clock.Now())
	for i := 0; i < env.svc.Policy().MaxOTPAttempts; i++ {
		_, attemptErr := env.svc.VerifySecondFactor(ctx, challenge5.ChallengeToken, wrong, ip, "")
		if i < env.svc.Policy().MaxOTPAttempts-1 {
			requireAuthCode(t, attemptErr, CodeTOTPInvalid)
		} else {
			requireAuthCode(t, attemptErr, CodeChallengeInvalid)
		}
	}
	_, err = env.svc.VerifySecondFactor(ctx, challenge5.ChallengeToken, recoveryA[2], ip, "")
	requireAuthCode(t, err, CodeChallengeInvalid)
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM login_challenges`); got != 0 {
		t.Fatalf("challenge rows after exhaustion = %d, want 0", got)
	}

	// Regeneration re-authenticates password + TOTP, invalidates every old
	// recovery code, and revokes other sessions while keeping the caller's.
	env.clock.Advance(30 * time.Second)
	codeRegen := totpCodeAt(t, setup.Secret, env.clock.Now())
	sensitive = append(sensitive, codeRegen)
	_, err = env.svc.RegenerateRecoveryCodes(ctx, 1, "Wrong-Password-99!", codeRegen, ip, recoveryLogin2.Token)
	requireAuthCode(t, err, CodeCurrentPasswordInvalid)
	_, err = env.svc.RegenerateRecoveryCodes(ctx, 1, testPassword, wrongTOTPCode(t, setup.Secret, env.clock.Now()), ip, recoveryLogin2.Token)
	requireAuthCode(t, err, CodeSecondFactorInvalid)
	recoveryB, err := env.svc.RegenerateRecoveryCodes(ctx, 1, testPassword, codeRegen, ip, recoveryLogin2.Token)
	if err != nil {
		t.Fatalf("RegenerateRecoveryCodes: %v", err)
	}
	assertRecoverySet(t, recoveryB)
	for _, code := range recoveryB {
		normalized, _ := normalizeRecoveryCode(code)
		sensitive = append(sensitive, normalized, code)
	}
	if _, err := env.svc.Authenticate(ctx, completed.Token); err == nil {
		t.Fatal("other session survived recovery-code regeneration")
	}
	if _, err := env.svc.Authenticate(ctx, recoveryLogin2.Token); err != nil {
		t.Fatalf("calling session was revoked during recovery-code regeneration: %v", err)
	}
	// TOTP codeReplay was consumed by regeneration and is rejected at login.
	challengeReplay, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil || !challengeReplay.RequiresTOTP {
		t.Fatalf("Login for regenerated-code check: %+v, %v", challengeReplay, err)
	}
	_, err = env.svc.VerifySecondFactor(ctx, challengeReplay.ChallengeToken, codeRegen, ip, "")
	requireAuthCode(t, err, CodeTOTPInvalid)
	// An old recovery code is invalid; a new one completes the same challenge.
	_, err = env.svc.VerifySecondFactor(ctx, challengeReplay.ChallengeToken, recoveryA[2], ip, "")
	requireAuthCode(t, err, CodeTOTPInvalid)
	recoveryLogin3, err := env.svc.VerifySecondFactor(ctx, challengeReplay.ChallengeToken, recoveryB[0], ip, "")
	if err != nil || recoveryLogin3.RemainingRecoveryCodes != 9 {
		t.Fatalf("login with regenerated recovery code = %+v, %v", recoveryLogin3, err)
	}
	sensitive = append(sensitive, recoveryLogin3.Token)

	// Disable requires both password and current second factor, revokes all
	// sessions, removes all TOTP/recovery material, and makes password-only
	// login work again.
	env.clock.Advance(30 * time.Second)
	codeDisable := totpCodeAt(t, setup.Secret, env.clock.Now())
	sensitive = append(sensitive, codeDisable)
	requireAuthCode(t, env.svc.DisableTOTP(ctx, 1, "Wrong-Password-99!", codeDisable, ip), CodeCurrentPasswordInvalid)
	requireAuthCode(t, env.svc.DisableTOTP(ctx, 1, testPassword, wrongTOTPCode(t, setup.Secret, env.clock.Now()), ip), CodeSecondFactorInvalid)
	if err := env.svc.DisableTOTP(ctx, 1, testPassword, codeDisable, ip); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	if enabled, _ := env.svc.totpEnabled(ctx, 1); enabled {
		t.Fatal("TOTP remained enabled after disable")
	}
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM recovery_codes`); got != 0 {
		t.Fatalf("recovery codes after disable = %d", got)
	}
	if got := sessionCount(t, env.svc, true); got != 0 {
		t.Fatalf("active sessions after disable = %d, want 0", got)
	}
	plainAgain, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil || plainAgain.RequiresTOTP || plainAgain.Token == "" {
		t.Fatalf("password-only login after disabling TOTP = %+v, %v", plainAgain, err)
	}
	sensitive = append(sensitive, plainAgain.Token)

	// Pending-only 2FA can be cleared with the password and never requires a
	// dynamic code, because it was never active.
	pendingSetup, err := env.svc.SetupTOTP(ctx, 1, testPassword, ip)
	if err != nil {
		t.Fatalf("SetupTOTP pending-only: %v", err)
	}
	sensitive = append(sensitive, pendingSetup.Secret)
	if err := env.svc.DisableTOTP(ctx, 1, testPassword, "", ip); err != nil {
		t.Fatalf("DisableTOTP pending-only: %v", err)
	}
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM totp_credentials`); got != 0 {
		t.Fatalf("pending TOTP rows after disable = %d", got)
	}
	if _, err := env.svc.Authenticate(ctx, plainAgain.Token); err == nil {
		t.Fatal("session survived pending-only 2FA reset")
	}

	// Emergency reset is a local privileged service method: after enabling
	// again it removes TOTP without HTTP access and revokes every session.
	plainToken, err := env.svc.Login(ctx, testUsername, testPassword, ip, "")
	if err != nil {
		t.Fatalf("Login before emergency reset: %v", err)
	}
	sensitive = append(sensitive, plainToken.Token)
	env.clock.Advance(30 * time.Second)
	emergencySetup, err := env.svc.SetupTOTP(ctx, 1, testPassword, ip)
	if err != nil {
		t.Fatalf("SetupTOTP before emergency reset: %v", err)
	}
	sensitive = append(sensitive, emergencySetup.Secret)
	emergencyCodes, err := env.svc.ConfirmTOTP(ctx, 1, totpCodeAt(t, emergencySetup.Secret, env.clock.Now()), ip, plainToken.Token)
	if err != nil {
		t.Fatalf("ConfirmTOTP before emergency reset: %v", err)
	}
	for _, code := range emergencyCodes {
		normalized, _ := normalizeRecoveryCode(code)
		sensitive = append(sensitive, normalized, code)
	}
	if _, err := env.svc.Authenticate(ctx, plainToken.Token); err != nil {
		t.Fatalf("calling session invalid before emergency reset: %v", err)
	}
	if err := env.svc.EmergencyResetTOTP(ctx, 1); err != nil {
		t.Fatalf("EmergencyResetTOTP: %v", err)
	}
	if _, err := env.svc.Authenticate(ctx, plainToken.Token); err == nil {
		t.Fatal("session survived emergency TOTP reset")
	}
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM totp_credentials`); got != 0 {
		t.Fatalf("TOTP rows after emergency reset = %d", got)
	}
	if result, err := env.svc.Login(ctx, testUsername, testPassword, ip, ""); err != nil || result.RequiresTOTP {
		t.Fatalf("login after emergency reset = %+v, %v", result, err)
	} else {
		sensitive = append(sensitive, result.Token)
	}

	requireAuditContains(t, env.svc, EventTOTPSetupStarted, EventTOTPConfirmFailed, EventTOTPEnabled,
		EventLoginChallengeIssued, EventLoginSecondFactorFailed, EventRecoveryCodeUsed,
		EventRecoveryCodesRegenerated, EventTOTPDisabled, EventTOTPEmergencyReset)

	// Check persisted audit details and structured logs never contain any
	// password, TOTP secret, recovery code, session token, or challenge token.
	rows, err = env.svc.db.Query(`SELECT details FROM audit_events`)
	if err != nil {
		t.Fatalf("query audit details: %v", err)
	}
	var allDetails strings.Builder
	for rows.Next() {
		var details string
		if err := rows.Scan(&details); err != nil {
			t.Fatalf("scan audit details: %v", err)
		}
		allDetails.WriteString(details)
		allDetails.WriteByte('\n')
	}
	_ = rows.Close()
	if strings.Contains(allDetails.String(), testPassword) || strings.Contains(allDetails.String(), "Wrong-Password-99!") {
		t.Fatal("audit details contain a password")
	}
	// Flush WAL, then inspect database files as raw bytes for accidental
	// plaintext persistence of passwords/TOTP seeds/recovery codes/tokens.
	if _, err := env.svc.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatalf("checkpoint WAL: %v", err)
	}
	var storage bytes.Buffer
	for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
		data, err := os.ReadFile(filepath.Join(env.dir, name))
		if err == nil {
			storage.Write(data)
		} else if !os.IsNotExist(err) {
			t.Fatalf("read %s: %v", name, err)
		}
	}
	logsText := env.logs.String()
	for _, secret := range sensitive {
		if len(secret) < 6 {
			continue
		}
		if bytes.Contains(storage.Bytes(), []byte(secret)) {
			t.Fatal("sensitive plaintext found in database/WAL bytes")
		}
		if strings.Contains(logsText, secret) {
			t.Fatal("sensitive plaintext found in structured logs")
		}
		if strings.Contains(allDetails.String(), secret) {
			t.Fatal("sensitive plaintext found in audit details")
		}
	}
}

func secretBytesForTest(t *testing.T, secret string) []byte {
	t.Helper()
	// The base32 secret itself is the sensitive value; this helper exists to
	// make callers read naturally when asserting it is absent from DB bytes.
	return []byte(strings.ToLower(secret))
}

func TestConcurrentTOTPConfirmationEnablesExactlyOnce(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	setup, err := env.svc.SetupTOTP(ctx, 1, testPassword, "203.0.113.40")
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	code := totpCodeAt(t, setup.Secret, env.clock.Now())
	const workers = 6
	var successes atomic.Int32
	var wait sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, confirmErr := env.svc.ConfirmTOTP(ctx, 1, code, "203.0.113.40", "")
			if confirmErr == nil {
				successes.Add(1)
			} else {
				errs <- confirmErr
			}
		}()
	}
	wait.Wait()
	close(errs)
	if successes.Load() != 1 {
		t.Fatalf("successful concurrent confirmations = %d, want 1", successes.Load())
	}
	for err := range errs {
		if authErr, ok := err.(*Error); !ok || authErr.Code != CodeTOTPAlreadyEnabled {
			t.Fatalf("losing concurrent confirmation error = %v, want totp_already_enabled", describeError(err))
		}
	}
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM recovery_codes`); got != recoveryCodeCount {
		t.Fatalf("recovery codes after concurrent confirmation = %d, want %d", got, recoveryCodeCount)
	}
	if got := queryInt(t, env.svc, `SELECT COUNT(*) FROM audit_events WHERE event_type = ?`, string(EventTOTPEnabled)); got != 1 {
		t.Fatalf("TOTP enabled audit events = %d, want 1", got)
	}
}
