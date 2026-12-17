package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
	qrcode "github.com/skip2/go-qrcode"
)

const (
	totpIssuer        = "VPS Hub"
	totpPeriodSeconds = 30
	totpSkewSteps     = 1
	totpSecretBytes   = 20
)

// TOTPSetup is returned only once by SetupTOTP and must be sent with no-store.
// It contains the pending, not-yet-enabled secret and a locally generated QR.
type TOTPSetup struct {
	Secret     string
	OtpauthURI string
	QRDataURL  string
}

func totpAAD(userID int64) []byte {
	return []byte("vpshub-totp-v1:user:" + strconv.FormatInt(userID, 10))
}

func (s *Service) totpEnabled(ctx context.Context, userID int64) (bool, error) {
	var confirmed int
	err := s.db.QueryRowContext(ctx, `SELECT confirmed FROM totp_credentials WHERE user_id = ?`, userID).Scan(&confirmed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, internalError("read two-factor state", err)
	}
	return confirmed == 1, nil
}

// matchTOTPStep checks the current 30-second step and one step on either side.
// It returns the matched step so callers can atomically reject reuse of any
// code at or before lastUsedStep. Generation/truncation is delegated to the
// mature pquerna/otp HOTP implementation rather than reimplemented here.
func matchTOTPStep(secret, code string, now time.Time, lastUsedStep int64) (matched bool, step int64, replay bool, err error) {
	if !isSixDigitCode(code) {
		return false, 0, false, nil
	}
	counter := now.Unix() / totpPeriodSeconds
	if counter < 0 {
		counter = 0
	}
	opts := hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	for offset := int64(-totpSkewSteps); offset <= int64(totpSkewSteps); offset++ {
		candidate := counter + offset
		if candidate < 0 {
			continue
		}
		expected, genErr := hotp.GenerateCodeCustom(secret, uint64(candidate), opts)
		if genErr != nil {
			return false, 0, false, genErr
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			if candidate <= lastUsedStep {
				return false, 0, true, nil
			}
			return true, candidate, false, nil
		}
	}
	return false, 0, false, nil
}

func secondFactorInvalidError() *Error {
	return publicError(CodeSecondFactorInvalid, "动态码或恢复码不正确，请重试")
}

func challengeInvalidError(message string) *Error {
	if message == "" {
		message = "登录验证已过期，请重新输入密码"
	}
	return publicError(CodeChallengeInvalid, message)
}

// SetupTOTP re-authenticates the current password and stores a new, encrypted,
// unconfirmed secret. Unconfirmed state is never returned by totpEnabled and
// therefore cannot lock the administrator out of password-only login.
func (s *Service) SetupTOTP(ctx context.Context, userID int64, password, ip string) (TOTPSetup, error) {
	var setup TOTPSetup
	username, _, err := s.beginSensitiveAuth(ctx, userID, password, ip, EventReauthFailed)
	if err != nil {
		return setup, err
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: username,
		Period:      totpPeriodSeconds,
		SecretSize:  totpSecretBytes,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
		Rand:        rand.Reader,
	})
	if err != nil {
		return setup, internalError("generate TOTP secret", err)
	}
	secret := key.Secret()
	uri := key.URL()
	png, err := qrcode.Encode(uri, qrcode.Medium, 240)
	if err != nil {
		return setup, internalError("render TOTP QR code", err)
	}
	secretBytes := []byte(secret)
	ciphertext, err := s.vault.Encrypt(secretBytes, totpAAD(userID))
	clear(secretBytes)
	if err != nil {
		return setup, internalError("encrypt TOTP secret", err)
	}
	now := s.now().UTC()
	keys := s.throttleKeys(username, ip)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return setup, internalError("begin TOTP setup", err)
	}
	defer func() { _ = tx.Rollback() }()
	var confirmed int
	err = tx.QueryRowContext(ctx, `SELECT confirmed FROM totp_credentials WHERE user_id = ?`, userID).Scan(&confirmed)
	if err == nil && confirmed == 1 {
		return setup, publicError(CodeTOTPAlreadyEnabled, "两步验证已经开启，无需重复绑定")
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return setup, internalError("read current TOTP state", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO totp_credentials(user_id, secret_ciphertext, confirmed, enabled_at, last_used_step, updated_at)
		 VALUES (?, ?, 0, NULL, -1, ?)
		 ON CONFLICT(user_id) DO UPDATE SET
		 secret_ciphertext = excluded.secret_ciphertext,
		 confirmed = 0,
		 enabled_at = NULL,
		 last_used_step = -1,
		 updated_at = excluded.updated_at`,
		userID, ciphertext, now.Unix()); err != nil {
		return setup, internalError("store pending TOTP secret", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return setup, internalError("clear stale recovery codes", err)
	}
	if err := deleteThrottleTx(ctx, tx, keys); err != nil {
		return setup, internalError("clear verified re-authentication failures", err)
	}
	event := s.newAuditEvent(EventTOTPSetupStarted, userID, ip, nil)
	if err := insertAudit(ctx, tx, event); err != nil {
		return setup, internalError("record TOTP setup audit", err)
	}
	if err := tx.Commit(); err != nil {
		return setup, internalError("commit TOTP setup", err)
	}
	s.emitAudit(ctx, event)
	return TOTPSetup{
		Secret:     secret,
		OtpauthURI: uri,
		QRDataURL:  "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	}, nil
}

// ConfirmTOTP verifies a code against the pending secret. Only a successful
// confirmation flips the credential to enabled and creates one-time recovery
// codes; both happen in the same transaction as the audit record.
func (s *Service) ConfirmTOTP(ctx context.Context, userID int64, code, ip, currentSessionToken string) ([]string, error) {
	username, _, err := s.passwordHashForUser(ctx, userID)
	if err != nil {
		return nil, internalError("load administrator for TOTP confirmation", err)
	}
	keys := s.throttleKeys(username, ip)
	retry, err := s.checkLoginAllowed(ctx, keys)
	if err != nil {
		return nil, err
	}
	if retry > 0 {
		s.recordRateLimitedAttempt(ctx, userID, ip)
		return nil, rateLimitedError(retry)
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, internalError("begin TOTP confirmation", err)
	}
	defer func() { _ = tx.Rollback() }()
	var ciphertext []byte
	var confirmed int
	var lastUsedStep int64
	err = tx.QueryRowContext(ctx,
		`SELECT secret_ciphertext, confirmed, last_used_step FROM totp_credentials WHERE user_id = ?`, userID).
		Scan(&ciphertext, &confirmed, &lastUsedStep)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, publicError(CodeTOTPNotPending, "请先开始绑定手机验证器")
	}
	if err != nil {
		return nil, internalError("read pending TOTP credential", err)
	}
	if confirmed == 1 {
		return nil, publicError(CodeTOTPAlreadyEnabled, "两步验证已经开启，无需重复确认")
	}
	secretBytes, err := s.vault.Decrypt(ciphertext, totpAAD(userID))
	if err != nil {
		return nil, internalError("decrypt pending TOTP secret", err)
	}
	matched, step, replay, matchErr := matchTOTPStep(string(secretBytes), code, now, lastUsedStep)
	clear(secretBytes)
	if matchErr != nil {
		return nil, internalError("verify pending TOTP code", matchErr)
	}
	if !matched {
		_ = tx.Rollback()
		reason := "invalid_code"
		if replay {
			reason = "replay"
		}
		if failureErr := s.recordAuthFailure(ctx, username, ip, userID, EventTOTPConfirmFailed, reason); failureErr != nil {
			return nil, failureErr
		}
		return nil, publicError(CodeSecondFactorInvalid, "动态码不正确，请检查手机时间后重试")
	}
	codes, err := generateRecoveryCodes(userID, s.vault)
	if err != nil {
		return nil, internalError("generate recovery codes", err)
	}
	result, err := tx.ExecContext(ctx,
		`UPDATE totp_credentials SET confirmed = 1, enabled_at = ?, last_used_step = ?, updated_at = ?
		 WHERE user_id = ? AND confirmed = 0`,
		now.Unix(), step, now.Unix(), userID)
	if err != nil {
		return nil, internalError("enable TOTP credential", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return nil, publicError(CodeConflict, "两步验证状态刚刚发生变化，请刷新后重试")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return nil, internalError("replace recovery codes", err)
	}
	if err := insertRecoveryCodesTx(ctx, tx, userID, codes, now.Unix()); err != nil {
		return nil, internalError("store recovery codes", err)
	}
	var except []byte
	if currentSessionToken != "" {
		except = hashToken(currentSessionToken)
	}
	revokedOthers, err := revokeSessionsTx(ctx, tx, userID, now.Unix(), except)
	if err != nil {
		return nil, internalError("revoke other sessions after enabling TOTP", err)
	}
	if err := deleteThrottleTx(ctx, tx, keys); err != nil {
		return nil, internalError("clear verified confirmation failures", err)
	}
	event := s.newAuditEvent(EventTOTPEnabled, userID, ip, map[string]any{
		"recovery_codes_generated": recoveryCodeCount,
		"other_sessions_revoked":   revokedOthers,
	})
	if err := insertAudit(ctx, tx, event); err != nil {
		return nil, internalError("record TOTP enabled audit", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, internalError("commit TOTP confirmation", err)
	}
	s.emitAudit(ctx, event)
	return recoveryDisplayStrings(codes), nil
}

type loginChallengeState struct {
	UserID    int64
	Username  string
	ExpiresAt int64
	Attempts  int
}

func loadLoginChallenge(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, digest []byte) (loginChallengeState, error) {
	var state loginChallengeState
	err := query.QueryRowContext(ctx,
		`SELECT c.user_id, a.username, c.expires_at, c.attempts
		 FROM login_challenges c JOIN admins a ON a.id = c.user_id WHERE c.token_hash = ?`, digest).
		Scan(&state.UserID, &state.Username, &state.ExpiresAt, &state.Attempts)
	return state, err
}

func (s *Service) failLoginChallengeTx(ctx context.Context, tx *sql.Tx, digest []byte, attempts int, exhausted bool,
	userID int64, username, ip, reason string) error {
	if exhausted {
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_challenges WHERE token_hash = ?`, digest); err != nil {
			return internalError("retire exhausted login challenge", err)
		}
	} else if _, err := tx.ExecContext(ctx, `UPDATE login_challenges SET attempts = ? WHERE token_hash = ?`, attempts, digest); err != nil {
		return internalError("increment login challenge attempts", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit login challenge failure", err)
	}
	if rateErr := s.recordAuthFailure(ctx, username, ip, userID, EventLoginSecondFactorFailed, reason); rateErr != nil {
		return rateErr
	}
	if exhausted {
		return challengeInvalidError("验证失败次数过多，请重新输入密码")
	}
	return publicError(CodeTOTPInvalid, "验证码不正确，请重试")
}

// VerifySecondFactor completes a password-verified login challenge using either
// a current TOTP code or one unused recovery code. TOTP last-used steps and
// recovery-code consumption are updated atomically with session creation.
func (s *Service) VerifySecondFactor(ctx context.Context, challengeToken, code, ip, existingSessionToken string) (LoginResult, error) {
	var result LoginResult
	if len(challengeToken) < 32 || len(challengeToken) > 256 {
		return result, challengeInvalidError("")
	}
	digest := hashToken(challengeToken)
	now := s.now().UTC()
	challenge, err := loadLoginChallenge(ctx, s.db, digest)
	if errors.Is(err, sql.ErrNoRows) {
		return result, challengeInvalidError("")
	}
	if err != nil {
		return result, internalError("read login challenge", err)
	}
	if now.Unix() >= challenge.ExpiresAt || challenge.Attempts >= s.policy.MaxOTPAttempts {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM login_challenges WHERE token_hash = ?`, digest)
		return result, challengeInvalidError("")
	}
	keys := s.throttleKeys(challenge.Username, ip)
	retry, err := s.checkLoginAllowed(ctx, keys)
	if err != nil {
		return result, err
	}
	if retry > 0 {
		s.recordRateLimitedAttempt(ctx, challenge.UserID, ip)
		return result, rateLimitedError(retry)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, internalError("begin second-factor verification", err)
	}
	defer func() { _ = tx.Rollback() }()
	challenge, err = loadLoginChallenge(ctx, tx, digest)
	if errors.Is(err, sql.ErrNoRows) {
		return result, challengeInvalidError("")
	}
	if err != nil {
		return result, internalError("re-read login challenge", err)
	}
	if now.Unix() >= challenge.ExpiresAt || challenge.Attempts >= s.policy.MaxOTPAttempts {
		return result, challengeInvalidError("")
	}
	var ciphertext []byte
	var confirmed int
	var lastUsedStep int64
	err = tx.QueryRowContext(ctx,
		`SELECT secret_ciphertext, confirmed, last_used_step FROM totp_credentials WHERE user_id = ?`, challenge.UserID).
		Scan(&ciphertext, &confirmed, &lastUsedStep)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && confirmed != 1) {
		return result, challengeInvalidError("两步验证状态已变化，请重新输入密码")
	}
	if err != nil {
		return result, internalError("load active TOTP credential", err)
	}
	if isSixDigitCode(code) {
		secretBytes, err := s.vault.Decrypt(ciphertext, totpAAD(challenge.UserID))
		if err != nil {
			return result, internalError("decrypt active TOTP secret", err)
		}
		matched, step, replay, matchErr := matchTOTPStep(string(secretBytes), code, now, lastUsedStep)
		clear(secretBytes)
		if matchErr != nil {
			return result, internalError("verify TOTP login code", matchErr)
		}
		if !matched {
			reason := "invalid_code"
			if replay {
				reason = "replay"
			}
			exhausted := challenge.Attempts+1 >= s.policy.MaxOTPAttempts
			return result, s.failLoginChallengeTx(ctx, tx, digest, challenge.Attempts+1, exhausted,
				challenge.UserID, challenge.Username, ip, reason)
		}
		update, err := tx.ExecContext(ctx,
			`UPDATE totp_credentials SET last_used_step = ?, updated_at = ?
			 WHERE user_id = ? AND confirmed = 1 AND last_used_step < ?`,
			step, now.Unix(), challenge.UserID, step)
		if err != nil {
			return result, internalError("consume TOTP step", err)
		}
		if affected, err := update.RowsAffected(); err != nil || affected != 1 {
			return result, internalError("consume TOTP step", errors.New("TOTP step changed concurrently"))
		}
		if err := expireLoginChallenge(ctx, tx, digest); err != nil {
			return result, internalError("consume login challenge", err)
		}
		sessionToken, _, err := createSessionTx(ctx, s, tx, challenge.UserID, now, existingSessionToken)
		if err != nil {
			return result, err
		}
		if err := deleteThrottleTx(ctx, tx, keys); err != nil {
			return result, internalError("clear login failures", err)
		}
		event := s.newAuditEvent(EventLoginSucceeded, challenge.UserID, ip, map[string]any{"method": "totp"})
		if err := insertAudit(ctx, tx, event); err != nil {
			return result, internalError("record TOTP login audit", err)
		}
		if err := tx.Commit(); err != nil {
			return result, internalError("commit TOTP login", err)
		}
		s.emitAudit(ctx, event)
		return LoginResult{UserID: challenge.UserID, Token: sessionToken}, nil
	}
	matched, remaining, err := consumeRecoveryCodeTx(ctx, tx, s.vault, challenge.UserID, code, now.Unix())
	if err != nil {
		return result, internalError("consume recovery code", err)
	}
	if !matched {
		exhausted := challenge.Attempts+1 >= s.policy.MaxOTPAttempts
		return result, s.failLoginChallengeTx(ctx, tx, digest, challenge.Attempts+1, exhausted,
			challenge.UserID, challenge.Username, ip, "recovery_code_invalid")
	}
	if err := expireLoginChallenge(ctx, tx, digest); err != nil {
		return result, internalError("consume login challenge", err)
	}
	sessionToken, _, err := createSessionTx(ctx, s, tx, challenge.UserID, now, existingSessionToken)
	if err != nil {
		return result, err
	}
	if err := deleteThrottleTx(ctx, tx, keys); err != nil {
		return result, internalError("clear login failures", err)
	}
	loginEvent := s.newAuditEvent(EventLoginSucceeded, challenge.UserID, ip, map[string]any{"method": "recovery_code"})
	recoveryEvent := s.newAuditEvent(EventRecoveryCodeUsed, challenge.UserID, ip, map[string]any{"remaining": remaining})
	for _, event := range []AuditEvent{loginEvent, recoveryEvent} {
		if err := insertAudit(ctx, tx, event); err != nil {
			return result, internalError("record recovery-code login audit", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return result, internalError("commit recovery-code login", err)
	}
	emitAuditEvents(ctx, s, []AuditEvent{loginEvent, recoveryEvent})
	return LoginResult{
		UserID:                 challenge.UserID,
		Token:                  sessionToken,
		UsedRecoveryCode:       true,
		RemainingRecoveryCodes: remaining,
	}, nil
}

func insertRecoveryCodesTx(ctx context.Context, tx *sql.Tx, userID int64, codes []recoveryCode, nowUnix int64) error {
	for _, code := range codes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recovery_codes(user_id, code_hash, created_at) VALUES (?, ?, ?)`,
			userID, code.digest, nowUnix); err != nil {
			return err
		}
	}
	return nil
}

// checkActiveSecondFactorTx validates either a current TOTP code or an unused
// recovery code for an enabled credential. For a recovery code it consumes the
// row inside the caller's transaction. A false valid return has already rolled
// nothing back; callers must roll back before recording throttled failures.
func (s *Service) checkActiveSecondFactorTx(ctx context.Context, tx *sql.Tx, userID int64, code string, now time.Time,
	lastUsedStep int64, secretBytes []byte) (valid bool, usedRecovery bool, newStep int64, reason string, err error) {
	if isSixDigitCode(code) {
		matched, step, replay, matchErr := matchTOTPStep(string(secretBytes), code, now, lastUsedStep)
		if matchErr != nil {
			return false, false, 0, "", matchErr
		}
		if !matched {
			if replay {
				return false, false, 0, "replay", nil
			}
			return false, false, 0, "invalid_code", nil
		}
		return true, false, step, "", nil
	}
	matched, _, consumeErr := consumeRecoveryCodeTx(ctx, tx, s.vault, userID, code, now.Unix())
	if consumeErr != nil {
		return false, false, 0, "", consumeErr
	}
	if !matched {
		return false, false, 0, "recovery_code_invalid", nil
	}
	return true, true, lastUsedStep, "", nil
}

// DisableTOTP re-verifies the password and a current second factor, removes all
// TOTP/recovery material, revokes every session, and records the change.
func (s *Service) DisableTOTP(ctx context.Context, userID int64, password, secondFactor, ip string) error {
	username, _, err := s.beginSensitiveAuth(ctx, userID, password, ip, EventTOTPDisableFailed)
	if err != nil {
		return err
	}
	keys := s.throttleKeys(username, ip)
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin disabling TOTP", err)
	}
	defer func() { _ = tx.Rollback() }()
	var ciphertext []byte
	var confirmed int
	var lastUsedStep int64
	err = tx.QueryRowContext(ctx,
		`SELECT secret_ciphertext, confirmed, last_used_step FROM totp_credentials WHERE user_id = ?`, userID).
		Scan(&ciphertext, &confirmed, &lastUsedStep)
	if errors.Is(err, sql.ErrNoRows) {
		return publicError(CodeTOTPNotEnabled, "两步验证尚未开启")
	}
	if err != nil {
		return internalError("read TOTP state for disabling", err)
	}
	wasEnabled := confirmed == 1
	if wasEnabled {
		secretBytes, err := s.vault.Decrypt(ciphertext, totpAAD(userID))
		if err != nil {
			return internalError("decrypt TOTP secret for disabling", err)
		}
		valid, _, _, reason, checkErr := s.checkActiveSecondFactorTx(ctx, tx, userID, secondFactor, now, lastUsedStep, secretBytes)
		clear(secretBytes)
		if checkErr != nil {
			return internalError("verify second factor for disabling", checkErr)
		}
		if !valid {
			_ = tx.Rollback()
			if failureErr := s.recordAuthFailure(ctx, username, ip, userID, EventTOTPDisableFailed, reason); failureErr != nil {
				return failureErr
			}
			return secondFactorInvalidError()
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_credentials WHERE user_id = ?`, userID); err != nil {
		return internalError("delete TOTP credential", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return internalError("delete recovery codes", err)
	}
	revoked, err := revokeSessionsTx(ctx, tx, userID, now.Unix(), nil)
	if err != nil {
		return internalError("revoke sessions after disabling TOTP", err)
	}
	if err := deleteThrottleTx(ctx, tx, keys); err != nil {
		return internalError("clear verified re-authentication failures", err)
	}
	event := s.newAuditEvent(EventTOTPDisabled, userID, ip, map[string]any{
		"was_enabled":      wasEnabled,
		"sessions_revoked": revoked,
	})
	if err := insertAudit(ctx, tx, event); err != nil {
		return internalError("record TOTP disabled audit", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit disabling TOTP", err)
	}
	s.emitAudit(ctx, event)
	return nil
}

// RegenerateRecoveryCodes re-verifies the password and a current TOTP or
// recovery code. All old recovery codes become invalid in the same transaction
// that stores the new one-time set. Other sessions are revoked.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID int64, password, secondFactor, ip, currentSessionToken string) ([]string, error) {
	username, _, err := s.beginSensitiveAuth(ctx, userID, password, ip, EventRecoveryCodesRegenFailed)
	if err != nil {
		return nil, err
	}
	keys := s.throttleKeys(username, ip)
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, internalError("begin regenerating recovery codes", err)
	}
	defer func() { _ = tx.Rollback() }()
	var ciphertext []byte
	var confirmed int
	var lastUsedStep int64
	err = tx.QueryRowContext(ctx,
		`SELECT secret_ciphertext, confirmed, last_used_step FROM totp_credentials WHERE user_id = ?`, userID).
		Scan(&ciphertext, &confirmed, &lastUsedStep)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && confirmed != 1) {
		return nil, publicError(CodeTOTPNotEnabled, "请先开启两步验证，再生成恢复码")
	}
	if err != nil {
		return nil, internalError("read TOTP state for recovery codes", err)
	}
	secretBytes, err := s.vault.Decrypt(ciphertext, totpAAD(userID))
	if err != nil {
		return nil, internalError("decrypt TOTP secret for recovery codes", err)
	}
	valid, _, step, reason, checkErr := s.checkActiveSecondFactorTx(ctx, tx, userID, secondFactor, now, lastUsedStep, secretBytes)
	clear(secretBytes)
	if checkErr != nil {
		return nil, internalError("verify second factor for recovery codes", checkErr)
	}
	if !valid {
		_ = tx.Rollback()
		if failureErr := s.recordAuthFailure(ctx, username, ip, userID, EventRecoveryCodesRegenFailed, reason); failureErr != nil {
			return nil, failureErr
		}
		return nil, secondFactorInvalidError()
	}
	codes, err := generateRecoveryCodes(userID, s.vault)
	if err != nil {
		return nil, internalError("generate replacement recovery codes", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return nil, internalError("remove old recovery codes", err)
	}
	if err := insertRecoveryCodesTx(ctx, tx, userID, codes, now.Unix()); err != nil {
		return nil, internalError("store replacement recovery codes", err)
	}
	if isSixDigitCode(secondFactor) {
		if _, err := tx.ExecContext(ctx,
			`UPDATE totp_credentials SET last_used_step = ?, updated_at = ? WHERE user_id = ?`, step, now.Unix(), userID); err != nil {
			return nil, internalError("record replayed-protection step for recovery regeneration", err)
		}
	}
	var except []byte
	if currentSessionToken != "" {
		except = hashToken(currentSessionToken)
	}
	revokedOthers, err := revokeSessionsTx(ctx, tx, userID, now.Unix(), except)
	if err != nil {
		return nil, internalError("revoke other sessions after recovery regeneration", err)
	}
	if err := deleteThrottleTx(ctx, tx, keys); err != nil {
		return nil, internalError("clear verified re-authentication failures", err)
	}
	event := s.newAuditEvent(EventRecoveryCodesRegenerated, userID, ip, map[string]any{
		"generated":              recoveryCodeCount,
		"other_sessions_revoked": revokedOthers,
	})
	if err := insertAudit(ctx, tx, event); err != nil {
		return nil, internalError("record recovery-code regeneration audit", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, internalError("commit recovery-code regeneration", err)
	}
	s.emitAudit(ctx, event)
	return recoveryDisplayStrings(codes), nil
}

// EmergencyResetTOTP is the local privileged service boundary reserved for the
// future vps_reset command. It is intentionally not exposed by any HTTP route:
// callers already need root/local data-directory access. It clears TOTP and
// recovery material and revokes every session for the account.
func (s *Service) EmergencyResetTOTP(ctx context.Context, userID int64) error {
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin emergency TOTP reset", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_credentials WHERE user_id = ?`, userID); err != nil {
		return internalError("delete TOTP during emergency reset", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return internalError("delete recovery codes during emergency reset", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_challenges WHERE user_id = ?`, userID); err != nil {
		return internalError("delete login challenges during emergency reset", err)
	}
	revoked, err := revokeSessionsTx(ctx, tx, userID, now.Unix(), nil)
	if err != nil {
		return internalError("revoke sessions during emergency reset", err)
	}
	event := s.newAuditEvent(EventTOTPEmergencyReset, userID, "local", map[string]any{"sessions_revoked": revoked})
	if err := insertAudit(ctx, tx, event); err != nil {
		return internalError("record emergency reset audit", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit emergency TOTP reset", err)
	}
	s.emitAudit(ctx, event)
	return nil
}
