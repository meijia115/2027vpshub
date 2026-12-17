package auth

import (
	"context"
	"crypto/subtle"
)

// beginSensitiveAuth rate-limits and verifies the current password before a
// settings change or a new 2FA binding. Failed checks count toward the same
// temporary account/source buckets as login so a hijacked session cannot
// brute-force the password without limit.
func (s *Service) beginSensitiveAuth(ctx context.Context, userID int64, password, ip string, failureType EventType) (username, storedHash string, err error) {
	username, storedHash, err = s.passwordHashForUser(ctx, userID)
	if err != nil {
		return "", "", internalError("load administrator for re-authentication", err)
	}
	keys := s.throttleKeys(username, ip)
	retry, err := s.checkLoginAllowed(ctx, keys)
	if err != nil {
		return "", "", err
	}
	if retry > 0 {
		s.recordRateLimitedAttempt(ctx, userID, ip)
		return "", "", rateLimitedError(retry)
	}
	ok, err := s.hasher.Verify(ctx, password, storedHash)
	if err != nil {
		return "", "", internalError("verify current password", err)
	}
	if !ok {
		if failureErr := s.recordAuthFailure(ctx, username, ip, userID, failureType, "current_password_invalid"); failureErr != nil {
			return "", "", failureErr
		}
		return "", "", publicError(CodeCurrentPasswordInvalid, "当前密码不正确")
	}
	return username, storedHash, nil
}

// ChangePassword verifies the current password, hashes the new one with
// Argon2id, atomically replaces the stored hash, and revokes every session
// (including the caller's), so old cookies cannot survive a password change.
func (s *Service) ChangePassword(ctx context.Context, userID int64, currentPassword, newPassword, ip string) error {
	username, storedHash, err := s.beginSensitiveAuth(ctx, userID, currentPassword, ip, EventPasswordChangeFailed)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(newPassword), []byte(currentPassword)) == 1 {
		return publicError(CodePasswordReuse, "新密码不能与当前密码相同")
	}
	if err := ValidatePassword(newPassword, username); err != nil {
		return err
	}
	newHash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return internalError("hash new administrator password", err)
	}
	now := s.now().UTC()
	keys := s.throttleKeys(username, ip)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin password change", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx,
		`UPDATE admins SET password_hash = ?, password_changed_at = ? WHERE id = ? AND password_hash = ?`,
		newHash, now.Unix(), userID, storedHash)
	if err != nil {
		return internalError("update password hash", err)
	}
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 {
		return publicError(CodeConflict, "管理员密码刚刚发生变化，请重新登录后再试")
	}
	revoked, err := revokeSessionsTx(ctx, tx, userID, now.Unix(), nil)
	if err != nil {
		return internalError("revoke sessions after password change", err)
	}
	if err := deleteThrottleTx(ctx, tx, keys); err != nil {
		return internalError("clear verified password-change failures", err)
	}
	event := s.newAuditEvent(EventPasswordChanged, userID, ip, map[string]any{"sessions_revoked": revoked})
	if err := insertAudit(ctx, tx, event); err != nil {
		return internalError("record password change audit", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit password change", err)
	}
	s.emitAudit(ctx, event)
	return nil
}
