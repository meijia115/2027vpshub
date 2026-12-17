package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
)

// DB returns the underlying serialized SQLite handle for Phase 1 panel stores
// (firewall_rules, traffic_monthly, etc.).
func (s *Service) DB() *sql.DB {
	if s == nil {
		return nil
	}
	return s.db
}

// AddSink registers an AlertSink after Open (for example the SMTP notifier).
func (s *Service) AddSink(sink AlertSink) {
	if s == nil || sink == nil {
		return
	}
	s.mu.Lock()
	s.sinks = append(s.sinks, sink)
	s.mu.Unlock()
}

// GetSetting returns a setting value, or empty string if the key does not exist.
func (s *Service) GetSetting(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", internalError("read setting", err)
	}
	return value, nil
}

// PutSetting persists a setting key atomically.
func (s *Service) PutSetting(ctx context.Context, key, value string) error {
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin setting update", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := putSettingTx(ctx, tx, key, value, now); err != nil {
		return internalError("write setting", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit setting", err)
	}
	return nil
}

// SealBytes encrypts sensitive bytes using the panel's master vault.
func (s *Service) SealBytes(plaintext []byte, aad string) (string, error) {
	blob, err := s.vault.Encrypt(plaintext, []byte(aad))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(blob), nil
}

// OpenBytes decrypts base64-encoded ciphertext sealed with SealBytes.
func (s *Service) OpenBytes(encoded string, aad string) ([]byte, error) {
	if strings.TrimSpace(encoded) == "" {
		return nil, nil
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	return s.vault.Decrypt(blob, []byte(aad))
}

// RecordExternalAudit writes an audit event from CLI or subsystem components
// (such as vps_openip, firewall, or service watchdog) and notifies sinks.
func (s *Service) RecordExternalAudit(ctx context.Context, eventType EventType, ip string, details map[string]any) {
	if s == nil {
		return
	}
	event := s.newAuditEvent(eventType, 1, ip, details)
	s.recordAudit(ctx, event)
}

// AdminUsername returns the current administrator username.
func (s *Service) AdminUsername(ctx context.Context) (string, error) {
	var username string
	if err := s.db.QueryRowContext(ctx, `SELECT username FROM admins WHERE id = 1`).Scan(&username); err != nil {
		return "", internalError("read administrator username", err)
	}
	return username, nil
}

// ChangeUsername updates the administrator username. When requireCurrentPassword
// is true (or currentPassword is non-empty), the current password is verified.
func (s *Service) ChangeUsername(ctx context.Context, userID int64, currentPassword, newUsername, ip string, requireCurrentPassword bool) (string, error) {
	normalized := normalizeUsername(newUsername)
	if err := validateUsername(normalized); err != nil {
		return "", err
	}
	if requireCurrentPassword || currentPassword != "" {
		if _, _, err := s.beginSensitiveAuth(ctx, userID, currentPassword, ip, EventReauthFailed); err != nil {
			return "", err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", internalError("begin username update", err)
	}
	defer func() { _ = tx.Rollback() }()
	var oldUsername string
	if err := tx.QueryRowContext(ctx, `SELECT username FROM admins WHERE id = ?`, userID).Scan(&oldUsername); err != nil {
		return "", internalError("read administrator username", err)
	}
	if oldUsername == normalized {
		return normalized, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admins SET username = ? WHERE id = ?`, normalized, userID); err != nil {
		return "", internalError("update administrator username", err)
	}
	event := s.newAuditEvent(EventUsernameChanged, userID, ip, map[string]any{"old": oldUsername, "new": normalized})
	if err := insertAudit(ctx, tx, event); err != nil {
		return "", internalError("record username change audit", err)
	}
	if err := tx.Commit(); err != nil {
		return "", internalError("commit username change", err)
	}
	s.emitAudit(ctx, event)
	return normalized, nil
}

// UpdateEntryPath validates and persists a new single-segment panel entry path.
func (s *Service) UpdateEntryPath(ctx context.Context, userID int64, rawEntry, ip string) (string, error) {
	normalized, err := NormalizeEntryPath(rawEntry)
	if err != nil {
		return "", err
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", internalError("begin entry path update", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := putSettingTx(ctx, tx, settingEntryPath, normalized, now); err != nil {
		return "", internalError("save entry path", err)
	}
	event := s.newAuditEvent(EventEntryChanged, userID, ip, map[string]any{"entry_changed": true})
	if err := insertAudit(ctx, tx, event); err != nil {
		return "", internalError("record entry change audit", err)
	}
	if err := tx.Commit(); err != nil {
		return "", internalError("commit entry path update", err)
	}
	s.mu.Lock()
	s.entryPath = normalized
	s.mu.Unlock()
	s.emitAudit(ctx, event)
	return normalized, nil
}

// UpdatePolicy validates and persists updated session & lockout thresholds.
func (s *Service) UpdatePolicy(ctx context.Context, userID int64, policy SecurityPolicy, ip string) (SecurityPolicy, error) {
	if err := policy.validate(); err != nil {
		return SecurityPolicy{}, publicError(CodeInvalidRequest, "安全策略参数超出允许范围（注意：绝对有效期不能小于空闲超时）")
	}
	encoded, err := encodePolicy(policy)
	if err != nil {
		return SecurityPolicy{}, internalError("encode security policy", err)
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SecurityPolicy{}, internalError("begin security policy update", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := putSettingTx(ctx, tx, settingSecurityPolicy, encoded, now); err != nil {
		return SecurityPolicy{}, internalError("save security policy", err)
	}
	event := s.newAuditEvent(EventPolicyUpdated, userID, ip, map[string]any{
		"idle_timeout_seconds":     policy.IdleTimeoutSeconds,
		"absolute_timeout_seconds": policy.AbsoluteTimeoutSeconds,
		"lockout_threshold":        policy.LockoutThreshold,
		"lockout_duration_seconds": policy.LockoutDurationSeconds,
	})
	if err := insertAudit(ctx, tx, event); err != nil {
		return SecurityPolicy{}, internalError("record policy update audit", err)
	}
	if err := tx.Commit(); err != nil {
		return SecurityPolicy{}, internalError("commit security policy update", err)
	}
	s.mu.Lock()
	s.policy = policy
	s.mu.Unlock()
	s.emitAudit(ctx, event)
	return policy, nil
}

// EmergencyResetOptions configures local root-only recovery via `vps_reset`.
type EmergencyResetOptions struct {
	NewUsername    string
	NewPassword    string
	NewEntryPath   string
	DisableTOTP    bool
	DisableCaptcha bool
}

// EmergencyReset executes local terminal recovery operations without needing
// the old password or second factor.
func (s *Service) EmergencyReset(ctx context.Context, opts EmergencyResetOptions) error {
	now := s.now().UTC()
	currentUser, err := s.AdminUsername(ctx)
	if err != nil {
		return err
	}
	targetUser := currentUser
	if strings.TrimSpace(opts.NewUsername) != "" {
		targetUser = normalizeUsername(opts.NewUsername)
		if err := validateUsername(targetUser); err != nil {
			return err
		}
	}
	var newHash string
	if opts.NewPassword != "" {
		if err := ValidatePassword(opts.NewPassword, targetUser); err != nil {
			return err
		}
		h, err := s.hasher.Hash(ctx, opts.NewPassword)
		if err != nil {
			return internalError("hash replacement administrator password", err)
		}
		newHash = h
	}
	targetEntry := ""
	if strings.TrimSpace(opts.NewEntryPath) != "" {
		norm, err := NormalizeEntryPath(opts.NewEntryPath)
		if err != nil {
			return err
		}
		targetEntry = norm
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin emergency reset", err)
	}
	defer func() { _ = tx.Rollback() }()

	if targetUser != currentUser {
		if _, err := tx.ExecContext(ctx, `UPDATE admins SET username = ? WHERE id = 1`, targetUser); err != nil {
			return internalError("reset administrator username", err)
		}
	}
	if newHash != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE admins SET password_hash = ?, password_changed_at = ? WHERE id = 1`, newHash, now.Unix()); err != nil {
			return internalError("reset administrator password", err)
		}
	}
	if targetEntry != "" {
		if err := putSettingTx(ctx, tx, settingEntryPath, targetEntry, now); err != nil {
			return internalError("reset entry path", err)
		}
	}
	if opts.NewPassword != "" || targetUser != currentUser {
		if _, err := revokeSessionsTx(ctx, tx, 1, now.Unix(), nil); err != nil {
			return internalError("revoke sessions on reset", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_throttle`); err != nil {
		return internalError("clear login throttle on reset", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit emergency reset", err)
	}
	if targetEntry != "" {
		s.mu.Lock()
		s.entryPath = targetEntry
		s.mu.Unlock()
	}
	if opts.DisableTOTP {
		if err := s.EmergencyResetTOTP(ctx, 1); err != nil {
			return err
		}
	}
	if opts.DisableCaptcha {
		if err := s.EmergencyDisableCaptcha(ctx); err != nil {
			return err
		}
	}
	_ = subtle.ConstantTimeCompare // keep package import parity if needed
	return nil
}
