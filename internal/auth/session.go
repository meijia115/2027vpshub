package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// SessionInfo is the authenticated server-side session view returned to the
// HTTP layer. It contains the derived CSRF token but never the session cookie
// secret itself.
type SessionInfo struct {
	UserID    int64
	Username  string
	CSRFToken string
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
}

// SessionOverview reports non-secret 2FA state for the settings screen.
type SessionOverview struct {
	TOTPEnabled            bool
	TOTPPending            bool
	RecoveryCodesRemaining int
}

func (s *Service) csrfForSession(rawToken string) string {
	return base64.RawURLEncoding.EncodeToString(s.vault.MAC("csrf-session", []byte(rawToken)))
}

// IssuePreauthToken creates a short-lived, HMAC-authenticated double-submit
// token for the anonymous login endpoints. It is returned in JSON and set in
// an HttpOnly cookie by the HTTP layer; the client proves possession by
// echoing it in X-CSRF-Token. Cross-site scripts cannot read the JSON or send
// a custom header without a successful CORS preflight (the panel exposes no
// cross-origin CORS policy).
func (s *Service) IssuePreauthToken() (token string, expiresInSeconds int, err error) {
	nonce, err := secureToken(32)
	if err != nil {
		return "", 0, internalError("generate pre-authentication CSRF nonce", err)
	}
	expires := s.now().Unix() + int64(preauthTokenTTL/time.Second)
	payload := "v1." + strconv.FormatInt(expires, 10) + "." + nonce
	signature := base64.RawURLEncoding.EncodeToString(s.vault.MAC("preauth-csrf", []byte(payload)))
	return payload + "." + signature, int(preauthTokenTTL / time.Second), nil
}

// ValidatePreauthToken checks format, expiry, nonce shape and HMAC. It returns
// false for any malformed or stale value without exposing which check failed.
func (s *Service) ValidatePreauthToken(token string) bool {
	if len(token) == 0 || len(token) > 512 {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != "v1" {
		return false
	}
	expires, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || expires <= s.now().Unix() {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(nonce) != 32 {
		return false
	}
	provided, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(provided) != 32 {
		return false
	}
	payload := parts[0] + "." + parts[1] + "." + parts[2]
	expected := s.vault.MAC("preauth-csrf", []byte(payload))
	return subtle.ConstantTimeCompare(provided, expected) == 1
}

// Authenticate validates the opaque session token and slides idle expiry with
// one serialized SQLite transaction. Expired or revoked sessions are deleted or
// remain unusable; they can never be revived by replaying an old cookie.
func (s *Service) Authenticate(ctx context.Context, rawToken string) (SessionInfo, error) {
	var info SessionInfo
	if len(rawToken) < 32 || len(rawToken) > 256 {
		return info, unauthorizedError()
	}
	tokenDigest := hashToken(rawToken)
	now := s.now().UTC()
	nowUnix := now.Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return info, internalError("begin session authentication", err)
	}
	defer func() { _ = tx.Rollback() }()
	var username string
	var created, lastSeen, absoluteExpires int64
	var revoked sql.NullInt64
	err = tx.QueryRowContext(ctx,
		`SELECT s.user_id, a.username, s.created_at, s.last_seen_at, s.absolute_expires_at, s.revoked_at
		 FROM sessions s JOIN admins a ON a.id = s.user_id WHERE s.token_hash = ?`, tokenDigest).
		Scan(&info.UserID, &username, &created, &lastSeen, &absoluteExpires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return info, unauthorizedError()
	}
	if err != nil {
		return info, internalError("read session", err)
	}
	expired := revoked.Valid || nowUnix >= absoluteExpires || nowUnix >= lastSeen+int64(s.policy.IdleTimeoutSeconds)
	if expired {
		if !revoked.Valid {
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`, nowUnix, tokenDigest); err != nil {
				return info, internalError("retire expired session", err)
			}
			if err := tx.Commit(); err != nil {
				return info, internalError("commit expired session retirement", err)
			}
		}
		return info, unauthorizedError()
	}
	result, err := tx.ExecContext(ctx,
		`UPDATE sessions SET last_seen_at = ? WHERE token_hash = ? AND revoked_at IS NULL`, nowUnix, tokenDigest)
	if err != nil {
		return info, internalError("slide session idle expiry", err)
	}
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 {
		return info, unauthorizedError()
	}
	if err := tx.Commit(); err != nil {
		return info, internalError("commit session authentication", err)
	}
	info.Username = username
	info.CSRFToken = s.csrfForSession(rawToken)
	info.CreatedAt = time.Unix(created, 0).UTC()
	info.LastSeen = now
	info.ExpiresAt = time.Unix(absoluteExpires, 0).UTC()
	return info, nil
}

func createSessionTx(ctx context.Context, s *Service, tx *sql.Tx, userID int64, now time.Time, existingRawToken string) (rawToken, csrfToken string, err error) {
	if existingRawToken != "" {
		if _, err := tx.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND user_id = ? AND revoked_at IS NULL`,
			now.Unix(), hashToken(existingRawToken), userID); err != nil {
			return "", "", internalError("rotate presented session", err)
		}
	}
	rawToken, err = secureToken(sessionTokenBytes)
	if err != nil {
		return "", "", internalError("generate session token", err)
	}
	absoluteExpires := now.Unix() + int64(s.policy.AbsoluteTimeoutSeconds)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sessions(token_hash, user_id, created_at, last_seen_at, absolute_expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		hashToken(rawToken), userID, now.Unix(), now.Unix(), absoluteExpires); err != nil {
		return "", "", internalError("store new session", err)
	}
	return rawToken, s.csrfForSession(rawToken), nil
}

// Logout revokes the presented session immediately and records the event.
func (s *Service) Logout(ctx context.Context, rawToken, ip string) error {
	if rawToken == "" {
		return nil
	}
	nowUnix := s.now().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin logout", err)
	}
	defer func() { _ = tx.Rollback() }()
	var userID int64
	err = tx.QueryRowContext(ctx,
		`SELECT user_id FROM sessions WHERE token_hash = ? AND revoked_at IS NULL`, hashToken(rawToken)).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return internalError("find session for logout", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`, nowUnix, hashToken(rawToken)); err != nil {
		return internalError("revoke session for logout", err)
	}
	event := s.newAuditEvent(EventLogout, userID, ip, nil)
	if err := insertAudit(ctx, tx, event); err != nil {
		return internalError("record logout audit", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit logout", err)
	}
	s.emitAudit(ctx, event)
	return nil
}

func revokeSessionsTx(ctx context.Context, tx *sql.Tx, userID int64, nowUnix int64, exceptTokenHash []byte) (int64, error) {
	var (
		result sql.Result
		err    error
	)
	if len(exceptTokenHash) > 0 {
		result, err = tx.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND token_hash <> ?`,
			nowUnix, userID, exceptTokenHash)
	} else {
		result, err = tx.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, nowUnix, userID)
	}
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// SessionOverview returns current TOTP and recovery-code state.
func (s *Service) SessionOverview(ctx context.Context, userID int64) (SessionOverview, error) {
	var overview SessionOverview
	var confirmed int
	err := s.db.QueryRowContext(ctx, `SELECT confirmed FROM totp_credentials WHERE user_id = ?`, userID).Scan(&confirmed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return overview, internalError("read two-factor status", err)
	}
	if err == nil {
		overview.TOTPEnabled = confirmed == 1
		overview.TOTPPending = confirmed == 0
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).
		Scan(&overview.RecoveryCodesRemaining); err != nil {
		return overview, internalError("count remaining recovery codes", err)
	}
	return overview, nil
}
