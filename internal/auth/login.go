package auth

import (
	"context"
	"database/sql"
	"errors"
)

// LoginResult is internal to the login flow. Token and ChallengeToken must be
// delivered only as HttpOnly cookies by the HTTP layer and never logged.
type LoginResult struct {
	UserID                 int64
	RequiresTOTP           bool
	Token                  string
	ChallengeToken         string
	UsedRecoveryCode       bool
	RemainingRecoveryCodes int
}

func (s *Service) passwordHashForUser(ctx context.Context, userID int64) (string, string, error) {
	var username, hash string
	if err := s.db.QueryRowContext(ctx, `SELECT username, password_hash FROM admins WHERE id = ?`, userID).Scan(&username, &hash); err != nil {
		return "", "", err
	}
	return username, hash, nil
}

// Login checks a username and password. If TOTP is confirmed it never creates a
// session yet: it returns a one-time challenge token that must be completed by
// VerifySecondFactor. Unknown usernames still pay a dummy Argon2 verification
// so timing does not reveal whether an account exists.
func (s *Service) Login(ctx context.Context, username, password, ip, existingSessionToken string) (LoginResult, error) {
	var result LoginResult
	normalized := normalizeUsername(username)
	keys := s.throttleKeys(normalized, ip)
	retry, err := s.checkLoginAllowed(ctx, keys)
	if err != nil {
		return result, err
	}
	if retry > 0 {
		s.recordRateLimitedAttempt(ctx, 0, ip)
		return result, rateLimitedError(retry)
	}
	unknown := len(normalized) < 1 || len(normalized) > 64 || len(password) > 512
	var (
		userID int64
		stored string
	)
	lookupFailed := false
	if unknown {
		lookupFailed = true
	} else {
		err := s.db.QueryRowContext(ctx,
			`SELECT id, password_hash FROM admins WHERE id = 1 AND username = ?`, normalized).Scan(&userID, &stored)
		if errors.Is(err, sql.ErrNoRows) {
			lookupFailed = true
		} else if err != nil {
			return result, internalError("look up administrator", err)
		}
	}
	if lookupFailed {
		if unknown {
			// Password length is bounded before reaching Argon2; an oversized
			// input still gets the same generic failure without a costly hash.
			secret := password
			if len(secret) > 512 {
				secret = secret[:512]
			}
			_, _ = s.hasher.Verify(ctx, secret, s.dummyHash)
		} else {
			_, _ = s.hasher.Verify(ctx, password, s.dummyHash)
		}
		if failureErr := s.recordAuthFailure(ctx, normalized, ip, 0, EventLoginFailed, "invalid_credentials"); failureErr != nil {
			return result, failureErr
		}
		return result, invalidCredentialsError()
	}
	ok, err := s.hasher.Verify(ctx, password, stored)
	if err != nil {
		return result, internalError("verify administrator password", err)
	}
	if !ok {
		if failureErr := s.recordAuthFailure(ctx, normalized, ip, userID, EventLoginFailed, "invalid_credentials"); failureErr != nil {
			return result, failureErr
		}
		return result, invalidCredentialsError()
	}
	enabled, err := s.totpEnabled(ctx, userID)
	if err != nil {
		return result, err
	}
	now := s.now().UTC()
	if enabled {
		challengeToken, err := secureToken(loginChallengeBytes)
		if err != nil {
			return result, internalError("generate login challenge", err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return result, internalError("begin login challenge", err)
		}
		defer func() { _ = tx.Rollback() }()
		if existingSessionToken != "" {
			if _, err := tx.ExecContext(ctx,
				`UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND user_id = ? AND revoked_at IS NULL`,
				now.Unix(), hashToken(existingSessionToken), userID); err != nil {
				return result, internalError("retire presented session before second factor", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_challenges WHERE user_id = ?`, userID); err != nil {
			return result, internalError("replace previous login challenge", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO login_challenges(token_hash, user_id, created_at, expires_at, attempts) VALUES (?, ?, ?, ?, 0)`,
			hashToken(challengeToken), userID, now.Unix(), now.Add(loginChallengeTTL).Unix()); err != nil {
			return result, internalError("store login challenge", err)
		}
		event := s.newAuditEvent(EventLoginChallengeIssued, userID, ip, nil)
		if err := insertAudit(ctx, tx, event); err != nil {
			return result, internalError("record login challenge audit", err)
		}
		if err := tx.Commit(); err != nil {
			return result, internalError("commit login challenge", err)
		}
		s.emitAudit(ctx, event)
		return LoginResult{UserID: userID, RequiresTOTP: true, ChallengeToken: challengeToken}, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, internalError("begin password login", err)
	}
	defer func() { _ = tx.Rollback() }()
	token, _, err := createSessionTx(ctx, s, tx, userID, now, existingSessionToken)
	if err != nil {
		return result, err
	}
	if err := deleteThrottleTx(ctx, tx, keys); err != nil {
		return result, internalError("clear login failures", err)
	}
	event := s.newAuditEvent(EventLoginSucceeded, userID, ip, map[string]any{"method": "password"})
	if err := insertAudit(ctx, tx, event); err != nil {
		return result, internalError("record login success audit", err)
	}
	if err := tx.Commit(); err != nil {
		return result, internalError("commit password login", err)
	}
	s.emitAudit(ctx, event)
	return LoginResult{UserID: userID, Token: token}, nil
}

// ExpireLoginChallenge removes a one-time challenge and reports whether a row
// existed. It is used after a successful second factor or an exhausted challenge.
func expireLoginChallenge(ctx context.Context, tx *sql.Tx, challengeDigest []byte) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM login_challenges WHERE token_hash = ?`, challengeDigest)
	return err
}
