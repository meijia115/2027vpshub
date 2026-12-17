package auth

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
)

type throttleKeys struct {
	pair    string
	account string
	source  string
}

func (s *Service) throttleKeys(username, ip string) throttleKeys {
	normalized := normalizeUsername(username)
	if len(normalized) > 160 {
		normalized = normalized[:160]
	}
	if ip == "" {
		ip = "unknown"
	}
	return throttleKeys{
		pair:    hex.EncodeToString(s.vault.MAC("throttle-pair", []byte(normalized), []byte(ip))),
		account: hex.EncodeToString(s.vault.MAC("throttle-account", []byte(normalized))),
		source:  hex.EncodeToString(s.vault.MAC("throttle-source", []byte(ip))),
	}
}

func (s *Service) allThrottleKeys(keys throttleKeys) []string {
	return []string{keys.pair, keys.account, keys.source}
}

func (s *Service) checkLoginAllowed(ctx context.Context, keys throttleKeys) (int, error) {
	var maxLockedUntil int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(locked_until), 0) FROM login_throttle WHERE bucket_key IN (?, ?, ?)`,
		keys.pair, keys.account, keys.source).Scan(&maxLockedUntil); err != nil {
		return 0, internalError("check login throttles", err)
	}
	nowUnix := s.now().Unix()
	if maxLockedUntil > nowUnix {
		retry := maxLockedUntil - nowUnix
		if retry > int64(^uint(0)>>1) {
			retry = int64(^uint(0) >> 1)
		}
		return int(retry), nil
	}
	return 0, nil
}

func (s *Service) recordRateLimitedAttempt(ctx context.Context, userID int64, ip string) {
	s.recordAudit(ctx, s.newAuditEvent(EventLoginRateLimited, userID, ip, nil))
}

// recordAuthFailure increments the account+source, account-global and
// source-global short-lived buckets atomically, records the audit trail, and
// returns a rate-limited domain error when any bucket is now locked.
func (s *Service) recordAuthFailure(ctx context.Context, username, ip string, userID int64, failureType EventType, reason string) error {
	now := s.now().UTC()
	nowUnix := now.Unix()
	keys := s.throttleKeys(username, ip)
	policy := s.policy
	buckets := []struct {
		key       string
		threshold int
		dimension string
	}{
		{key: keys.pair, threshold: policy.LockoutThreshold, dimension: "account_source"},
		{key: keys.account, threshold: policy.LockoutThreshold * 2, dimension: "account"},
		{key: keys.source, threshold: policy.LockoutThreshold * 4, dimension: "source"},
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin login failure accounting", err)
	}
	defer func() { _ = tx.Rollback() }()
	maxLockedUntil := int64(0)
	var lockEvents []AuditEvent
	for _, bucket := range buckets {
		var failures int
		var windowStarted, lockedUntil int64
		err := tx.QueryRowContext(ctx,
			`SELECT failures, window_started_at, locked_until FROM login_throttle WHERE bucket_key = ?`, bucket.key).
			Scan(&failures, &windowStarted, &lockedUntil)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return internalError("read login failure bucket", err)
		}
		if errors.Is(err, sql.ErrNoRows) {
			failures, windowStarted, lockedUntil = 0, nowUnix, 0
		}
		if lockedUntil > nowUnix {
			if lockedUntil > maxLockedUntil {
				maxLockedUntil = lockedUntil
			}
			continue
		}
		if lockedUntil > 0 {
			// An expired temporary lock starts a clean window. Locks are never
			// permanent and this row will recover without operator action.
			failures, windowStarted, lockedUntil = 0, nowUnix, 0
		}
		if windowStarted+int64(policy.FailureWindowSeconds) <= nowUnix {
			failures, windowStarted = 0, nowUnix
		}
		failures++
		if failures >= bucket.threshold {
			lockedUntil = nowUnix + int64(policy.LockoutDurationSeconds)
			if lockedUntil > maxLockedUntil {
				maxLockedUntil = lockedUntil
			}
			lockEvents = append(lockEvents, s.newAuditEvent(EventLoginLocked, userID, ip, map[string]any{
				"dimension":        bucket.dimension,
				"duration_seconds": policy.LockoutDurationSeconds,
			}))
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO login_throttle(bucket_key, failures, window_started_at, locked_until, updated_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(bucket_key) DO UPDATE SET
			 failures = excluded.failures,
			 window_started_at = excluded.window_started_at,
			 locked_until = excluded.locked_until,
			 updated_at = excluded.updated_at`,
			bucket.key, failures, windowStarted, lockedUntil, nowUnix); err != nil {
			return internalError("update login failure bucket", err)
		}
	}
	events := []AuditEvent{s.newAuditEvent(failureType, userID, ip, map[string]any{"reason": reason})}
	events = append(events, lockEvents...)
	for _, event := range events {
		if err := insertAudit(ctx, tx, event); err != nil {
			return internalError("record login failure audit", err)
		}
	}
	// Bound stale throttle rows. Active attack buckets and recently expired
	// rows are retained for the duration of one day.
	retentionCutoff := nowUnix - 24*60*60
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM login_throttle WHERE locked_until < ? AND window_started_at < ?`, nowUnix, retentionCutoff); err != nil {
		return internalError("clean expired login failure buckets", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit login failure accounting", err)
	}
	emitAuditEvents(ctx, s, events)
	if maxLockedUntil > nowUnix {
		return rateLimitedError(int(maxLockedUntil - nowUnix))
	}
	return nil
}

func deleteThrottleTx(ctx context.Context, tx *sql.Tx, keys throttleKeys) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM login_throttle WHERE bucket_key IN (?, ?, ?)`, keys.pair, keys.account, keys.source)
	return err
}
