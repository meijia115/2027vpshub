package auth

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"
)

// EventType is the stable audit event name persisted in SQLite and emitted to
// structured logs. Future SMTP/alert modules can subscribe via AlertSink.
type EventType string

const (
	EventAdminInitialized         EventType = "admin.initialized"
	EventLoginSucceeded           EventType = "auth.login.succeeded"
	EventLoginFailed              EventType = "auth.login.failed"
	EventLoginLocked              EventType = "auth.login.locked"
	EventLoginRateLimited         EventType = "auth.login.rate_limited"
	EventLoginChallengeIssued     EventType = "auth.login.challenge_issued"
	EventLoginSecondFactorFailed  EventType = "auth.login.second_factor_failed"
	EventRecoveryCodeUsed         EventType = "auth.recovery_code.used"
	EventLogout                   EventType = "auth.logout"
	EventPasswordChanged          EventType = "account.password_changed"
	EventPasswordChangeFailed     EventType = "account.password_change_failed"
	EventReauthFailed             EventType = "security.reauth_failed"
	EventTOTPSetupStarted         EventType = "security.totp.setup_started"
	EventTOTPEnabled              EventType = "security.totp.enabled"
	EventTOTPConfirmFailed        EventType = "security.totp.confirm_failed"
	EventTOTPDisabled             EventType = "security.totp.disabled"
	EventTOTPDisableFailed        EventType = "security.totp.disable_failed"
	EventRecoveryCodesRegenerated EventType = "security.recovery_codes.regenerated"
	EventRecoveryCodesRegenFailed EventType = "security.recovery_codes.regenerate_failed"
	EventTOTPEmergencyReset       EventType = "security.totp.emergency_reset"
	EventUsernameChanged          EventType = "account.username_changed"
	EventEntryChanged             EventType = "account.entry_changed"
	EventPolicyUpdated            EventType = "security.policy_updated"
	EventCaptchaUpdated           EventType = "security.captcha_updated"
	EventCaptchaFailed            EventType = "auth.captcha_failed"
	EventOpenIPEnabled            EventType = "panel.openip.enabled"
	EventOpenIPDisabled           EventType = "panel.openip.disabled"
	EventFirewallUpdated          EventType = "system.firewall.updated"
	EventServiceCrash             EventType = "system.service.crash"
)

const maxRetainedAuditEvents = 10000

// AuditEvent is safe, structured security telemetry. Details must only contain
// fixed non-secret values such as a failure reason or remaining-code count.
type AuditEvent struct {
	Type       EventType      `json:"type"`
	OccurredAt time.Time      `json:"occurred_at"`
	UserID     int64          `json:"user_id,omitempty"`
	SourceHash string         `json:"source_hash,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
}

// AlertSink is the extension point for future email or other notifications.
// M2 does not implement SMTP and installs no sink by default.
type AlertSink interface {
	Notify(context.Context, AuditEvent) error
}

type sqlExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *Service) newAuditEvent(eventType EventType, userID int64, ip string, details map[string]any) AuditEvent {
	return AuditEvent{
		Type:       eventType,
		OccurredAt: s.now().UTC(),
		UserID:     userID,
		SourceHash: s.sourceHash(ip),
		Details:    details,
	}
}

func (s *Service) sourceHash(ip string) string {
	if ip == "" {
		ip = "unknown"
	}
	return hex.EncodeToString(s.vault.MAC("audit-source", []byte(ip)))
}

func insertAudit(ctx context.Context, exec sqlExecer, event AuditEvent) error {
	details := "{}"
	if len(event.Details) > 0 {
		raw, err := json.Marshal(event.Details)
		if err != nil {
			return err
		}
		details = string(raw)
	}
	var userID any
	if event.UserID > 0 {
		userID = event.UserID
	}
	_, err := exec.ExecContext(ctx,
		`INSERT INTO audit_events(occurred_at, event_type, user_id, source_hash, details) VALUES (?, ?, ?, ?, ?)`,
		event.OccurredAt.Unix(), string(event.Type), userID, event.SourceHash, details)
	return err
}

func (s *Service) recordAudit(ctx context.Context, event AuditEvent) {
	if err := insertAudit(ctx, s.db, event); err != nil {
		s.logger.Error("persist security audit event failed", "event", string(event.Type))
		return
	}
	s.emitAudit(ctx, event)
}

func (s *Service) emitAudit(ctx context.Context, event AuditEvent) {
	source := event.SourceHash
	if len(source) > 16 {
		source = source[:16]
	}
	s.logger.Info("security audit", "event", string(event.Type), "user_id", event.UserID, "source", source)
	s.mu.RLock()
	sinks := append([]AlertSink(nil), s.sinks...)
	s.mu.RUnlock()
	for _, sink := range sinks {
		if sink == nil {
			continue
		}
		if err := sink.Notify(ctx, event); err != nil {
			// Never log event.Details here: a future sink error could include a
			// message body. The event type is enough to locate a failed alert.
			s.logger.Warn("security alert sink failed", "event", string(event.Type))
		}
	}
	// Keep the structured security log bounded without a background goroutine.
	// Pruning runs once every 128 events, outside all business transactions.
	if s.auditCount.Add(1)%128 == 0 {
		pruneCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := s.db.ExecContext(pruneCtx,
			`DELETE FROM audit_events WHERE id <= (
				SELECT id FROM audit_events ORDER BY id DESC LIMIT 1 OFFSET ?
			)`, maxRetainedAuditEvents); err != nil {
			s.logger.Warn("prune old security audit events failed")
		}
	}
}

func emitAuditEvents(ctx context.Context, s *Service, events []AuditEvent) {
	for _, event := range events {
		s.emitAudit(ctx, event)
	}
}
