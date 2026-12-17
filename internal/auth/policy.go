package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultIdleTimeoutSeconds     = 30 * 60
	defaultAbsoluteTimeoutSeconds = 12 * 60 * 60
	defaultLockoutThreshold       = 5
	defaultLockoutDurationSeconds = 15 * 60
	defaultFailureWindowSeconds   = 15 * 60
	defaultMaxOTPAttempts         = 5
	minIdleTimeoutSeconds         = 5 * 60
	maxIdleTimeoutSeconds         = 24 * 60 * 60
	minAbsoluteTimeoutSeconds     = 60 * 60
	maxAbsoluteTimeoutSeconds     = 7 * 24 * 60 * 60
	minLockoutThreshold           = 2
	maxLockoutThreshold           = 20
	minLockoutDurationSeconds     = 1
	maxLockoutDurationSeconds     = 24 * 60 * 60
	minFailureWindowSeconds       = 1
	maxFailureWindowSeconds       = 24 * 60 * 60
	minMaxOTPAttempts             = 3
	maxMaxOTPAttempts             = 10
)

// SecurityPolicy is persisted as one versioned settings row. Durations are in
// seconds so the stored policy is independent of locale and time zone.
type SecurityPolicy struct {
	IdleTimeoutSeconds     int `json:"idle_timeout_seconds"`
	AbsoluteTimeoutSeconds int `json:"absolute_timeout_seconds"`
	LockoutThreshold       int `json:"lockout_threshold"`
	LockoutDurationSeconds int `json:"lockout_duration_seconds"`
	FailureWindowSeconds   int `json:"failure_window_seconds"`
	MaxOTPAttempts         int `json:"max_otp_attempts"`
}

// DefaultPolicy returns the safe M2 defaults.
func DefaultPolicy() SecurityPolicy {
	return SecurityPolicy{
		IdleTimeoutSeconds:     defaultIdleTimeoutSeconds,
		AbsoluteTimeoutSeconds: defaultAbsoluteTimeoutSeconds,
		LockoutThreshold:       defaultLockoutThreshold,
		LockoutDurationSeconds: defaultLockoutDurationSeconds,
		FailureWindowSeconds:   defaultFailureWindowSeconds,
		MaxOTPAttempts:         defaultMaxOTPAttempts,
	}
}

func (p SecurityPolicy) validate() error {
	if p.IdleTimeoutSeconds < minIdleTimeoutSeconds || p.IdleTimeoutSeconds > maxIdleTimeoutSeconds {
		return errors.New("idle timeout is outside the allowed range")
	}
	if p.AbsoluteTimeoutSeconds < minAbsoluteTimeoutSeconds || p.AbsoluteTimeoutSeconds > maxAbsoluteTimeoutSeconds {
		return errors.New("absolute timeout is outside the allowed range")
	}
	if p.AbsoluteTimeoutSeconds < p.IdleTimeoutSeconds {
		return errors.New("absolute timeout must not be shorter than idle timeout")
	}
	if p.LockoutThreshold < minLockoutThreshold || p.LockoutThreshold > maxLockoutThreshold {
		return errors.New("lockout threshold is outside the allowed range")
	}
	if p.LockoutDurationSeconds < minLockoutDurationSeconds || p.LockoutDurationSeconds > maxLockoutDurationSeconds {
		return errors.New("lockout duration is outside the allowed range")
	}
	if p.FailureWindowSeconds < minFailureWindowSeconds || p.FailureWindowSeconds > maxFailureWindowSeconds {
		return errors.New("failure window is outside the allowed range")
	}
	if p.MaxOTPAttempts < minMaxOTPAttempts || p.MaxOTPAttempts > maxMaxOTPAttempts {
		return errors.New("max OTP attempts is outside the allowed range")
	}
	return nil
}

func (p SecurityPolicy) IdleTimeout() time.Duration {
	return time.Duration(p.IdleTimeoutSeconds) * time.Second
}

func (p SecurityPolicy) AbsoluteTimeout() time.Duration {
	return time.Duration(p.AbsoluteTimeoutSeconds) * time.Second
}

func (p SecurityPolicy) LockoutDuration() time.Duration {
	return time.Duration(p.LockoutDurationSeconds) * time.Second
}

func (p SecurityPolicy) FailureWindow() time.Duration {
	return time.Duration(p.FailureWindowSeconds) * time.Second
}

func decodePolicy(raw string) (SecurityPolicy, error) {
	var policy SecurityPolicy
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return policy, errors.New("stored security policy is malformed")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return policy, errors.New("stored security policy has trailing data")
	}
	if err := policy.validate(); err != nil {
		return policy, errors.New("stored security policy is invalid")
	}
	return policy, nil
}

func encodePolicy(policy SecurityPolicy) (string, error) {
	raw, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func normalizeUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

func validateUsername(username string) error {
	if len(username) < 3 || len(username) > 64 {
		return publicError(CodeInvalidUsername, "管理员账号需为 3 到 64 个字符")
	}
	for index, r := range username {
		allowed := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-'
		if index == 0 {
			allowed = (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		}
		if !allowed {
			return publicError(CodeInvalidUsername, "管理员账号只能使用小写字母、数字、点、下划线和短横线，并以字母或数字开头")
		}
	}
	return nil
}

// ValidatePassword applies the public password policy without truncating input.
func ValidatePassword(password, username string) error {
	if !utf8.ValidString(password) {
		return publicError(CodeWeakPassword, "密码包含无效字符，请重新输入")
	}
	length := utf8.RuneCountInString(password)
	if length < 12 {
		return publicError(CodeWeakPassword, "密码至少需要 12 个字符")
	}
	if length > 128 || len(password) > 512 {
		return publicError(CodeWeakPassword, "密码过长，请控制在 128 个字符以内")
	}
	if strings.TrimSpace(password) != password {
		return publicError(CodeWeakPassword, "密码的开头和结尾不能是空格")
	}
	var lower, upper, digit, other bool
	distinct := make(map[rune]struct{})
	for _, r := range password {
		distinct[r] = struct{}{}
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	categories := 0
	for _, present := range []bool{lower, upper, digit, other} {
		if present {
			categories++
		}
	}
	if categories < 3 {
		return publicError(CodeWeakPassword, "请混合使用大写字母、小写字母、数字和符号，至少包含其中三类")
	}
	if len(distinct) < 6 {
		return publicError(CodeWeakPassword, "密码中的不同字符太少，请换一个更难猜的密码")
	}
	if username != "" && len(username) >= 3 && strings.Contains(strings.ToLower(password), normalizeUsername(username)) {
		return publicError(CodeWeakPassword, "密码不能包含管理员账号名")
	}
	return nil
}
