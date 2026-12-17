package auth

import "fmt"

// Stable machine-readable error codes. The HTTP layer maps these to status
// codes and a JSON body; the Chinese Message is safe to show to an end user.
const (
	CodeInvalidRequest         = "invalid_request"
	CodeInvalidCredentials     = "invalid_credentials"
	CodeRateLimited            = "rate_limited"
	CodeChallengeInvalid       = "challenge_invalid"
	CodeTOTPInvalid            = "totp_invalid"
	CodeTOTPAlreadyEnabled     = "totp_already_enabled"
	CodeTOTPNotPending         = "totp_not_pending"
	CodeTOTPNotEnabled         = "totp_not_enabled"
	CodeCurrentPasswordInvalid = "current_password_invalid"
	CodeWeakPassword           = "weak_password"
	CodePasswordReuse          = "password_reuse"
	CodeSecondFactorInvalid    = "second_factor_invalid"
	CodeConflict               = "conflict"
	CodeUnauthorized           = "unauthorized"
	CodeInternal               = "internal"
	CodeAlreadyInitialized     = "already_initialized"
	CodeInvalidUsername        = "invalid_username"
	CodeInvalidEntryPath       = "invalid_entry_path"
)

// Error is an expected authentication/security failure. Message never contains
// a password, token, TOTP code, or encryption key. Err, when present, is for
// internal logging only and must not be rendered to clients.
type Error struct {
	Code              string
	Message           string
	RetryAfterSeconds int
	Err               error
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	return e.Code + ": " + e.Message
}

func (e *Error) Unwrap() error { return e.Err }

func publicError(code, message string) *Error {
	return &Error{Code: code, Message: message}
}

func internalError(operation string, err error) *Error {
	return &Error{
		Code:    CodeInternal,
		Message: "服务暂时不可用，请稍后重试",
		Err:     fmt.Errorf("%s: %w", operation, err),
	}
}

func rateLimitedError(retryAfter int) *Error {
	if retryAfter < 1 {
		retryAfter = 1
	}
	return &Error{
		Code:              CodeRateLimited,
		Message:           "尝试次数过多，请稍后再试",
		RetryAfterSeconds: retryAfter,
	}
}

func invalidCredentialsError() *Error {
	return publicError(CodeInvalidCredentials, "用户名或密码不正确")
}

func unauthorizedError() *Error {
	return publicError(CodeUnauthorized, "未登录或登录已过期，请重新登录")
}
