export interface SessionOverview {
  authenticated: boolean
  username: string
  totp_enabled: boolean
  totp_pending: boolean
  recovery_codes_remaining: number
  idle_timeout_seconds: number
  absolute_timeout_seconds: number
  lockout_threshold: number
  lockout_duration_seconds: number
  session_expires_at: number
}

export interface SessionPayload extends SessionOverview {
  csrf_token: string
}

export interface AuthContext {
  csrf_token: string
  expires_in_seconds: number
}

export interface LoginResponse {
  ok: boolean
  requires_totp: boolean
}

export interface SecondFactorResponse {
  ok: boolean
  used_recovery_code: boolean
  remaining_recovery_codes: number
}

export interface ReloginResponse {
  ok: boolean
  relogin_required: boolean
}

export interface OkResponse {
  ok: boolean
}

export interface TOTPSetupResponse {
  secret: string
  otpauth_uri: string
  qr_data_url: string
}

export interface RecoveryCodesResponse {
  ok: boolean
  recovery_codes: string[]
}
