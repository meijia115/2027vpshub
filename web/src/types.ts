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

export type MetricState = 'ok' | 'warning' | 'danger' | 'sampling' | 'unavailable'
export type SwapState = 'ok' | 'missing' | 'unavailable'
export type PublicIPState = 'disabled' | 'ok' | 'unavailable'

export interface CPUOverview {
  state: MetricState
  percent: number | null
  cores: number
  load_1: number | null
  load_5: number | null
  load_15: number | null
}

export interface SwapOverview {
  state: SwapState
  total_bytes: number
  used_bytes: number
  percent: number
}

export interface MemoryOverview {
  state: MetricState
  total_bytes: number
  used_bytes: number
  available_bytes: number
  percent: number | null
  high_usage: boolean
  swap: SwapOverview
}

export interface DiskOverview {
  mount: string
  state: MetricState
  total_bytes: number
  used_bytes: number
  available_bytes: number
  percent: number | null
}

export interface NetworkOverview {
  state: MetricState
  rx_bytes_per_second: number | null
  tx_bytes_per_second: number | null
  sampled_at: string | null
}

export interface SystemOverview {
  state: MetricState
  architecture: string
  uptime_seconds: number | null
}

export interface PublicIPOverview {
  state: PublicIPState
  address: string | null
}

/**
 * Read-only payload returned by the authenticated overview endpoint. Optional
 * metrics use null so "not sampled" is distinct from a real zero.
 */
export interface OverviewSnapshot {
  generated_at: string
  refresh_after_seconds: number
  cpu: CPUOverview
  memory: MemoryOverview
  disks: DiskOverview[]
  network: NetworkOverview
  system: SystemOverview
  public_ip: PublicIPOverview
}
