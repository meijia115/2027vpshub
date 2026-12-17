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

export interface CaptchaPublicInfo {
  enabled: boolean
  provider: 'turnstile' | 'recaptcha' | ''
  site_key: string
  has_secret?: boolean
}

export interface AuthContext {
  csrf_token: string
  expires_in_seconds: number
  captcha?: CaptchaPublicInfo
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
  message?: string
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

/* ---------------- Dashboard Overview ---------------- */

export interface HostInfo {
  ip: string
  hostname: string
  os: string
  arch: string
  uptime_sec: number
}

export interface LoadGauge {
  pct: number
  avg1: number
  avg5: number
  avg15: number
  cores: number
}

export interface CPUGauge {
  pct: number
  cores: number
  model: string
}

export interface MemGauge {
  pct: number
  used_mb: number
  total_mb: number
  panel_rss_mb: number
}

export interface SwapGauge {
  total_mb: number
  used_mb: number
  used_pct: number
}

export interface DiskGauge {
  pct: number
  used_gb: number
  total_gb: number
  free_gb: number
}

export interface Gauges {
  load: LoadGauge
  cpu: CPUGauge
  mem: MemGauge
  swap: SwapGauge
  disk: DiskGauge
}

export interface TrafficInfo {
  used_bytes: number
  limit_bytes: number
  reset_day: number
  mode: string
  rx_bps: number
  tx_bps: number
  nic: string
}

export interface ServiceStatus {
  slug: string
  name: string
  version: string
  status: 'running' | 'stopped' | 'error' | 'unconfigured' | string
  active: boolean
  enabled: boolean
  port: number
  rss_mb: number
  detail: string
}

export interface BBRStatus {
  enabled: boolean
  algo: string
  available_algos: string[]
}

export interface SwapStatus {
  total_mb: number
  used_mb: number
  used_pct: number
  swapfile_mb: number
  active: boolean
}

export interface OverviewSummary {
  sites_count: number
  certs_count: number
  proxy_ready: boolean
  services_ok: number
  services_total: number
}

export interface QuickSummary {
  bbr_enabled: boolean
  bbr_algo: string
  swap_mb: number
  totp_enabled: boolean
  captcha_enabled: boolean
  ip_direct_mode: 'open' | 'closed' | string
  ip_temp_until: number
  primary_source: string
}

export interface AlertItem {
  level: 'warn' | 'error' | string
  code: string
  message: string
  action?: string
}

export interface DashboardOverview {
  host: HostInfo
  gauges: Gauges
  summary: OverviewSummary
  traffic: TrafficInfo
  services: ServiceStatus[]
  quick: QuickSummary
  alerts: AlertItem[]
}

export interface ServiceLogsResponse {
  slug: string
  lines: string[]
}

/* ---------------- System Settings ---------------- */

export interface AccountEntrySettings {
  username: string
  listen_port: number
  entry_path: string
  bound_domain: string
  ip_direct_mode: 'open' | 'closed'
  ip_temp_until: number
}

export interface UpdateAccountEntryRequest {
  username?: string
  current_password?: string
  new_password?: string
  listen_port?: number
  entry_path?: string
  bound_domain?: string
  ip_direct_mode?: 'open' | 'closed'
}

export interface UpdateAccountEntryResponse {
  ok: boolean
  username: string
  listen_port: number
  entry_path: string
  bound_domain: string
  ip_direct_mode: 'open' | 'closed'
  new_url: string
  countdown_sec: number
  restart_scheduled: boolean
  relogin_required: boolean
}

export interface SecurityPolicy {
  idle_timeout_seconds: number
  absolute_timeout_seconds: number
  lockout_threshold: number
  lockout_duration_seconds: number
  failure_window_seconds: number
  max_otp_attempts: number
}

export interface SecuritySettingsResponse {
  totp_enabled: boolean
  totp_pending: boolean
  recovery_codes_remaining: number
  policy: SecurityPolicy
  captcha: CaptchaPublicInfo
}

export interface UpdateSecuritySettingsRequest {
  policy?: SecurityPolicy
  captcha?: {
    enabled: boolean
    provider: 'turnstile' | 'recaptcha' | ''
    site_key: string
    secret?: string
    test_token?: string
  }
}

export interface TestCaptchaRequest {
  action: 'test_captcha'
  provider: 'turnstile' | 'recaptcha' | ''
  site_key: string
  secret?: string
  token: string
}

export interface FirewallRule {
  id: number
  proto: 'tcp' | 'udp' | 'tcp+udp'
  port_range: string
  action: 'allow' | 'deny'
  comment: string
  locked: boolean
}

export interface FirewallStatus {
  backend: string
  active: boolean
  ssh_port: number
  panel_port: number
  rules: FirewallRule[]
}

export interface CreateFirewallRuleRequest {
  proto: 'tcp' | 'udp' | 'tcp+udp'
  port_range: string
  action: 'allow' | 'deny'
  comment: string
}

export interface EventToggles {
  login_alert: boolean
  bruteforce_alert: boolean
  service_crash: boolean
  openip_alert: boolean
  disk_low: boolean
  traffic_warn: boolean
  backup_failed: boolean
}

export interface SmtpConfig {
  enabled: boolean
  host: string
  port: number
  tls_mode: 'tls' | 'starttls' | 'none'
  username: string
  has_password: boolean
  from: string
  to: string
  events: EventToggles
}

export interface UpdateSmtpRequest {
  enabled: boolean
  host: string
  port: number
  tls_mode: 'tls' | 'starttls' | 'none'
  username: string
  password?: string
  from: string
  to: string
  events: EventToggles
}
