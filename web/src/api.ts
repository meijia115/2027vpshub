import { zhCN as t } from './locales/zh-CN'
import type {
  AccountEntrySettings,
  AuthContext,
  BBRStatus,
  CreateFirewallRuleRequest,
  DashboardOverview,
  FirewallStatus,
  LoginResponse,
  OkResponse,
  RecoveryCodesResponse,
  ReloginResponse,
  SecondFactorResponse,
  SecuritySettingsResponse,
  ServiceLogsResponse,
  ServiceStatus,
  SessionOverview,
  SessionPayload,
  SmtpConfig,
  SwapStatus,
  TOTPSetupResponse,
  TestCaptchaRequest,
  UpdateAccountEntryRequest,
  UpdateAccountEntryResponse,
  UpdateSecuritySettingsRequest,
  UpdateSmtpRequest,
} from './types'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly retryAfterSeconds: number | null

  constructor(status: number, code: string, message: string, retryAfterSeconds: number | null = null) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.retryAfterSeconds = retryAfterSeconds
  }
}

// The embedded SPA is served only at /<entry>/, so this relative computation
// keeps every API call under the configured entry without exposing or hardcoding
// it in the bundle.
const entryBase = window.location.pathname.replace(/\/+$/, '')
const apiBase = `${entryBase}/api`

let preauthToken: string | null = null
let sessionCsrf: string | null = null

interface ErrorPayload {
  error?: string
  code?: string
  retry_after_seconds?: number
}

type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE'

interface RequestOptions {
  method?: HttpMethod
  body?: unknown
  csrf?: string | null
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  let body: string | undefined
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(options.body)
  }
  if (options.csrf) {
    headers['X-CSRF-Token'] = options.csrf
  }
  let response: Response
  try {
    response = await fetch(`${apiBase}/${path}`, {
      method: options.method ?? 'GET',
      headers,
      body,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    })
  } catch {
    throw new ApiError(0, 'network_error', t.common.networkError)
  }
  if (!response.ok) {
    let payload: ErrorPayload = {}
    try {
      payload = (await response.json()) as ErrorPayload
    } catch {
      payload = {}
    }
    throw new ApiError(
      response.status,
      payload.code ?? 'unknown_error',
      payload.error ?? t.common.genericError,
      payload.retry_after_seconds ?? null,
    )
  }
  try {
    return (await response.json()) as T
  } catch {
    throw new ApiError(response.status, 'invalid_response', t.common.genericError)
  }
}

async function refreshPreauthContext(): Promise<AuthContext> {
  const context = await request<AuthContext>('auth/context')
  preauthToken = context.csrf_token
  return context
}

async function postPublic<T>(path: string, body: unknown): Promise<T> {
  const token = preauthToken ?? (await refreshPreauthContext()).csrf_token
  try {
    return await request<T>(path, { method: 'POST', body, csrf: token })
  } catch (error) {
    if (error instanceof ApiError && error.code === 'csrf_invalid') {
      const refreshed = await refreshPreauthContext()
      return request<T>(path, { method: 'POST', body, csrf: refreshed.csrf_token })
    }
    throw error
  }
}

async function authenticatedRequest<T>(path: string, method: HttpMethod, body?: unknown): Promise<T> {
  const needsCsrf = method !== 'GET'
  return request<T>(path, { method, body, csrf: needsCsrf ? sessionCsrf : null })
}

export async function getSession(): Promise<SessionOverview | null> {
  try {
    const payload = await request<SessionPayload>('session')
    sessionCsrf = payload.csrf_token
    return {
      authenticated: payload.authenticated,
      username: payload.username,
      totp_enabled: payload.totp_enabled,
      totp_pending: payload.totp_pending,
      recovery_codes_remaining: payload.recovery_codes_remaining,
      idle_timeout_seconds: payload.idle_timeout_seconds,
      absolute_timeout_seconds: payload.absolute_timeout_seconds,
      lockout_threshold: payload.lockout_threshold,
      lockout_duration_seconds: payload.lockout_duration_seconds,
      session_expires_at: payload.session_expires_at,
    }
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) {
      sessionCsrf = null
      return null
    }
    throw error
  }
}

export async function ensureAuthContext(): Promise<AuthContext> {
  return refreshPreauthContext()
}

export async function login(username: string, password: string, captchaToken?: string): Promise<LoginResponse> {
  return postPublic<LoginResponse>('auth/login', {
    username,
    password,
    captcha_token: captchaToken ?? '',
  })
}

export async function verifySecondFactor(code: string): Promise<SecondFactorResponse> {
  return postPublic<SecondFactorResponse>('auth/totp', { code })
}

export async function logout(): Promise<OkResponse> {
  const result = await authenticatedRequest<OkResponse>('auth/logout', 'POST', {})
  sessionCsrf = null
  return result
}

export async function changePassword(currentPassword: string, newPassword: string): Promise<ReloginResponse> {
  const result = await authenticatedRequest<ReloginResponse>('security/password', 'POST', {
    current_password: currentPassword,
    new_password: newPassword,
  })
  sessionCsrf = null
  return result
}

export async function setupTOTP(password: string): Promise<TOTPSetupResponse> {
  return authenticatedRequest<TOTPSetupResponse>('security/totp/setup', 'POST', { password })
}

export async function confirmTOTP(code: string): Promise<RecoveryCodesResponse> {
  return authenticatedRequest<RecoveryCodesResponse>('security/totp/confirm', 'POST', { code })
}

export async function disableTOTP(password: string, code: string): Promise<ReloginResponse> {
  const result = await authenticatedRequest<ReloginResponse>('security/totp/disable', 'POST', { password, code })
  sessionCsrf = null
  return result
}

export async function regenerateRecoveryCodes(password: string, code: string): Promise<RecoveryCodesResponse> {
  return authenticatedRequest<RecoveryCodesResponse>('security/recovery-codes/regenerate', 'POST', { password, code })
}

/* ---------------- Phase 1 Dashboard & System ---------------- */

export async function getDashboardOverview(): Promise<DashboardOverview> {
  return authenticatedRequest<DashboardOverview>('dashboard/overview', 'GET')
}

export async function setSystemBBR(enabled: boolean): Promise<BBRStatus> {
  return authenticatedRequest<BBRStatus>('system/bbr', 'POST', { enabled })
}

export async function setSystemSwap(
  preset: '1G' | '2G' | '4G' | 'off' | 'custom',
  sizeMb?: number,
): Promise<SwapStatus> {
  return authenticatedRequest<SwapStatus>(
    'system/swap',
    'POST',
    sizeMb !== undefined ? { preset, size_mb: sizeMb } : { preset },
  )
}

export async function runServiceAction(
  slug: string,
  action: 'start' | 'stop' | 'restart',
): Promise<ServiceStatus> {
  return authenticatedRequest<ServiceStatus>(
    `services/${encodeURIComponent(slug)}/${encodeURIComponent(action)}`,
    'POST',
    {},
  )
}

export async function getServiceLogs(slug: string, lines = 200): Promise<ServiceLogsResponse> {
  return authenticatedRequest<ServiceLogsResponse>(`services/${encodeURIComponent(slug)}/logs?lines=${lines}`, 'GET')
}

/* ---------------- Phase 1 System Settings ---------------- */

export async function getAccountEntrySettings(): Promise<AccountEntrySettings> {
  return authenticatedRequest<AccountEntrySettings>('settings/account-entry', 'GET')
}

export async function updateAccountEntrySettings(
  payload: UpdateAccountEntryRequest,
): Promise<UpdateAccountEntryResponse> {
  const res = await authenticatedRequest<UpdateAccountEntryResponse>('settings/account-entry', 'PUT', payload)
  if (res.relogin_required) {
    sessionCsrf = null
  }
  return res
}

export async function getSecuritySettings(): Promise<SecuritySettingsResponse> {
  return authenticatedRequest<SecuritySettingsResponse>('settings/security', 'GET')
}

export async function updateSecuritySettings(
  payload: UpdateSecuritySettingsRequest,
): Promise<SecuritySettingsResponse> {
  return authenticatedRequest<SecuritySettingsResponse>('settings/security', 'PUT', payload)
}

export async function testCaptchaSettings(payload: Omit<TestCaptchaRequest, 'action'>): Promise<OkResponse> {
  return authenticatedRequest<OkResponse>('settings/security', 'POST', {
    action: 'test_captcha',
    ...payload,
  })
}

export async function getFirewallSettings(): Promise<FirewallStatus> {
  return authenticatedRequest<FirewallStatus>('settings/firewall', 'GET')
}

export async function createFirewallRule(payload: CreateFirewallRuleRequest): Promise<FirewallStatus> {
  return authenticatedRequest<FirewallStatus>('settings/firewall', 'POST', payload)
}

export async function deleteFirewallRule(id: number): Promise<FirewallStatus> {
  return authenticatedRequest<FirewallStatus>(`settings/firewall?id=${encodeURIComponent(String(id))}`, 'DELETE')
}

export async function getSmtpSettings(): Promise<SmtpConfig> {
  return authenticatedRequest<SmtpConfig>('settings/smtp', 'GET')
}

export async function updateSmtpSettings(payload: UpdateSmtpRequest): Promise<SmtpConfig> {
  return authenticatedRequest<SmtpConfig>('settings/smtp', 'PUT', payload)
}

export async function sendTestSmtpEmail(payload: UpdateSmtpRequest): Promise<OkResponse> {
  return authenticatedRequest<OkResponse>('settings/smtp', 'POST', payload)
}

export function isUnauthorized(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401 && error.code === 'unauthorized'
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === 'rate_limited' && error.retryAfterSeconds !== null) {
      return `${error.message}（约 ${error.retryAfterSeconds} 秒后可重试）`
    }
    return error.message
  }
  return t.common.genericError
}
