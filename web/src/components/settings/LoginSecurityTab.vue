<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  errorMessage,
  getSecuritySettings,
  getSession,
  isUnauthorized,
  testCaptchaSettings,
  updateSecuritySettings,
} from '../../api'
import { zhCN as t } from '../../locales/zh-CN'
import type { SessionOverview } from '../../types'
import ChangePassword from '../ChangePassword.vue'
import TotpSettings from '../TotpSettings.vue'
import CaptchaWidget from '../CaptchaWidget.vue'

defineProps<{
  session: SessionOverview
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
}>()

const loading = ref(true)
const error = ref('')
const notice = ref('')

// Session & Lockout policy
const policySaving = ref(false)
const idleMinutes = ref(30)
const absoluteHours = ref(12)
const lockoutThreshold = ref(5)
const lockoutMinutes = ref(15)
const failureWindowMinutes = ref(15)
const maxOtpAttempts = ref(5)

// Captcha test-before-enable
const captchaSaving = ref(false)
const captchaTesting = ref(false)
const captchaEnabled = ref(false)
const captchaProvider = ref<'turnstile' | 'recaptcha' | ''>('')
const captchaSiteKey = ref('')
const captchaSecret = ref('')
const captchaHasSecret = ref(false)
const captchaTestToken = ref('')
const captchaTestPassed = ref(false)
const captchaError = ref('')
const captchaNotice = ref('')
const captchaWidgetRef = ref<InstanceType<typeof CaptchaWidget> | null>(null)

const savedProvider = ref('')
const savedSiteKey = ref('')

const captchaNeedsTest = computed(() => {
  if (!captchaEnabled.value) return false
  if (captchaProvider.value !== savedProvider.value) return true
  if (captchaSiteKey.value.trim() !== savedSiteKey.value) return true
  if (captchaSecret.value.trim() !== '') return true
  return false
})

async function load(): Promise<void> {
  loading.value = true
  error.value = ''
  try {
    const data = await getSecuritySettings()
    idleMinutes.value = Math.max(5, Math.round(data.policy.idle_timeout_seconds / 60))
    absoluteHours.value = Math.max(1, Math.round(data.policy.absolute_timeout_seconds / 3600))
    lockoutThreshold.value = data.policy.lockout_threshold
    lockoutMinutes.value = Math.max(1, Math.round(data.policy.lockout_duration_seconds / 60))
    failureWindowMinutes.value = Math.max(1, Math.round((data.policy.failure_window_seconds || 900) / 60))
    maxOtpAttempts.value = data.policy.max_otp_attempts || 5

    captchaEnabled.value = data.captcha.enabled
    captchaProvider.value = data.captcha.provider || ''
    captchaSiteKey.value = data.captcha.site_key || ''
    captchaHasSecret.value = Boolean(data.captcha.has_secret)
    savedProvider.value = data.captcha.enabled ? data.captcha.provider || '' : ''
    savedSiteKey.value = data.captcha.enabled ? data.captcha.site_key || '' : ''
    captchaSecret.value = ''
    captchaTestToken.value = ''
    captchaTestPassed.value = false
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function savePolicy(): Promise<void> {
  if (policySaving.value) return
  error.value = ''
  notice.value = ''
  const idleSec = Math.round(idleMinutes.value) * 60
  const absSec = Math.round(absoluteHours.value) * 3600
  if (absSec < idleSec) {
    error.value = '会话最长有效期不能短于无操作自动退出时长。'
    return
  }

  policySaving.value = true
  try {
    await updateSecuritySettings({
      policy: {
        idle_timeout_seconds: idleSec,
        absolute_timeout_seconds: absSec,
        lockout_threshold: Math.round(lockoutThreshold.value),
        lockout_duration_seconds: Math.round(lockoutMinutes.value) * 60,
        failure_window_seconds: Math.round(failureWindowMinutes.value) * 60,
        max_otp_attempts: Math.round(maxOtpAttempts.value),
      },
    })
    const refreshed = await getSession()
    if (refreshed) emit('sessionChanged', refreshed)
    notice.value = '会话与防爆破锁定策略已更新。'
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
  } finally {
    policySaving.value = false
    emit('activity')
  }
}

function resetCaptchaTestState(): void {
  captchaTestPassed.value = false
  captchaTestToken.value = ''
  captchaNotice.value = ''
  captchaError.value = ''
}

async function runCaptchaTest(): Promise<void> {
  if (captchaTesting.value) return
  captchaError.value = ''
  captchaNotice.value = ''

  if (!captchaProvider.value) {
    captchaError.value = '请先选择人机验证服务商（Turnstile 或 reCAPTCHA）。'
    return
  }
  if (!captchaSiteKey.value.trim()) {
    captchaError.value = '请先填写 Site Key。'
    return
  }
  if (!captchaSecret.value.trim() && !captchaHasSecret.value) {
    captchaError.value = '请填写 Secret Key。'
    return
  }
  if (!captchaTestToken.value.trim()) {
    captchaError.value = '请先点击下方验证组件完成一次测试验证，或粘贴测试 Token。'
    return
  }

  captchaTesting.value = true
  try {
    const res = await testCaptchaSettings({
      provider: captchaProvider.value,
      site_key: captchaSiteKey.value.trim(),
      secret: captchaSecret.value.trim() || undefined,
      token: captchaTestToken.value.trim(),
    })
    captchaTestPassed.value = true
    captchaNotice.value = res.message || '人机验证测试通过，现在可以保存并启用。'
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    captchaTestPassed.value = false
    captchaError.value = errorMessage(caught)
    captchaWidgetRef.value?.reset()
  } finally {
    captchaTesting.value = false
    emit('activity')
  }
}

async function saveCaptcha(enableTarget: boolean): Promise<void> {
  if (captchaSaving.value) return
  captchaError.value = ''
  captchaNotice.value = ''

  if (enableTarget) {
    if (!captchaProvider.value || !captchaSiteKey.value.trim()) {
      captchaError.value = '请先填写服务商和 Site Key。'
      return
    }
    if ((captchaNeedsTest.value || !savedSiteKey.value) && !captchaTestPassed.value) {
      captchaError.value = '安全规则：启用或修改人机验证密钥前，必须先通过一次测试验证。'
      return
    }
  }

  captchaSaving.value = true
  try {
    const res = await updateSecuritySettings({
      captcha: {
        enabled: enableTarget,
        provider: captchaProvider.value,
        site_key: captchaSiteKey.value.trim(),
        secret: captchaSecret.value.trim() || undefined,
        test_token: enableTarget ? captchaTestToken.value.trim() : undefined,
      },
    })
    captchaEnabled.value = res.captcha.enabled
    captchaProvider.value = res.captcha.provider || ''
    captchaSiteKey.value = res.captcha.site_key || ''
    captchaHasSecret.value = Boolean(res.captcha.has_secret)
    savedProvider.value = res.captcha.enabled ? res.captcha.provider || '' : ''
    savedSiteKey.value = res.captcha.enabled ? res.captcha.site_key || '' : ''
    captchaSecret.value = ''
    captchaTestToken.value = ''
    captchaTestPassed.value = false
    captchaNotice.value = res.captcha.enabled ? '人机验证已保存并启用。' : '人机验证已关闭。'
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    captchaError.value = errorMessage(caught)
  } finally {
    captchaSaving.value = false
    emit('activity')
  }
}

onMounted(() => {
  void load()
})
</script>

<template>
  <div class="section-stack">
    <div v-if="error" class="alert-inline err">{{ error }}</div>
    <div v-if="notice" class="alert-inline ok">{{ notice }}</div>

    <!-- 1. 原有改密 -->
    <ChangePassword @signed-out="emit('signedOut', $event)" @activity="emit('activity')" />

    <!-- 2. 原有 TOTP / 恢复码 -->
    <TotpSettings
      :session="session"
      @signed-out="emit('signedOut', $event)"
      @session-changed="emit('sessionChanged', $event)"
      @activity="emit('activity')"
    />

    <!-- 3. 新增：人机验证（先测后启） -->
    <div class="settings-panel-box">
      <div class="settings-box-head">
        <div>
          <div class="settings-box-title">人机验证（Captcha）</div>
          <div class="card-sub">支持 Cloudflare Turnstile / Google reCAPTCHA；启用前必须先在当前页测试通过</div>
        </div>
        <span class="badge" :class="captchaEnabled ? 'ok' : ''">
          <span class="dot" :class="captchaEnabled ? '' : 'off'" />
          {{ captchaEnabled ? `已开启 (${captchaProvider === 'turnstile' ? 'Turnstile' : 'reCAPTCHA'})` : '未开启' }}
        </span>
      </div>

      <div v-if="captchaError" class="alert-inline err">{{ captchaError }}</div>
      <div v-if="captchaNotice" class="alert-inline ok">{{ captchaNotice }}</div>

      <div class="field-grid-3">
        <div class="field">
          <label for="cap-provider">验证服务商</label>
          <select
            id="cap-provider"
            v-model="captchaProvider"
            class="dk-select"
            :disabled="loading || captchaSaving"
            @change="resetCaptchaTestState"
          >
            <option value="">不配置</option>
            <option value="turnstile">Cloudflare Turnstile</option>
            <option value="recaptcha">Google reCAPTCHA v2</option>
          </select>
        </div>
        <div class="field">
          <label for="cap-site-key">Site Key（公钥）</label>
          <input
            id="cap-site-key"
            v-model="captchaSiteKey"
            class="dk-input mono"
            placeholder="填入 Site Key"
            :disabled="loading || captchaSaving || !captchaProvider"
            @input="resetCaptchaTestState"
          />
        </div>
        <div class="field">
          <label for="cap-secret">Secret Key（私钥）</label>
          <input
            id="cap-secret"
            v-model="captchaSecret"
            class="dk-input mono"
            type="password"
            :placeholder="captchaHasSecret ? '已加密保存，留空则保持不变' : '填入 Secret Key'"
            :disabled="loading || captchaSaving || !captchaProvider"
            @input="resetCaptchaTestState"
          />
        </div>
      </div>

      <div v-if="captchaProvider && captchaSiteKey.trim()" class="field">
        <label>先测后启测试区</label>
        <CaptchaWidget
          ref="captchaWidgetRef"
          :provider="captchaProvider"
          :site-key="captchaSiteKey"
          :disabled="captchaTesting || captchaSaving"
          @token="captchaTestToken = $event; captchaTestPassed = false"
          @error="captchaError = $event"
        />
        <div class="field-grid" style="margin-top: 4px">
          <div class="field">
            <label for="cap-test-token">测试验证 Token（组件完成验证后自动回填）</label>
            <input
              id="cap-test-token"
              v-model="captchaTestToken"
              class="dk-input mono"
              placeholder="完成上方验证后自动填入，或手动粘贴测试 Token"
              :disabled="captchaTesting || captchaSaving"
            />
          </div>
          <div class="field" style="justify-content: flex-end">
            <div class="form-actions">
              <button
                class="btn"
                type="button"
                :disabled="captchaTesting || captchaSaving || !captchaTestToken.trim()"
                @click="runCaptchaTest"
              >
                {{ captchaTesting ? '验证中…' : '1. 测试当前配置' }}
              </button>
              <button
                class="btn btn-primary"
                type="button"
                :disabled="captchaSaving || (!captchaTestPassed && (captchaNeedsTest || !captchaEnabled))"
                @click="saveCaptcha(true)"
              >
                {{ captchaSaving ? '保存中…' : '2. 保存并启用' }}
              </button>
              <button
                v-if="captchaEnabled"
                class="btn btn-danger"
                type="button"
                :disabled="captchaSaving"
                @click="saveCaptcha(false)"
              >
                关闭人机验证
              </button>
            </div>
          </div>
        </div>
      </div>

      <div v-else-if="captchaEnabled" class="form-actions">
        <button class="btn btn-danger" type="button" :disabled="captchaSaving" @click="saveCaptcha(false)">
          关闭人机验证
        </button>
      </div>
    </div>

    <!-- 4. 新增：会话与防爆破锁定策略 -->
    <div class="settings-panel-box">
      <div class="settings-box-head">
        <div>
          <div class="settings-box-title">会话与防爆破锁定策略</div>
          <div class="card-sub">无操作自动退出、会话有效期与连续输错密码锁定阈值</div>
        </div>
      </div>

      <form class="form-stack" novalidate @submit.prevent="savePolicy">
        <div class="field-grid-3">
          <div class="field">
            <label for="pol-idle">无操作自动退出（分钟）</label>
            <input
              id="pol-idle"
              v-model.number="idleMinutes"
              class="dk-input mono"
              type="number"
              min="5"
              max="1440"
              :disabled="loading || policySaving"
            />
            <p class="field-hint">范围 5–1440 分钟</p>
          </div>
          <div class="field">
            <label for="pol-abs">会话最长有效期（小时）</label>
            <input
              id="pol-abs"
              v-model.number="absoluteHours"
              class="dk-input mono"
              type="number"
              min="1"
              max="168"
              :disabled="loading || policySaving"
            />
            <p class="field-hint">范围 1–168 小时，需 ≥ 空闲超时</p>
          </div>
          <div class="field">
            <label for="pol-thresh">连续失败锁定阈值（次）</label>
            <input
              id="pol-thresh"
              v-model.number="lockoutThreshold"
              class="dk-input mono"
              type="number"
              min="2"
              max="20"
              :disabled="loading || policySaving"
            />
            <p class="field-hint">范围 2–20 次</p>
          </div>
        </div>

        <div class="field-grid-3">
          <div class="field">
            <label for="pol-lock-dur">临时锁定时长（分钟）</label>
            <input
              id="pol-lock-dur"
              v-model.number="lockoutMinutes"
              class="dk-input mono"
              type="number"
              min="1"
              max="1440"
              :disabled="loading || policySaving"
            />
          </div>
          <div class="field">
            <label for="pol-win">失败统计窗口（分钟）</label>
            <input
              id="pol-win"
              v-model.number="failureWindowMinutes"
              class="dk-input mono"
              type="number"
              min="1"
              max="1440"
              :disabled="loading || policySaving"
            />
          </div>
          <div class="field">
            <label for="pol-otp">2FA 单次挑战最多尝试（次）</label>
            <input
              id="pol-otp"
              v-model.number="maxOtpAttempts"
              class="dk-input mono"
              type="number"
              min="3"
              max="10"
              :disabled="loading || policySaving"
            />
          </div>
        </div>

        <div class="form-actions">
          <button class="btn btn-primary" type="submit" :disabled="loading || policySaving">
            {{ policySaving ? t.common.saving : '保存安全策略' }}
          </button>
        </div>
      </form>
    </div>
  </div>
</template>
