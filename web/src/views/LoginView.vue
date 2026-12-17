<script setup lang="ts">
import { computed, ref } from 'vue'
import { ApiError, errorMessage, getSession, login, verifySecondFactor } from '../api'
import { zhCN as t } from '../locales/zh-CN'
import type { CaptchaPublicInfo, SessionOverview } from '../types'
import CaptchaWidget from '../components/CaptchaWidget.vue'
import NavIcon from '../components/NavIcon.vue'

const props = defineProps<{
  flash?: string
  captcha?: CaptchaPublicInfo | null
}>()

const emit = defineEmits<{
  authenticated: [session: SessionOverview, notice?: string]
}>()

const stage = ref<'password' | 'totp'>('password')
const username = ref('')
const password = ref('')
const code = ref('')
const captchaToken = ref('')
const error = ref('')
const busy = ref(false)
const captchaRef = ref<InstanceType<typeof CaptchaWidget> | null>(null)

const captchaRequired = computed(
  () => Boolean(props.captcha?.enabled && props.captcha.provider && props.captcha.site_key),
)

async function finish(notice?: string): Promise<void> {
  const session = await getSession()
  if (!session) {
    stage.value = 'password'
    throw new ApiError(401, 'unauthorized', t.panel.sessionExpired)
  }
  emit('authenticated', session, notice)
}

async function submitPassword(): Promise<void> {
  if (busy.value) return
  error.value = ''
  if (!username.value.trim() || !password.value) {
    error.value = t.login.passwordRequired
    return
  }
  if (captchaRequired.value && !captchaToken.value) {
    error.value = t.login.captchaRequired
    return
  }
  busy.value = true
  try {
    const result = await login(username.value.trim(), password.value, captchaToken.value || undefined)
    password.value = ''
    captchaToken.value = ''
    if (result.requires_totp) {
      stage.value = 'totp'
      code.value = ''
    } else {
      await finish()
    }
  } catch (caught) {
    error.value = errorMessage(caught)
    captchaToken.value = ''
    captchaRef.value?.reset()
  } finally {
    busy.value = false
  }
}

async function submitCode(): Promise<void> {
  if (busy.value) return
  error.value = ''
  const value = code.value.trim()
  if (!value) {
    error.value = t.login.codeRequired
    return
  }
  busy.value = true
  try {
    const result = await verifySecondFactor(value)
    const notice = result.used_recovery_code
      ? t.login.recoveryNotice(result.remaining_recovery_codes)
      : undefined
    await finish(notice)
    code.value = ''
  } catch (caught) {
    code.value = ''
    if (caught instanceof ApiError && caught.code === 'challenge_invalid') {
      stage.value = 'password'
      captchaToken.value = ''
      captchaRef.value?.reset()
    }
    error.value = errorMessage(caught)
  } finally {
    busy.value = false
  }
}

function backToPassword(): void {
  stage.value = 'password'
  code.value = ''
  error.value = ''
  captchaToken.value = ''
}

function onCaptchaError(msg: string): void {
  if (!error.value) {
    error.value = msg
  }
}
</script>

<template>
  <div class="login-shell">
    <div class="login-container">
      <div class="login-brand">
        <div class="brand-logo" aria-hidden="true">
          <NavIcon name="brand" />
        </div>
        <span class="login-brand-name">{{ t.brand }}</span>
      </div>

      <section class="login-card">
        <div class="login-head">
          <h1>{{ stage === 'password' ? t.login.title : t.login.totpTitle }}</h1>
          <p class="login-lead">{{ stage === 'password' ? t.login.lead : t.login.totpLead }}</p>
        </div>

        <div v-if="flash" class="alert-inline ok" role="status">{{ flash }}</div>
        <div v-if="error" class="alert-inline err" role="alert">{{ error }}</div>

        <form v-if="stage === 'password'" class="form-stack" novalidate @submit.prevent="submitPassword">
          <div class="field">
            <label for="login-username">{{ t.login.usernameLabel }}</label>
            <input
              id="login-username"
              v-model="username"
              class="dk-input"
              name="username"
              autocomplete="username"
              autocapitalize="none"
              spellcheck="false"
              :placeholder="t.login.usernamePlaceholder"
              :disabled="busy"
            />
          </div>

          <div class="field">
            <label for="login-password">{{ t.login.passwordLabel }}</label>
            <input
              id="login-password"
              v-model="password"
              class="dk-input"
              name="password"
              type="password"
              autocomplete="current-password"
              :placeholder="t.login.passwordPlaceholder"
              :disabled="busy"
            />
          </div>

          <!-- Reserved Captcha slot (Turnstile / reCAPTCHA) -->
          <div v-if="captchaRequired" class="field" data-testid="login-captcha-slot">
            <label>{{ t.login.captchaLabel }}</label>
            <CaptchaWidget
              ref="captchaRef"
              :provider="captcha?.provider || ''"
              :site-key="captcha?.site_key || ''"
              :disabled="busy"
              @token="captchaToken = $event"
              @error="onCaptchaError"
            />
          </div>

          <button class="btn btn-primary btn-lg btn-block" type="submit" :disabled="busy">
            {{ busy ? t.login.submitting : t.login.submit }}
          </button>
        </form>

        <form v-else class="form-stack" novalidate @submit.prevent="submitCode">
          <div class="field">
            <label for="login-code">{{ t.login.codeLabel }}</label>
            <input
              id="login-code"
              v-model="code"
              class="dk-input mono"
              name="code"
              autocomplete="one-time-code"
              autocapitalize="characters"
              spellcheck="false"
              maxlength="40"
              :placeholder="t.login.codePlaceholder"
              :disabled="busy"
            />
          </div>
          <p class="field-hint">{{ t.login.totpHint }}</p>
          <button class="btn btn-primary btn-lg btn-block" type="submit" :disabled="busy">
            {{ busy ? t.login.submittingCode : t.login.submitCode }}
          </button>
          <button class="btn btn-lg btn-block" type="button" :disabled="busy" @click="backToPassword">
            {{ t.login.back }}
          </button>
        </form>

        <div class="login-note">
          <span class="dot" aria-hidden="true" />
          <span>{{ t.login.securityNote }}</span>
        </div>
      </section>

      <div class="login-footer">{{ t.footer }}</div>
    </div>
  </div>
</template>
