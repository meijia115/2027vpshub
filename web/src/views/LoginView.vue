<script setup lang="ts">
import { ref } from 'vue'
import { ElAlert, ElButton, ElCard, ElInput } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import 'element-plus/es/components/card/style/css'
import 'element-plus/es/components/input/style/css'
import { ApiError, errorMessage, getSession, login, verifySecondFactor } from '../api'
import { zhCN as t } from '../locales/zh-CN'
import type { SessionOverview } from '../types'

defineProps<{
  flash?: string
}>()

const emit = defineEmits<{
  authenticated: [session: SessionOverview, notice?: string]
}>()

const stage = ref<'password' | 'totp'>('password')
const username = ref('')
const password = ref('')
const code = ref('')
const error = ref('')
const busy = ref(false)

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
  busy.value = true
  try {
    const result = await login(username.value.trim(), password.value)
    password.value = ''
    if (result.requires_totp) {
      stage.value = 'totp'
      code.value = ''
    } else {
      await finish()
    }
  } catch (caught) {
    error.value = errorMessage(caught)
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
}
</script>

<template>
  <el-card class="auth-card" shadow="never">
    <div class="auth-card-inner">
      <div class="auth-intro">
        <span class="eyebrow">{{ stage === 'password' ? t.login.eyebrow : t.panel.twoFactorLabel }}</span>
        <h1>{{ stage === 'password' ? t.login.title : t.login.totpTitle }}</h1>
        <p class="auth-lead">{{ stage === 'password' ? t.login.lead : t.login.totpLead }}</p>
      </div>

      <el-alert v-if="flash" class="inline-alert" :title="flash" type="success" :closable="false" />
      <el-alert v-if="error" class="inline-alert" :title="error" type="error" :closable="false" show-icon />

      <form v-if="stage === 'password'" class="form-stack" novalidate @submit.prevent="submitPassword">
        <div class="field">
          <label for="login-username">{{ t.login.usernameLabel }}</label>
          <el-input
            id="login-username"
            v-model="username"
            name="username"
            size="large"
            autocomplete="username"
            autocapitalize="none"
            spellcheck="false"
            :placeholder="t.login.usernamePlaceholder"
            :disabled="busy"
          />
        </div>
        <div class="field">
          <label for="login-password">{{ t.login.passwordLabel }}</label>
          <el-input
            id="login-password"
            v-model="password"
            name="password"
            type="password"
            show-password
            size="large"
            autocomplete="current-password"
            :placeholder="t.login.passwordPlaceholder"
            :disabled="busy"
          />
        </div>
        <el-button class="block-button" type="primary" size="large" native-type="submit" :loading="busy">
          {{ busy ? t.login.submitting : t.login.submit }}
        </el-button>
      </form>

      <form v-else class="form-stack" novalidate @submit.prevent="submitCode">
        <div class="field">
          <label for="login-code">{{ t.login.codeLabel }}</label>
          <el-input
            id="login-code"
            v-model="code"
            name="code"
            size="large"
            autocomplete="one-time-code"
            autocapitalize="characters"
            spellcheck="false"
            maxlength="40"
            :placeholder="t.login.codePlaceholder"
            :disabled="busy"
          />
        </div>
        <p class="field-hint">{{ t.login.totpHint }}</p>
        <el-button class="block-button" type="primary" size="large" native-type="submit" :loading="busy">
          {{ busy ? t.login.submittingCode : t.login.submitCode }}
        </el-button>
        <el-button class="block-button muted-button" text size="large" :disabled="busy" @click="backToPassword">
          {{ t.login.back }}
        </el-button>
      </form>

      <div class="auth-note">
        <span class="auth-note-dot" aria-hidden="true"></span>
        <span>{{ t.login.securityNote }}</span>
      </div>
    </div>
  </el-card>
</template>
