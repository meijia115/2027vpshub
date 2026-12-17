<script setup lang="ts">
import { computed, ref } from 'vue'
import { ElAlert, ElButton, ElCard, ElInput, ElTag } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import 'element-plus/es/components/card/style/css'
import 'element-plus/es/components/input/style/css'
import 'element-plus/es/components/tag/style/css'
import {
  confirmTOTP,
  disableTOTP,
  errorMessage,
  getSession,
  isUnauthorized,
  regenerateRecoveryCodes,
  setupTOTP,
} from '../api'
import { zhCN as t } from '../locales/zh-CN'
import type { SessionOverview, TOTPSetupResponse } from '../types'
import RecoveryCodes from './RecoveryCodes.vue'

const props = defineProps<{
  session: SessionOverview
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
}>()

type ActionMode = 'regen' | 'disable' | null

const currentPassword = ref('')
const setupCode = ref('')
const actionCode = ref('')
const setup = ref<TOTPSetupResponse | null>(null)
const recoveryCodes = ref<string[] | null>(null)
const actionMode = ref<ActionMode>(null)
const error = ref('')
const actionError = ref('')
const busy = ref(false)

const statusLabel = computed(() => {
  if (props.session.totp_enabled) return t.panel.enabled
  if (props.session.totp_pending) return t.panel.pending
  return t.panel.disabled
})

const remainingText = computed(() => {
  const count = props.session.recovery_codes_remaining
  return count <= 2 ? t.totp.remainingLow(count) : t.totp.remaining(count)
})

function handleFailure(caught: unknown, target: typeof error): void {
  if (isUnauthorized(caught)) {
    emit('signedOut', t.panel.sessionExpired)
  } else {
    target.value = errorMessage(caught)
  }
}

async function beginSetup(): Promise<void> {
  if (busy.value) return
  error.value = ''
  if (!currentPassword.value) {
    error.value = t.totp.passwordRequired
    return
  }
  busy.value = true
  try {
    setup.value = await setupTOTP(currentPassword.value)
    currentPassword.value = ''
    setupCode.value = ''
  } catch (caught) {
    handleFailure(caught, error)
  } finally {
    busy.value = false
    emit('activity')
  }
}

async function confirmSetup(): Promise<void> {
  if (busy.value) return
  error.value = ''
  const code = setupCode.value.trim()
  if (!code) {
    error.value = t.login.codeRequired
    return
  }
  busy.value = true
  try {
    const result = await confirmTOTP(code)
    recoveryCodes.value = result.recovery_codes
    setup.value = null
    setupCode.value = ''
    // Reflect that 2FA is now enabled while the one-time recovery codes stay
    // on screen. A failed refresh is harmless; acknowledging the codes retries.
    try {
      const refreshed = await getSession()
      if (refreshed) emit('sessionChanged', refreshed)
    } catch {}
  } catch (caught) {
    setupCode.value = ''
    handleFailure(caught, error)
  } finally {
    busy.value = false
    emit('activity')
  }
}

function restartSetup(): void {
  setup.value = null
  setupCode.value = ''
  error.value = ''
}

async function acknowledgeRecovery(): Promise<void> {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const refreshed = await getSession()
    if (!refreshed) {
      recoveryCodes.value = null
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    recoveryCodes.value = null
    actionMode.value = null
    emit('sessionChanged', refreshed)
  } catch (caught) {
    handleFailure(caught, error)
  } finally {
    busy.value = false
    emit('activity')
  }
}

function openAction(mode: Exclude<ActionMode, null>): void {
  actionMode.value = mode
  actionError.value = ''
  currentPassword.value = ''
  actionCode.value = ''
}

function cancelAction(): void {
  actionMode.value = null
  actionError.value = ''
  currentPassword.value = ''
  actionCode.value = ''
}

async function submitAction(): Promise<void> {
  if (busy.value || !actionMode.value) return
  actionError.value = ''
  if (!currentPassword.value) {
    actionError.value = t.totp.passwordRequired
    return
  }
  const code = actionCode.value.trim()
  if (!code) {
    actionError.value = t.totp.codeRequired
    return
  }
  busy.value = true
  const mode = actionMode.value
  try {
    if (mode === 'regen') {
      const result = await regenerateRecoveryCodes(currentPassword.value, code)
      recoveryCodes.value = result.recovery_codes
      actionMode.value = null
      currentPassword.value = ''
      actionCode.value = ''
    } else {
      await disableTOTP(currentPassword.value, code)
      emit('signedOut', t.totp.disabledRelogin)
    }
  } catch (caught) {
    actionCode.value = ''
    handleFailure(caught, actionError)
  } finally {
    busy.value = false
    emit('activity')
  }
}
</script>

<template>
  <el-card class="settings-card" shadow="never">
    <div class="section-heading">
      <div class="heading-row">
        <div>
          <p class="eyebrow">{{ t.totp.eyebrow }}</p>
          <h2>{{ t.totp.heading }}</h2>
        </div>
        <el-tag :type="session.totp_enabled ? 'success' : 'info'" effect="light" round size="large">
          {{ statusLabel }}
        </el-tag>
      </div>
      <p class="section-description">{{ t.totp.description }}</p>
    </div>

    <RecoveryCodes
      v-if="recoveryCodes"
      :codes="recoveryCodes"
      @saved="acknowledgeRecovery"
    />

    <template v-else-if="!session.totp_enabled">
      <template v-if="setup">
        <div class="setup-layout">
          <div class="qr-wrap">
            <img :src="setup.qr_data_url" :alt="t.totp.qrAlt" width="240" height="240" />
          </div>
          <div class="setup-instructions">
            <h3>{{ t.totp.setupHeading }}</h3>
            <p>{{ t.totp.setupInstruction }}</p>
            <p class="field-hint">{{ t.totp.localQrTip }}</p>
            <div class="secret-box">
              <span>{{ t.totp.secretLabel }}</span>
              <code>{{ setup.secret }}</code>
            </div>
          </div>
        </div>
        <el-alert v-if="error" class="inline-alert" :title="error" type="error" :closable="false" show-icon />
        <form class="form-stack confirm-setup" novalidate @submit.prevent="confirmSetup">
          <div class="field">
            <label for="totp-confirm-code">{{ t.totp.confirmCodeLabel }}</label>
            <el-input
              id="totp-confirm-code"
              v-model="setupCode"
              name="totp-confirm-code"
              size="large"
              maxlength="6"
              inputmode="numeric"
              autocomplete="one-time-code"
              :placeholder="t.totp.confirmCodePlaceholder"
              :disabled="busy"
            />
          </div>
          <div class="form-actions">
            <el-button type="primary" size="large" native-type="submit" :loading="busy">
              {{ busy ? t.totp.confirmBusy : t.totp.confirmButton }}
            </el-button>
            <el-button size="large" :disabled="busy" @click="restartSetup">{{ t.totp.restart }}</el-button>
          </div>
        </form>
      </template>

      <template v-else>
        <el-alert
          v-if="session.totp_pending"
          class="inline-alert"
          :title="t.totp.pendingNote"
          type="info"
          :closable="false"
        />
        <el-alert v-if="error" class="inline-alert" :title="error" type="error" :closable="false" show-icon />
        <form class="form-stack" novalidate @submit.prevent="beginSetup">
          <div class="field">
            <label for="totp-setup-password">{{ t.totp.passwordLabel }}</label>
            <el-input
              id="totp-setup-password"
              v-model="currentPassword"
              name="totp-setup-password"
              type="password"
              show-password
              size="large"
              autocomplete="current-password"
              :placeholder="t.totp.passwordPlaceholder"
              :disabled="busy"
            />
          </div>
          <div class="form-actions">
            <el-button type="primary" size="large" native-type="submit" :loading="busy">
              {{ busy ? t.totp.setupBusy : t.totp.setupButton }}
            </el-button>
          </div>
        </form>
      </template>
    </template>

    <template v-else>
      <div class="status-callout">
        <span class="status-callout-dot" aria-hidden="true"></span>
        <div>
          <strong>{{ t.totp.enabledText }}</strong>
          <p :class="{ 'remaining-low': session.recovery_codes_remaining <= 2 }">{{ remainingText }}</p>
        </div>
      </div>
      <el-alert v-if="error" class="inline-alert" :title="error" type="error" :closable="false" show-icon />
      <div class="form-actions">
        <el-button size="large" :disabled="busy || actionMode !== null" @click="openAction('regen')">
          {{ t.totp.regenButton }}
        </el-button>
        <el-button type="danger" plain size="large" :disabled="busy || actionMode !== null" @click="openAction('disable')">
          {{ t.totp.disableButton }}
        </el-button>
      </div>

      <section v-if="actionMode" class="action-panel" aria-live="polite">
        <h3>{{ actionMode === 'regen' ? t.totp.regenHeading : t.totp.disableHeading }}</h3>
        <p class="section-description">
          {{ actionMode === 'regen' ? t.totp.regenDescription : t.totp.disableDescription }}
        </p>
        <el-alert v-if="actionError" class="inline-alert" :title="actionError" type="error" :closable="false" show-icon />
        <form class="form-stack" novalidate @submit.prevent="submitAction">
          <div class="field-grid">
            <div class="field">
              <label for="totp-action-password">{{ t.totp.passwordLabel }}</label>
              <el-input
                id="totp-action-password"
                v-model="currentPassword"
                name="totp-action-password"
                type="password"
                show-password
                size="large"
                autocomplete="current-password"
                :placeholder="t.totp.passwordPlaceholder"
                :disabled="busy"
              />
            </div>
            <div class="field">
              <label for="totp-action-code">{{ t.totp.verifyCodeLabel }}</label>
              <el-input
                id="totp-action-code"
                v-model="actionCode"
                name="totp-action-code"
                size="large"
                autocomplete="one-time-code"
                :placeholder="t.totp.verifyCodePlaceholder"
                :disabled="busy"
              />
            </div>
          </div>
          <div class="form-actions">
            <el-button
              :type="actionMode === 'disable' ? 'danger' : 'primary'"
              size="large"
              native-type="submit"
              :loading="busy"
            >
              {{
                busy
                  ? actionMode === 'disable'
                    ? t.totp.disableBusy
                    : t.totp.regenBusy
                  : actionMode === 'disable'
                    ? t.totp.disableSubmit
                    : t.totp.regenSubmit
              }}
            </el-button>
            <el-button size="large" :disabled="busy" @click="cancelAction">{{ t.totp.cancel }}</el-button>
          </div>
        </form>
      </section>
    </template>
  </el-card>
</template>
