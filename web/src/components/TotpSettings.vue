<script setup lang="ts">
import { computed, ref } from 'vue'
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
  <div class="settings-panel-box">
    <div class="settings-box-head">
      <div>
        <div class="settings-box-title">{{ t.totp.heading }}</div>
        <div class="card-sub">{{ t.totp.description }}</div>
      </div>
      <span class="badge" :class="session.totp_enabled ? 'ok' : session.totp_pending ? 'warn' : ''">
        <span class="dot" :class="session.totp_enabled ? '' : session.totp_pending ? 'warn' : 'off'" />
        {{ statusLabel }}
      </span>
    </div>

    <RecoveryCodes v-if="recoveryCodes" :codes="recoveryCodes" @saved="acknowledgeRecovery" />

    <template v-else-if="!session.totp_enabled">
      <template v-if="setup">
        <div class="setup-layout">
          <div class="qr-wrap">
            <img :src="setup.qr_data_url" :alt="t.totp.qrAlt" width="180" height="180" />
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

        <div v-if="error" class="alert-inline err">{{ error }}</div>

        <form class="form-stack" novalidate @submit.prevent="confirmSetup">
          <div class="field" style="max-width: 280px">
            <label for="totp-confirm-code">{{ t.totp.confirmCodeLabel }}</label>
            <input
              id="totp-confirm-code"
              v-model="setupCode"
              class="dk-input mono"
              name="totp-confirm-code"
              maxlength="6"
              inputmode="numeric"
              autocomplete="one-time-code"
              :placeholder="t.totp.confirmCodePlaceholder"
              :disabled="busy"
            />
          </div>
          <div class="form-actions">
            <button class="btn btn-primary" type="submit" :disabled="busy">
              {{ busy ? t.totp.confirmBusy : t.totp.confirmButton }}
            </button>
            <button class="btn" type="button" :disabled="busy" @click="restartSetup">
              {{ t.totp.restart }}
            </button>
          </div>
        </form>
      </template>

      <template v-else>
        <div v-if="session.totp_pending" class="alert-inline info">{{ t.totp.pendingNote }}</div>
        <div v-if="error" class="alert-inline err">{{ error }}</div>
        <form class="form-stack" novalidate @submit.prevent="beginSetup">
          <div class="field" style="max-width: 320px">
            <label for="totp-setup-password">{{ t.totp.passwordLabel }}</label>
            <input
              id="totp-setup-password"
              v-model="currentPassword"
              class="dk-input"
              name="totp-setup-password"
              type="password"
              autocomplete="current-password"
              :placeholder="t.totp.passwordPlaceholder"
              :disabled="busy"
            />
          </div>
          <div class="form-actions">
            <button class="btn btn-primary" type="submit" :disabled="busy">
              {{ busy ? t.totp.setupBusy : t.totp.setupButton }}
            </button>
          </div>
        </form>
      </template>
    </template>

    <template v-else>
      <div class="kv-item">
        <span>{{ t.totp.enabledText }}</span>
        <span
          class="badge"
          :class="session.recovery_codes_remaining <= 2 ? 'warn' : 'ok'"
        >
          {{ remainingText }}
        </span>
      </div>

      <div v-if="error" class="alert-inline err">{{ error }}</div>

      <div class="form-actions">
        <button class="btn" type="button" :disabled="busy || actionMode !== null" @click="openAction('regen')">
          {{ t.totp.regenButton }}
        </button>
        <button class="btn btn-danger" type="button" :disabled="busy || actionMode !== null" @click="openAction('disable')">
          {{ t.totp.disableButton }}
        </button>
      </div>

      <section v-if="actionMode" class="settings-panel-box" style="background: var(--surface)" aria-live="polite">
        <div class="settings-box-title">
          {{ actionMode === 'regen' ? t.totp.regenHeading : t.totp.disableHeading }}
        </div>
        <p class="field-hint">
          {{ actionMode === 'regen' ? t.totp.regenDescription : t.totp.disableDescription }}
        </p>
        <div v-if="actionError" class="alert-inline err">{{ actionError }}</div>
        <form class="form-stack" novalidate @submit.prevent="submitAction">
          <div class="field-grid">
            <div class="field">
              <label for="totp-action-password">{{ t.totp.passwordLabel }}</label>
              <input
                id="totp-action-password"
                v-model="currentPassword"
                class="dk-input"
                name="totp-action-password"
                type="password"
                autocomplete="current-password"
                :placeholder="t.totp.passwordPlaceholder"
                :disabled="busy"
              />
            </div>
            <div class="field">
              <label for="totp-action-code">{{ t.totp.verifyCodeLabel }}</label>
              <input
                id="totp-action-code"
                v-model="actionCode"
                class="dk-input mono"
                name="totp-action-code"
                autocomplete="one-time-code"
                :placeholder="t.totp.verifyCodePlaceholder"
                :disabled="busy"
              />
            </div>
          </div>
          <div class="form-actions">
            <button
              class="btn"
              :class="actionMode === 'disable' ? 'btn-danger' : 'btn-primary'"
              type="submit"
              :disabled="busy"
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
            </button>
            <button class="btn" type="button" :disabled="busy" @click="cancelAction">
              {{ t.totp.cancel }}
            </button>
          </div>
        </form>
      </section>
    </template>
  </div>
</template>
