<script setup lang="ts">
import { ref } from 'vue'
import { changePassword, errorMessage, isUnauthorized } from '../api'
import { zhCN as t } from '../locales/zh-CN'

const emit = defineEmits<{
  signedOut: [message: string]
  activity: []
}>()

const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const error = ref('')
const busy = ref(false)

async function submit(): Promise<void> {
  if (busy.value) return
  error.value = ''
  if (!currentPassword.value || !newPassword.value || !confirmPassword.value) {
    error.value = t.password.required
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    error.value = t.password.mismatch
    return
  }
  busy.value = true
  try {
    await changePassword(currentPassword.value, newPassword.value)
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    emit('signedOut', t.password.changedRelogin)
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
    } else {
      error.value = errorMessage(caught)
    }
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
        <div class="settings-box-title">{{ t.password.heading }}</div>
        <div class="card-sub">{{ t.password.description }}</div>
      </div>
    </div>

    <form class="form-stack" novalidate @submit.prevent="submit">
      <div v-if="error" class="alert-inline err" role="alert">{{ error }}</div>

      <div class="field-grid-3">
        <div class="field">
          <label for="change-current-password">{{ t.password.currentLabel }}</label>
          <input
            id="change-current-password"
            v-model="currentPassword"
            class="dk-input"
            name="current-password"
            type="password"
            autocomplete="current-password"
            :placeholder="t.password.currentPlaceholder"
            :disabled="busy"
          />
        </div>
        <div class="field">
          <label for="change-new-password">{{ t.password.newLabel }}</label>
          <input
            id="change-new-password"
            v-model="newPassword"
            class="dk-input"
            name="new-password"
            type="password"
            autocomplete="new-password"
            :placeholder="t.password.newPlaceholder"
            :disabled="busy"
          />
        </div>
        <div class="field">
          <label for="change-confirm-password">{{ t.password.confirmLabel }}</label>
          <input
            id="change-confirm-password"
            v-model="confirmPassword"
            class="dk-input"
            name="confirm-password"
            type="password"
            autocomplete="new-password"
            :placeholder="t.password.confirmPlaceholder"
            :disabled="busy"
          />
        </div>
      </div>

      <p class="field-hint">{{ t.password.hint }}</p>
      <div class="form-actions">
        <button class="btn btn-primary" type="submit" :disabled="busy">
          {{ busy ? t.password.submitting : t.password.submit }}
        </button>
      </div>
    </form>
  </div>
</template>
