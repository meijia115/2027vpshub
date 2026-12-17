<script setup lang="ts">
import { ref } from 'vue'
import { ElAlert, ElButton, ElCard, ElInput } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import 'element-plus/es/components/card/style/css'
import 'element-plus/es/components/input/style/css'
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
      emit('signedOut', t.auth.sessionExpired)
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
  <el-card class="settings-card panel-card" shadow="never">
    <div class="section-head">
      <h2>{{ t.password.title }}</h2>
    </div>
    <p class="section-desc">{{ t.password.description }}</p>
    <form class="form-stack" novalidate @submit.prevent="submit">
      <el-alert v-if="error" class="inline-alert" :title="error" type="error" :closable="false" show-icon />
      <div class="field">
        <label for="change-current-password">{{ t.password.current }}</label>
        <el-input
          id="change-current-password"
          v-model="currentPassword"
          name="current-password"
          type="password"
          show-password
          autocomplete="current-password"
          :placeholder="t.password.currentPlaceholder"
          :disabled="busy"
        />
      </div>
      <div class="field-grid">
        <div class="field">
          <label for="change-new-password">{{ t.password.new }}</label>
          <el-input
            id="change-new-password"
            v-model="newPassword"
            name="new-password"
            type="password"
            show-password
            autocomplete="new-password"
            :placeholder="t.password.newPlaceholder"
            :disabled="busy"
          />
        </div>
        <div class="field">
          <label for="change-confirm-password">{{ t.password.confirm }}</label>
          <el-input
            id="change-confirm-password"
            v-model="confirmPassword"
            name="confirm-password"
            type="password"
            show-password
            autocomplete="new-password"
            :placeholder="t.password.confirmPlaceholder"
            :disabled="busy"
          />
        </div>
      </div>
      <p class="field-hint">{{ t.password.hint }}</p>
      <div class="form-actions">
        <el-button type="primary" native-type="submit" :loading="busy">
          {{ busy ? t.password.submitting : t.password.submit }}
        </el-button>
      </div>
    </form>
  </el-card>
</template>
