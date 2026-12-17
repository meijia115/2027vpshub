<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElAlert, ElButton, ElCard, ElTag } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import 'element-plus/es/components/card/style/css'
import 'element-plus/es/components/tag/style/css'
import { errorMessage, isUnauthorized, logout } from '../api'
import { zhCN as t } from '../locales/zh-CN'
import type { SessionOverview } from '../types'
import ChangePassword from '../components/ChangePassword.vue'
import TotpSettings from '../components/TotpSettings.vue'

const props = defineProps<{
  session: SessionOverview
  notice?: string
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
}>()

const localNotice = ref(props.notice ?? '')
const signOutError = ref('')
const signingOut = ref(false)

watch(
  () => props.notice,
  (value) => {
    localNotice.value = value ?? ''
  },
)

function formatDuration(seconds: number): string {
  if (seconds > 0 && seconds % 3600 === 0) {
    return t.panel.hours(seconds / 3600)
  }
  return t.panel.minutes(Math.max(1, Math.round(seconds / 60)))
}

const idleText = computed(() => formatDuration(props.session.idle_timeout_seconds))
const absoluteText = computed(() => formatDuration(props.session.absolute_timeout_seconds))
const lockoutText = computed(() =>
  t.panel.lockoutValue(props.session.lockout_threshold, Math.max(1, Math.round(props.session.lockout_duration_seconds / 60))),
)
const twoFactorText = computed(() => {
  if (props.session.totp_enabled) return t.panel.enabled
  if (props.session.totp_pending) return t.panel.pending
  return t.panel.disabled
})

async function signOut(): Promise<void> {
  if (signingOut.value) return
  signingOut.value = true
  signOutError.value = ''
  try {
    await logout()
    emit('signedOut', t.panel.signOutDone)
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
    } else {
      signOutError.value = errorMessage(caught)
    }
  } finally {
    signingOut.value = false
    emit('activity')
  }
}

function dismissNotice(): void {
  localNotice.value = ''
  emit('activity')
}

function handleSignedOut(message: string): void {
  emit('signedOut', message)
}

function handleSessionChanged(session: SessionOverview): void {
  localNotice.value = ''
  emit('sessionChanged', session)
}
</script>

<template>
  <div class="dashboard">
    <header class="panel-header">
      <div>
        <p class="eyebrow">{{ t.eyebrow }}</p>
        <h1>{{ t.panel.welcome(session.username) }}</h1>
        <p class="panel-lead">{{ t.panel.subtitle }}</p>
      </div>
      <el-button size="large" :loading="signingOut" @click="signOut">
        {{ signingOut ? t.panel.loggingOut : t.panel.logout }}
      </el-button>
    </header>

    <div v-if="localNotice" class="notice-bar" role="status">
      <span>{{ localNotice }}</span>
      <el-button text size="small" @click="dismissNotice">{{ t.panel.dismissNotice }}</el-button>
    </div>
    <el-alert v-if="signOutError" class="inline-alert" :title="signOutError" type="error" :closable="false" show-icon />

    <el-card class="overview-card" shadow="never">
      <div class="heading-row">
        <div>
          <p class="eyebrow">{{ t.panel.securityEyebrow }}</p>
          <h2>{{ t.panel.securityHeading }}</h2>
        </div>
        <el-tag :type="session.totp_enabled ? 'success' : 'info'" effect="light" round size="large">
          {{ t.panel.twoFactorLabel }} · {{ twoFactorText }}
        </el-tag>
      </div>
      <p class="section-description">{{ t.panel.securityText }}</p>
      <dl class="status-grid">
        <div class="status-item">
          <dt>{{ t.panel.twoFactorLabel }}</dt>
          <dd>
            {{ twoFactorText }}
            <span v-if="session.totp_enabled" class="status-sub">
              {{ t.totp.remaining(session.recovery_codes_remaining) }}
            </span>
          </dd>
        </div>
        <div class="status-item">
          <dt>{{ t.panel.idleLabel }}</dt>
          <dd>{{ idleText }}</dd>
        </div>
        <div class="status-item">
          <dt>{{ t.panel.absoluteLabel }}</dt>
          <dd>{{ absoluteText }}</dd>
        </div>
        <div class="status-item">
          <dt>{{ t.panel.lockoutLabel }}</dt>
          <dd>{{ lockoutText }}</dd>
        </div>
      </dl>
    </el-card>

    <ChangePassword @signed-out="handleSignedOut" @activity="emit('activity')" />

    <TotpSettings
      :session="session"
      @signed-out="handleSignedOut"
      @session-changed="handleSessionChanged"
      @activity="emit('activity')"
    />
  </div>
</template>
