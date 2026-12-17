<script setup lang="ts">
import { computed } from 'vue'
import { ElAlert, ElButton } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import { zhCN as t } from '../locales/zh-CN'
import type { SessionOverview } from '../types'
import ChangePassword from '../components/ChangePassword.vue'
import TotpSettings from '../components/TotpSettings.vue'

const props = defineProps<{
  session: SessionOverview
  notice?: string
  signoutError?: string
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
  dismissNotice: []
}>()

function formatDuration(seconds: number): string {
  if (seconds > 0 && seconds % 3600 === 0) {
    return t.security.hours(seconds / 3600)
  }
  return t.security.minutes(Math.max(1, Math.round(seconds / 60)))
}

const idleText = computed(() => formatDuration(props.session.idle_timeout_seconds))
const absoluteText = computed(() => formatDuration(props.session.absolute_timeout_seconds))
const lockoutText = computed(() =>
  t.security.lockoutValue(props.session.lockout_threshold, Math.max(1, Math.round(props.session.lockout_duration_seconds / 60))),
)
const twoFactorText = computed(() => {
  if (props.session.totp_enabled) return t.security.enabled
  if (props.session.totp_pending) return t.security.pending
  return t.security.disabled
})

function handleSignedOut(message: string): void {
  emit('signedOut', message)
}

function handleSessionChanged(session: SessionOverview): void {
  emit('sessionChanged', session)
}
</script>

<template>
  <div class="view-frame">
    <header class="shell-topbar">
      <div class="topbar-left">
        <span class="topbar-title">{{ t.shell.settingsCrumb }}</span>
      </div>
    </header>

    <main class="shell-content">
      <div v-if="notice" class="notice-bar" role="status">
        <span>{{ notice }}</span>
        <el-button text size="small" class="notice-dismiss" @click="emit('dismissNotice')">{{ t.common.close }}</el-button>
      </div>
      <el-alert
        v-if="signoutError"
        class="inline-alert shell-alert"
        :title="signoutError"
        type="error"
        :closable="false"
        show-icon
      />

      <div class="security-view">
        <header class="page-heading">
          <h1>{{ t.security.title }}</h1>
        </header>

        <nav class="settings-tabs" :aria-label="t.security.tabsLabel">
      <span class="settings-tab is-active" aria-current="page">{{ t.security.tabSecurity }}</span>
      <span class="settings-tab is-disabled" aria-disabled="true">
        {{ t.security.tabAccount }}<em>{{ t.security.future }}</em>
      </span>
      <span class="settings-tab is-disabled" aria-disabled="true">
        {{ t.security.tabFirewall }}<em>{{ t.security.future }}</em>
      </span>
      <span class="settings-tab is-disabled" aria-disabled="true">
        {{ t.security.tabMail }}<em>{{ t.security.future }}</em>
      </span>
        </nav>

        <section class="panel-card security-summary">
      <div class="section-head">
        <h2>{{ t.security.overviewTitle }}</h2>
        <span class="status-tag" :class="session.totp_enabled ? 'is-ok' : 'is-muted'">
          {{ t.security.totp }} · {{ twoFactorText }}
        </span>
      </div>
      <dl class="status-grid">
        <div class="status-item">
          <dt>{{ t.security.totp }}</dt>
          <dd>
            {{ twoFactorText }}
            <span v-if="session.totp_enabled" class="status-sub">{{ t.totp.remaining(session.recovery_codes_remaining) }}</span>
          </dd>
        </div>
        <div class="status-item">
          <dt>{{ t.security.idle }}</dt>
          <dd>{{ idleText }}</dd>
        </div>
        <div class="status-item">
          <dt>{{ t.security.absolute }}</dt>
          <dd>{{ absoluteText }}</dd>
        </div>
        <div class="status-item">
          <dt>{{ t.security.lockout }}</dt>
          <dd>{{ lockoutText }}</dd>
        </div>
      </dl>
        </section>

        <ChangePassword @signed-out="handleSignedOut" @activity="emit('activity')" />

        <TotpSettings
          :session="session"
          @signed-out="handleSignedOut"
          @session-changed="handleSessionChanged"
          @activity="emit('activity')"
        />
      </div>
    </main>
  </div>
</template>
