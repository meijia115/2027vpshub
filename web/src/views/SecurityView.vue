<script setup lang="ts">
import { computed } from 'vue'
import { ElCard, ElTag } from 'element-plus'
import 'element-plus/es/components/card/style/css'
import 'element-plus/es/components/tag/style/css'
import { zhCN as t } from '../locales/zh-CN'
import type { SessionOverview } from '../types'
import ChangePassword from '../components/ChangePassword.vue'
import TotpSettings from '../components/TotpSettings.vue'

const props = defineProps<{
  session: SessionOverview
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
}>()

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

function handleSignedOut(message: string): void {
  emit('signedOut', message)
}

function handleSessionChanged(session: SessionOverview): void {
  emit('sessionChanged', session)
}
</script>

<template>
  <div class="dashboard security-view">
    <header class="page-heading">
      <div>
        <p class="eyebrow">{{ t.settings.eyebrow }}</p>
        <h1>{{ t.settings.title }}</h1>
        <p class="page-lead">{{ t.settings.lead }}</p>
      </div>
    </header>

    <nav class="settings-tabs" :aria-label="t.settings.tabsLabel">
      <span class="settings-tab is-active" aria-current="page">{{ t.settings.tabSecurity }}</span>
      <span class="settings-tab is-disabled" aria-disabled="true">
        {{ t.settings.tabAccount }}<em>{{ t.settings.future }}</em>
      </span>
      <span class="settings-tab is-disabled" aria-disabled="true">
        {{ t.settings.tabFirewall }}<em>{{ t.settings.future }}</em>
      </span>
      <span class="settings-tab is-disabled" aria-disabled="true">
        {{ t.settings.tabMail }}<em>{{ t.settings.future }}</em>
      </span>
    </nav>
    <p class="settings-note">{{ t.settings.onlySecurity }}</p>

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
