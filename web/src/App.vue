<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { ElAlert, ElButton, ElCard } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import 'element-plus/es/components/card/style/css'
import { ensureAuthContext, getSession } from './api'
import { zhCN as t } from './locales/zh-CN'
import type { SessionOverview } from './types'
import LoginView from './views/LoginView.vue'
import PanelView from './views/PanelView.vue'

type Phase = 'loading' | 'login' | 'panel' | 'error'

const phase = ref<Phase>('loading')
const session = ref<SessionOverview | null>(null)
const flash = ref('')
const panelNotice = ref('')
const startupError = ref('')
let idleTimer: number | undefined

function errorText(caught: unknown): string {
  return caught instanceof Error && caught.message ? caught.message : t.common.loadFailed
}

function clearIdleTimer(): void {
  if (idleTimer !== undefined) {
    window.clearTimeout(idleTimer)
    idleTimer = undefined
  }
}

function scheduleIdleTimer(): void {
  clearIdleTimer()
  if (phase.value !== 'panel' || !session.value) return
  const seconds = Math.max(1, session.value.idle_timeout_seconds)
  idleTimer = window.setTimeout(() => {
    session.value = null
    panelNotice.value = ''
    flash.value = t.panel.sessionExpired
    phase.value = 'login'
    void prepareLogin()
  }, seconds * 1000)
}

async function prepareLogin(): Promise<void> {
  try {
    await ensureAuthContext()
    phase.value = 'login'
  } catch (caught) {
    startupError.value = errorText(caught)
    phase.value = 'error'
  }
}

async function bootstrap(): Promise<void> {
  phase.value = 'loading'
  try {
    const existing = await getSession()
    if (existing) {
      session.value = existing
      flash.value = ''
      panelNotice.value = ''
      phase.value = 'panel'
      scheduleIdleTimer()
    } else {
      await prepareLogin()
    }
  } catch (caught) {
    startupError.value = errorText(caught)
    phase.value = 'error'
  }
}

onMounted(() => {
  void bootstrap()
})

onBeforeUnmount(clearIdleTimer)

function onAuthenticated(next: SessionOverview, notice?: string): void {
  session.value = next
  flash.value = ''
  panelNotice.value = notice ?? ''
  phase.value = 'panel'
  scheduleIdleTimer()
}

function onSessionChanged(next: SessionOverview): void {
  session.value = next
  scheduleIdleTimer()
}

function onActivity(): void {
  if (phase.value === 'panel') scheduleIdleTimer()
}

async function onSignedOut(message: string): Promise<void> {
  clearIdleTimer()
  session.value = null
  panelNotice.value = ''
  flash.value = message
  await prepareLogin()
}
</script>

<template>
  <div class="page" :class="{ 'page-shell': phase === 'panel' && session !== null }">
    <template v-if="phase === 'panel' && session">
      <PanelView
        :session="session"
        :notice="panelNotice"
        @signed-out="onSignedOut"
        @session-changed="onSessionChanged"
        @activity="onActivity"
      />
    </template>

    <template v-else>
      <header class="topbar">
        <a class="brand" href="./" :aria-label="t.brand">
          <span class="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 32 32" role="presentation">
              <path d="M5 7l11 19L27 7h-5.7L16 18.3 10.7 7z" fill="currentColor" />
            </svg>
          </span>
          <span class="brand-name">{{ t.brand }}</span>
        </a>
        <span class="topbar-note">{{ t.eyebrow }}</span>
      </header>

      <main class="main">
        <div v-if="phase === 'loading'" class="center-state" role="status" aria-live="polite">
          <span class="loading-spinner" aria-hidden="true"></span>
          <p>{{ t.common.loading }}</p>
        </div>

        <el-card v-else-if="phase === 'error'" class="auth-card" shadow="never">
          <div class="auth-card-inner">
            <span class="eyebrow">{{ t.eyebrow }}</span>
            <h1>{{ t.common.loadFailed }}</h1>
            <el-alert :title="startupError" type="error" :closable="false" show-icon />
            <el-button type="primary" size="large" @click="bootstrap">{{ t.common.retry }}</el-button>
          </div>
        </el-card>

        <LoginView v-else-if="phase === 'login'" :flash="flash" @authenticated="onAuthenticated" />
      </main>

      <footer class="footer">{{ t.footer }}</footer>
    </template>
  </div>
</template>
