<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { ensureAuthContext, getSession } from './api'
import { zhCN as t } from './locales/zh-CN'
import type { CaptchaPublicInfo, SessionOverview } from './types'
import LoginView from './views/LoginView.vue'
import PanelView from './views/PanelView.vue'
import NavIcon from './components/NavIcon.vue'

type Phase = 'loading' | 'login' | 'panel' | 'error'

const phase = ref<Phase>('loading')
const session = ref<SessionOverview | null>(null)
const captchaInfo = ref<CaptchaPublicInfo | null>(null)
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
    const ctx = await ensureAuthContext()
    captchaInfo.value = ctx.captcha ?? null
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
  <div v-if="phase === 'loading'" class="shell-center" role="status" aria-live="polite">
    <div class="center-state">
      <span class="loading-spinner" aria-hidden="true" />
      <p>{{ t.common.loading }}</p>
    </div>
  </div>

  <div v-else-if="phase === 'error'" class="login-shell">
    <div class="login-container">
      <div class="login-brand">
        <div class="brand-logo" aria-hidden="true">
          <NavIcon name="brand" />
        </div>
        <span class="login-brand-name">{{ t.brand }}</span>
      </div>
      <section class="login-card">
        <div class="login-head">
          <h1>{{ t.common.loadFailed }}</h1>
        </div>
        <div class="alert-inline err" role="alert">{{ startupError }}</div>
        <button class="btn btn-primary btn-lg btn-block" type="button" @click="bootstrap">
          {{ t.common.retry }}
        </button>
      </section>
    </div>
  </div>

  <LoginView
    v-else-if="phase === 'login'"
    :flash="flash"
    :captcha="captchaInfo"
    @authenticated="onAuthenticated"
  />

  <PanelView
    v-else-if="phase === 'panel' && session"
    :session="session"
    :notice="panelNotice"
    @signed-out="onSignedOut"
    @session-changed="onSessionChanged"
    @activity="onActivity"
  />
</template>
