<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { errorMessage, isUnauthorized, logout } from '../api'
import { zhCN as t } from '../locales/zh-CN'
import type { SessionOverview } from '../types'
import NavIcon, { type NavIconName } from '../components/NavIcon.vue'
import HomeView, { type NavViewKey } from './HomeView.vue'
import SettingsView from './SettingsView.vue'
import PlaceholderView from './PlaceholderView.vue'

const props = defineProps<{
  session: SessionOverview
  notice?: string
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
}>()

interface NavItem {
  key: NavViewKey
  label: string
  icon: NavIconName
  pending?: boolean
}

const navItems: NavItem[] = [
  { key: 'home', label: t.nav.home, icon: 'home' },
  { key: 'store', label: t.nav.store, icon: 'store', pending: true },
  { key: 'sites', label: t.nav.sites, icon: 'sites', pending: true },
  { key: 'proxy', label: t.nav.proxy, icon: 'proxy', pending: true },
  { key: 'drive', label: t.nav.drive, icon: 'drive', pending: true },
  { key: 'keepalive', label: t.nav.keepalive, icon: 'keepalive', pending: true },
  { key: 'backup', label: t.nav.backup, icon: 'backup', pending: true },
  { key: 'settings', label: t.nav.settings, icon: 'settings' },
]

const activeView = ref<NavViewKey>('home')
const localNotice = ref(props.notice ?? '')
const signOutError = ref('')
const signingOut = ref(false)
const refreshingHome = ref(false)
const homeRef = ref<InstanceType<typeof HomeView> | null>(null)

const hostMeta = ref<{ ip: string; os: string; arch: string; uptimeSec: number }>({
  ip: '',
  os: '',
  arch: '',
  uptimeSec: 0,
})

watch(
  () => props.notice,
  (value) => {
    localNotice.value = value ?? ''
  },
)

const topbarTitle = computed(() => {
  switch (activeView.value) {
    case 'home':
      return t.nav.home
    case 'settings':
      return t.nav.settings
    default:
      return t.placeholders[activeView.value].title
  }
})

const uptimeText = computed(() => {
  const sec = hostMeta.value.uptimeSec
  if (!sec || sec <= 0) return '运行时长 --'
  const days = Math.floor(sec / 86400)
  const hours = Math.floor((sec % 86400) / 3600)
  const mins = Math.floor((sec % 3600) / 60)
  if (days > 0) return `已运行 ${days} 天 ${String(hours).padStart(2, '0')} 小时`
  if (hours > 0) return `已运行 ${hours} 小时 ${String(mins).padStart(2, '0')} 分钟`
  return `已运行 ${Math.max(1, mins)} 分钟`
})

function switchView(key: NavViewKey): void {
  activeView.value = key
  emit('activity')
}

async function refreshHome(): Promise<void> {
  if (activeView.value !== 'home') {
    activeView.value = 'home'
    return
  }
  if (refreshingHome.value) return
  refreshingHome.value = true
  try {
    await homeRef.value?.refresh()
  } finally {
    refreshingHome.value = false
    emit('activity')
  }
}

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
</script>

<template>
  <div class="app-frame">
    <!-- 左侧 8 个一级导航（192px） -->
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-left">
          <div class="brand-logo" aria-hidden="true">
            <NavIcon name="brand" />
          </div>
          <span class="brand-title">{{ t.brand }}</span>
        </div>
        <span class="brand-ver">v0.5</span>
      </div>

      <nav class="nav-list" aria-label="主导航">
        <button
          v-for="item in navItems"
          :key="item.key"
          class="nav-btn"
          :class="{ 'is-active': activeView === item.key }"
          type="button"
          @click="switchView(item.key)"
        >
          <NavIcon :name="item.icon" />
          <span class="nav-label">{{ item.label }}</span>
          <span v-if="item.pending" class="nav-tag">{{ t.nav.pendingTag }}</span>
        </button>
      </nav>

      <div class="sidebar-foot">
        <div class="user-chip">
          <span
            class="dot"
            :class="session.totp_enabled ? '' : session.totp_pending ? 'warn' : 'off'"
            :title="session.totp_enabled ? '2FA 已开启' : '2FA 未开启'"
          />
          <span class="mono">{{ session.username }}</span>
        </div>
        <button class="btn btn-sm" type="button" :disabled="signingOut" @click="signOut">
          {{ signingOut ? t.panel.loggingOut : t.panel.logout }}
        </button>
      </div>
    </aside>

    <!-- 右侧内容区（1008px） -->
    <div class="workspace">
      <header class="topbar">
        <div class="topbar-left">
          <span class="page-title">{{ topbarTitle }}</span>
          <span class="sep">|</span>
          <div class="host-meta">
            <span class="mono">{{ hostMeta.ip || '--' }}</span>
            <span>·</span>
            <span>{{ hostMeta.os ? `${hostMeta.os}${hostMeta.arch ? ` (${hostMeta.arch})` : ''}` : '--' }}</span>
            <span>·</span>
            <span>{{ uptimeText }}</span>
          </div>
        </div>
        <div class="topbar-actions">
          <button
            v-if="activeView === 'home'"
            class="btn btn-primary"
            type="button"
            :disabled="refreshingHome"
            @click="refreshHome"
          >
            {{ refreshingHome ? '刷新中…' : '刷新状态' }}
          </button>
          <button v-else class="btn" type="button" @click="switchView('home')">返回首页</button>
        </div>
      </header>

      <main class="main">
        <div v-if="localNotice" class="alert-inline ok" role="status">
          <span>{{ localNotice }}</span>
          <button class="btn btn-sm" type="button" @click="localNotice = ''; emit('activity')">
            {{ t.panel.dismissNotice }}
          </button>
        </div>
        <div v-if="signOutError" class="alert-inline err" role="alert">{{ signOutError }}</div>

        <HomeView
          v-if="activeView === 'home'"
          ref="homeRef"
          :session="session"
          @jump="switchView"
          @signed-out="emit('signedOut', $event)"
          @activity="emit('activity')"
          @host-meta="hostMeta = $event"
        />

        <SettingsView
          v-else-if="activeView === 'settings'"
          :session="session"
          @signed-out="emit('signedOut', $event)"
          @session-changed="emit('sessionChanged', $event)"
          @activity="emit('activity')"
        />

        <PlaceholderView v-else :view="activeView" @back-home="switchView('home')" />
      </main>
    </div>
  </div>
</template>
