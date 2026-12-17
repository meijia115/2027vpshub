<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElButton } from 'element-plus'
import 'element-plus/es/components/button/style/css'
import { errorMessage, isUnauthorized, logout } from '../api'
import { zhCN as t } from '../locales/zh-CN'
import type { SessionOverview } from '../types'
import NavIcon from '../components/NavIcon.vue'
import OverviewView from './OverviewView.vue'
import SecurityView from './SecurityView.vue'

type Section = 'overview' | 'security'

interface NavItem {
  key: string
  target: Section | null
  label: string
}

const navItems: readonly NavItem[] = [
  { key: 'overview', target: 'overview', label: t.shell.nav.home },
  { key: 'shop', target: null, label: t.shell.nav.shop },
  { key: 'sites', target: null, label: t.shell.nav.sites },
  { key: 'proxy', target: null, label: t.shell.nav.proxy },
  { key: 'storage', target: null, label: t.shell.nav.storage },
  { key: 'keepalive', target: null, label: t.shell.nav.keepalive },
  { key: 'backups', target: null, label: t.shell.nav.backups },
  { key: 'security', target: 'security', label: t.shell.nav.settings },
]

const props = defineProps<{
  session: SessionOverview
  notice?: string
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
}>()

const active = ref<Section>('overview')
const localNotice = ref(props.notice ?? '')
const signOutError = ref('')
const signingOut = ref(false)

watch(
  () => props.notice,
  (value) => {
    localNotice.value = value ?? ''
  },
)

const avatarLetter = computed(() => {
  const trimmed = props.session.username.trim()
  if (!trimmed) return '管'
  return Array.from(trimmed)[0]?.toUpperCase() ?? '管'
})

function navigate(section: Section): void {
  if (active.value === section) return
  active.value = section
  emit('activity')
  window.scrollTo({ top: 0, left: 0, behavior: 'auto' })
}

function onNavClick(item: NavItem): void {
  if (item.target) navigate(item.target)
}

async function signOut(): Promise<void> {
  if (signingOut.value) return
  signingOut.value = true
  signOutError.value = ''
  try {
    await logout()
    emit('signedOut', t.auth.signOutDone)
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.auth.sessionExpired)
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
  <div class="shell">
    <aside class="sidebar">
      <button
        type="button"
        class="brand sidebar-brand"
        :aria-label="t.brand"
        @click="navigate('overview')"
      >
        <span class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 32 32" role="presentation">
            <path d="M5 7l11 19L27 7h-5.7L16 18.3 10.7 7z" fill="currentColor" />
          </svg>
        </span>
        <span class="brand-name">{{ t.brand }}</span>
      </button>

      <nav class="side-nav" :aria-label="t.shell.navLabel">
        <button
          v-for="item in navItems"
          :key="item.key"
          type="button"
          class="nav-item"
          :class="{ 'is-active': item.target === active, 'is-future': item.target === null }"
          :disabled="item.target === null"
          :aria-current="item.target === active ? 'page' : undefined"
          @click="onNavClick(item)"
        >
          <span class="nav-icon" aria-hidden="true">
            <NavIcon :name="item.key" />
          </span>
          <span class="nav-label">{{ item.label }}</span>
          <span v-if="item.target === null" class="nav-future">{{ t.shell.future }}</span>
        </button>
      </nav>

      <div class="sidebar-foot">
        <div class="account-chip">
          <span class="avatar" aria-hidden="true">{{ avatarLetter }}</span>
          <span class="account-name">{{ session.username }}</span>
        </div>
        <el-button class="btn-compact logout-button" size="small" :loading="signingOut" @click="signOut">
          {{ signingOut ? t.shell.loggingOut : t.shell.logout }}
        </el-button>
      </div>
    </aside>

    <div class="shell-main">
      <OverviewView
        v-if="active === 'overview'"
        :notice="localNotice"
        :signout-error="signOutError"
        @dismiss-notice="dismissNotice"
        @signed-out="handleSignedOut"
        @activity="emit('activity')"
      />
      <SecurityView
        v-else
        :session="session"
        :notice="localNotice"
        :signout-error="signOutError"
        @dismiss-notice="dismissNotice"
        @signed-out="handleSignedOut"
        @session-changed="handleSessionChanged"
        @activity="emit('activity')"
      />
    </div>
  </div>
</template>
