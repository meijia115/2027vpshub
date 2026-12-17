<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElAlert, ElButton } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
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
  hint: string
}

const navItems: readonly NavItem[] = [
  { key: 'overview', target: 'overview', label: t.nav.overview, hint: t.nav.overviewHint },
  { key: 'shop', target: null, label: t.nav.shop, hint: t.nav.shopHint },
  { key: 'sites', target: null, label: t.nav.sites, hint: t.nav.sitesHint },
  { key: 'proxy', target: null, label: t.nav.proxy, hint: t.nav.proxyHint },
  { key: 'storage', target: null, label: t.nav.storage, hint: t.nav.storageHint },
  { key: 'keepalive', target: null, label: t.nav.keepalive, hint: t.nav.keepaliveHint },
  { key: 'backups', target: null, label: t.nav.backups, hint: t.nav.backupsHint },
  { key: 'security', target: 'security', label: t.nav.settings, hint: t.nav.settingsHint },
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
  <div class="shell">
    <aside class="sidebar">
      <button
        type="button"
        class="brand sidebar-brand"
        :aria-label="`${t.brand} · ${t.nav.overview}`"
        @click="navigate('overview')"
      >
        <span class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 32 32" role="presentation">
            <path d="M5 7l11 19L27 7h-5.7L16 18.3 10.7 7z" fill="currentColor" />
          </svg>
        </span>
        <span class="sidebar-brand-text">
          <span class="brand-name">{{ t.brand }}</span>
          <span class="sidebar-brand-sub">{{ t.shell.brandSubtitle }}</span>
        </span>
      </button>

      <nav class="side-nav" :aria-label="t.shell.navLabel">
        <p class="nav-caption">{{ t.shell.navCaption }}</p>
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
          <span class="nav-copy">
            <span class="nav-label">{{ item.label }}</span>
            <span class="nav-hint">{{ item.hint }}</span>
          </span>
          <span v-if="item.target === null" class="nav-future">{{ t.shell.future }}</span>
        </button>
      </nav>

      <div class="sidebar-foot">
        <div class="sidebar-tip">
          <span class="sidebar-tip-mark" aria-hidden="true">i</span>
          <div>
            <strong>{{ t.shell.sidebarTipTitle }}</strong>
            <p>{{ t.shell.sidebarTipText }}</p>
          </div>
        </div>
        <p class="sidebar-version">{{ t.shell.sidebarVersion }}</p>
      </div>
    </aside>

    <div class="shell-main">
      <header class="shell-topbar">
        <div class="breadcrumb">
          <span>{{ t.shell.breadcrumbRoot }}</span>
          <span class="breadcrumb-sep" aria-hidden="true">/</span>
          <span class="breadcrumb-current">
            {{ active === 'overview' ? t.shell.breadcrumbHome : t.shell.breadcrumbSecurity }}
          </span>
        </div>
        <div class="account-area">
          <div class="account-chip">
            <span class="avatar" aria-hidden="true">{{ avatarLetter }}</span>
            <div class="account-text">
              <strong>{{ session.username }}</strong>
              <span>{{ t.shell.admin }}</span>
            </div>
          </div>
          <el-button class="logout-button" :loading="signingOut" @click="signOut">
            {{ signingOut ? t.panel.loggingOut : t.panel.logout }}
          </el-button>
        </div>
      </header>

      <main class="shell-content">
        <div v-if="localNotice" class="notice-bar" role="status">
          <span>{{ localNotice }}</span>
          <el-button text size="small" @click="dismissNotice">{{ t.panel.dismissNotice }}</el-button>
        </div>
        <el-alert
          v-if="signOutError"
          class="inline-alert shell-alert"
          :title="signOutError"
          type="error"
          :closable="false"
          show-icon
        />

        <OverviewView
          v-if="active === 'overview'"
          :session="session"
          @signed-out="handleSignedOut"
          @activity="emit('activity')"
        />
        <SecurityView
          v-else
          :session="session"
          @signed-out="handleSignedOut"
          @session-changed="handleSessionChanged"
          @activity="emit('activity')"
        />
      </main>

      <footer class="shell-footer">{{ t.footer }}</footer>
    </div>
  </div>
</template>
