<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElAlert, ElButton } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import { errorMessage, getOverview, isUnauthorized } from '../api'
import {
  architectureLabel,
  barWidth,
  formatBytes,
  formatClock,
  formatLoads,
  formatPercent,
  formatRate,
  formatUptime,
} from '../format'
import { zhCN as t } from '../locales/zh-CN'
import type { DiskOverview, MetricState, OverviewSnapshot, SwapOverview } from '../types'

defineProps<{
  notice?: string
  signoutError?: string
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  activity: []
  dismissNotice: []
}>()

const ERROR_RETRY_SECONDS = 10

const snapshot = ref<OverviewSnapshot | null>(null)
const initialLoading = ref(true)
const refreshing = ref(false)
const error = ref('')
const refreshSeconds = ref(5)
let pollTimer: number | undefined
let requestInFlight = false
let disposed = false

function clearPollTimer(): void {
  if (pollTimer !== undefined) {
    window.clearTimeout(pollTimer)
    pollTimer = undefined
  }
}

function normalizeInterval(seconds: number): number {
  if (!Number.isFinite(seconds)) return 5
  return Math.min(30, Math.max(3, Math.round(seconds)))
}

function scheduleNext(seconds: number): void {
  clearPollTimer()
  if (disposed || document.hidden) return
  pollTimer = window.setTimeout(() => {
    pollTimer = undefined
    void loadOverview(false)
  }, normalizeInterval(seconds) * 1000)
}

async function loadOverview(manual: boolean): Promise<void> {
  if (disposed || requestInFlight) return
  requestInFlight = true
  clearPollTimer()
  if (manual) emit('activity')
  if (snapshot.value === null) {
    initialLoading.value = true
  } else {
    refreshing.value = true
  }
  try {
    const next = await getOverview()
    if (disposed) return
    snapshot.value = next
    refreshSeconds.value = normalizeInterval(next.refresh_after_seconds)
    error.value = ''
    scheduleNext(refreshSeconds.value)
  } catch (caught) {
    if (disposed) return
    if (isUnauthorized(caught)) {
      clearPollTimer()
      emit('signedOut', t.auth.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
    scheduleNext(ERROR_RETRY_SECONDS)
  } finally {
    requestInFlight = false
    initialLoading.value = false
    refreshing.value = false
  }
}

function manualRefresh(): void {
  void loadOverview(true)
}

function handleVisibilityChange(): void {
  if (document.hidden) {
    clearPollTimer()
    return
  }
  if (!disposed && !requestInFlight) {
    clearPollTimer()
    void loadOverview(false)
  }
}

onMounted(() => {
  document.addEventListener('visibilitychange', handleVisibilityChange)
  void loadOverview(false)
})

onBeforeUnmount(() => {
  disposed = true
  clearPollTimer()
  document.removeEventListener('visibilitychange', handleVisibilityChange)
})

const refreshSummary = computed(() => {
  if (snapshot.value === null) return initialLoading.value ? t.overview.loading : '—'
  if (refreshing.value) return t.overview.updating
  return `${t.overview.updated} ${formatClock(snapshot.value.generated_at)}`
})

const disks = computed<DiskOverview[]>(() => snapshot.value?.disks ?? [])

const visibleDisks = computed<DiskOverview[]>(() => {
  if (disks.value.length > 0) return disks.value
  return [{ mount: '/', state: 'unavailable', total_bytes: 0, used_bytes: 0, available_bytes: 0, percent: null }]
})

function diskRank(state: MetricState): number {
  switch (state) {
    case 'ok':
      return 1
    case 'sampling':
      return 2
    case 'unavailable':
      return 3
    case 'warning':
      return 4
    case 'danger':
      return 5
    default:
      return 3
  }
}

const diskSummaryState = computed<MetricState>(() => {
  let worst: MetricState = 'ok'
  for (const disk of visibleDisks.value) {
    if (diskRank(disk.state) > diskRank(worst)) worst = disk.state
  }
  return worst
})

const hasUnavailable = computed(() => {
  const value = snapshot.value
  if (!value) return false
  return (
    value.cpu.state === 'unavailable' ||
    value.memory.state === 'unavailable' ||
    value.memory.swap.state === 'unavailable' ||
    value.system.state === 'unavailable' ||
    value.network.state === 'unavailable' ||
    value.disks.length === 0 ||
    value.disks.some((disk) => disk.state === 'unavailable')
  )
})

function stateClass(state: MetricState): string {
  switch (state) {
    case 'ok':
      return 'state-ok'
    case 'warning':
      return 'state-warning'
    case 'danger':
      return 'state-danger'
    default:
      return 'state-muted'
  }
}

function stateLabel(state: MetricState): string {
  switch (state) {
    case 'ok':
      return t.overview.states.ok
    case 'warning':
      return t.overview.states.warning
    case 'danger':
      return t.overview.states.danger
    case 'sampling':
      return t.overview.states.sampling
    default:
      return t.overview.states.unavailable
  }
}

function showStateBadge(state: MetricState): boolean {
  return state === 'ok' || state === 'warning' || state === 'danger'
}

function placeholder(state: MetricState): string {
  return state === 'sampling' ? t.overview.sampling : t.overview.unavailable
}

const memoryAdvice = computed(() => {
  const memory = snapshot.value?.memory
  if (!memory || memory.state === 'unavailable') return ''
  if (memory.high_usage && memory.swap.state === 'missing') return t.overview.memory.both
  if (memory.high_usage) return t.overview.memory.high
  if (memory.swap.state === 'missing') return t.overview.memory.missing
  if (memory.swap.state === 'unavailable') return t.overview.memory.swapUnknown
  return ''
})

function swapValue(swap: SwapOverview): string {
  if (swap.state === 'missing') return t.overview.memory.swapMissing
  if (swap.state === 'unavailable') return t.overview.memory.swapUnavailable
  return t.overview.memory.swapValue(formatPercent(swap.percent), formatBytes(swap.used_bytes), formatBytes(swap.total_bytes))
}

const memoryUsedText = computed(() => {
  const memory = snapshot.value?.memory
  if (!memory || memory.state === 'unavailable' || memory.total_bytes === 0) return '—'
  return `${formatBytes(memory.used_bytes)} / ${formatBytes(memory.total_bytes)}`
})

const memoryAvailableText = computed(() => {
  const memory = snapshot.value?.memory
  if (!memory || memory.state === 'unavailable' || memory.total_bytes === 0) return '—'
  return formatBytes(memory.available_bytes)
})

function diskCaption(mount: string): string {
  return mount === '/' ? t.overview.disk.root : t.overview.disk.other(mount || '—')
}

const networkSampledAt = computed(() => {
  const sampledAt = snapshot.value?.network.sampled_at ?? null
  return sampledAt ? formatClock(sampledAt) : '—'
})

const publicIPText = computed(() => {
  const publicIP = snapshot.value?.public_ip
  if (!publicIP) return '—'
  if (publicIP.state === 'ok' && publicIP.address) return publicIP.address
  if (publicIP.state === 'disabled') return t.overview.network.notProbed
  return t.overview.unavailable
})

const publicIPTitle = computed(() => {
  return snapshot.value?.public_ip.state === 'disabled' ? t.overview.network.notProbedHint : undefined
})
</script>

<template>
  <div class="view-frame">
    <header class="shell-topbar">
      <div class="topbar-left">
        <span class="topbar-title">{{ t.shell.homeCrumb }}</span>
        <span class="readonly-badge">{{ t.shell.readonly }}</span>
      </div>
      <div class="topbar-actions">
        <span v-if="snapshot" class="topbar-auto">{{ t.overview.autoRefresh(refreshSeconds) }}</span>
        <span class="topbar-updated" role="status" aria-live="polite">{{ refreshSummary }}</span>
        <el-button class="btn-compact" size="small" :loading="refreshing" :disabled="initialLoading" @click="manualRefresh">
          {{ t.overview.refresh }}
        </el-button>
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

      <div class="overview-view">
        <header class="page-heading">
          <h1>{{ t.overview.title }}</h1>
        </header>

        <section v-if="initialLoading && !snapshot" class="overview-loading" role="status" aria-live="polite">
      <p class="loading-line">
        <span class="loading-spinner" aria-hidden="true"></span>
        <span>{{ t.overview.loadingStatus }}</span>
      </p>
      <div class="skeleton-grid" aria-hidden="true">
        <div v-for="index in 4" :key="index" class="skeleton-card">
          <span class="skeleton-line is-short"></span>
          <span class="skeleton-line is-value"></span>
          <span class="skeleton-line is-short"></span>
          <span class="skeleton-line is-medium"></span>
        </div>
      </div>
        </section>

        <section v-else-if="!snapshot" class="state-panel" role="alert">
          <h2>{{ t.overview.errorTitle }}</h2>
          <p>{{ error || t.overview.loadingFailed }}</p>
          <el-button type="primary" size="small" :loading="initialLoading" @click="manualRefresh">
            {{ t.overview.retry }}
          </el-button>
        </section>

        <template v-else>
      <el-alert
        v-if="hasUnavailable"
        class="compact-alert"
        :title="t.overview.partialUnavailable"
        type="warning"
        :closable="false"
        show-icon
      />
      <el-alert
        v-if="error"
        class="compact-alert"
        :title="t.overview.staleTitle"
        :description="error"
        type="warning"
        :closable="false"
        show-icon
      />

      <section class="overview-grid" :aria-label="t.overview.title">
        <article class="metric-card">
          <header class="metric-head">
            <h2>{{ t.overview.cpu.title }}</h2>
            <span v-if="showStateBadge(snapshot.cpu.state)" class="metric-state" :class="stateClass(snapshot.cpu.state)">
              {{ stateLabel(snapshot.cpu.state) }}
            </span>
          </header>
          <div v-if="snapshot.cpu.percent !== null" class="metric-primary">
            <strong class="metric-value">{{ formatPercent(snapshot.cpu.percent) }}</strong>
            <span class="metric-caption">{{ t.overview.cpu.usage }}</span>
          </div>
          <div v-else class="metric-primary">
            <strong class="metric-value is-placeholder">{{ placeholder(snapshot.cpu.state) }}</strong>
          </div>
          <div
            v-if="snapshot.cpu.percent !== null"
            class="meter"
            role="progressbar"
            :aria-label="t.overview.cpu.title"
            aria-valuemin="0"
            aria-valuemax="100"
            :aria-valuenow="snapshot.cpu.percent ?? 0"
          >
            <span class="meter-fill" :class="stateClass(snapshot.cpu.state)" :style="{ width: barWidth(snapshot.cpu.percent) }"></span>
          </div>
          <p v-if="snapshot.cpu.state === 'warning'" class="metric-warning">{{ t.overview.cpu.busy }}</p>
          <dl class="metric-details">
            <div>
              <dt>{{ t.overview.cpu.cores }}</dt>
              <dd>{{ snapshot.cpu.cores > 0 ? snapshot.cpu.cores : '—' }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.cpu.loads }}</dt>
              <dd>{{ formatLoads(snapshot.cpu.load_1, snapshot.cpu.load_5, snapshot.cpu.load_15) }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.cpu.uptime }}</dt>
              <dd>{{ formatUptime(snapshot.system.uptime_seconds) }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.cpu.architecture }}</dt>
              <dd>{{ architectureLabel(snapshot.system.architecture) }}</dd>
            </div>
          </dl>
        </article>

        <article class="metric-card">
          <header class="metric-head">
            <h2>{{ t.overview.memory.title }}</h2>
            <span v-if="showStateBadge(snapshot.memory.state)" class="metric-state" :class="stateClass(snapshot.memory.state)">
              {{ stateLabel(snapshot.memory.state) }}
            </span>
          </header>
          <div v-if="snapshot.memory.percent !== null" class="metric-primary">
            <strong class="metric-value">{{ formatPercent(snapshot.memory.percent) }}</strong>
            <span class="metric-caption">{{ t.overview.memory.usage }}</span>
          </div>
          <div v-else class="metric-primary">
            <strong class="metric-value is-placeholder">{{ placeholder(snapshot.memory.state) }}</strong>
          </div>
          <div
            v-if="snapshot.memory.percent !== null"
            class="meter"
            role="progressbar"
            :aria-label="t.overview.memory.title"
            aria-valuemin="0"
            aria-valuemax="100"
            :aria-valuenow="snapshot.memory.percent ?? 0"
          >
            <span class="meter-fill" :class="stateClass(snapshot.memory.state)" :style="{ width: barWidth(snapshot.memory.percent) }"></span>
          </div>
          <p v-if="memoryAdvice" class="metric-warning">{{ memoryAdvice }}</p>
          <dl class="metric-details">
            <div>
              <dt>{{ t.overview.memory.used }}</dt>
              <dd>{{ memoryUsedText }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.memory.available }}</dt>
              <dd>{{ memoryAvailableText }}</dd>
            </div>
            <div class="detail-wide">
              <dt>{{ t.overview.memory.swap }}</dt>
              <dd>{{ swapValue(snapshot.memory.swap) }}</dd>
            </div>
          </dl>
        </article>

        <article class="metric-card">
          <header class="metric-head">
            <h2>{{ t.overview.disk.title }}</h2>
            <span v-if="showStateBadge(diskSummaryState)" class="metric-state" :class="stateClass(diskSummaryState)">
              {{ stateLabel(diskSummaryState) }}
            </span>
          </header>
          <div v-for="(disk, index) in visibleDisks" :key="disk.mount || index" class="disk-entry">
            <div class="metric-primary">
              <strong v-if="disk.percent !== null" class="metric-value">{{ formatPercent(disk.percent) }}</strong>
              <strong v-else class="metric-value is-placeholder">{{ placeholder(disk.state) }}</strong>
              <span class="metric-caption">{{ diskCaption(disk.mount) }}</span>
            </div>
            <div
              v-if="disk.percent !== null"
              class="meter"
              role="progressbar"
              :aria-label="diskCaption(disk.mount)"
              aria-valuemin="0"
              aria-valuemax="100"
              :aria-valuenow="disk.percent ?? 0"
            >
              <span class="meter-fill" :class="stateClass(disk.state)" :style="{ width: barWidth(disk.percent) }"></span>
            </div>
            <p v-if="disk.state === 'danger'" class="metric-warning is-danger">{{ t.overview.disk.danger }}</p>
            <p v-else-if="disk.state === 'warning'" class="metric-warning">{{ t.overview.disk.warning }}</p>
            <dl class="metric-details">
              <div>
                <dt>{{ t.overview.disk.used }}</dt>
                <dd>{{ disk.percent !== null ? `${formatBytes(disk.used_bytes)} / ${formatBytes(disk.total_bytes)}` : '—' }}</dd>
              </div>
              <div>
                <dt>{{ t.overview.disk.available }}</dt>
                <dd>{{ disk.percent !== null ? formatBytes(disk.available_bytes) : '—' }}</dd>
              </div>
            </dl>
          </div>
        </article>

        <article class="metric-card">
          <header class="metric-head">
            <h2>{{ t.overview.network.title }}</h2>
            <span v-if="showStateBadge(snapshot.network.state)" class="metric-state" :class="stateClass(snapshot.network.state)">
              {{ stateLabel(snapshot.network.state) }}
            </span>
          </header>
          <div class="rate-grid">
            <div class="rate-item">
              <span class="rate-label">{{ t.overview.network.download }}</span>
              <strong class="rate-value" :class="{ 'is-placeholder': snapshot.network.state !== 'ok' }">
                {{ snapshot.network.state === 'ok' ? formatRate(snapshot.network.rx_bytes_per_second) : placeholder(snapshot.network.state) }}
              </strong>
            </div>
            <div class="rate-item">
              <span class="rate-label">{{ t.overview.network.upload }}</span>
              <strong class="rate-value" :class="{ 'is-placeholder': snapshot.network.state !== 'ok' }">
                {{ snapshot.network.state === 'ok' ? formatRate(snapshot.network.tx_bytes_per_second) : placeholder(snapshot.network.state) }}
              </strong>
            </div>
          </div>
          <dl class="metric-details">
            <div>
              <dt>{{ t.overview.network.sampledAt }}</dt>
              <dd>{{ networkSampledAt }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.network.publicIP }}</dt>
              <dd :title="publicIPTitle">{{ publicIPText }}</dd>
            </div>
          </dl>
        </article>
      </section>
        </template>
      </div>
    </main>
  </div>
</template>
