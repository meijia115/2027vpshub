<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElAlert, ElButton, ElCard } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import 'element-plus/es/components/card/style/css'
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
import type {
  DiskOverview,
  MetricState,
  OverviewSnapshot,
  SessionOverview,
  SwapOverview,
} from '../types'

const props = defineProps<{
  session: SessionOverview
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  activity: []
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
      emit('signedOut', t.panel.sessionExpired)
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
  if (refreshing.value) return t.overview.refreshing
  if (snapshot.value) return `${t.overview.updatedAt} ${formatClock(snapshot.value.generated_at)}`
  return t.overview.autoRefresh(refreshSeconds.value)
})

const disks = computed<DiskOverview[]>(() => snapshot.value?.disks ?? [])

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
  if (disks.value.length === 0) return 'unavailable'
  let worst: MetricState = 'ok'
  for (const disk of disks.value) {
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

function toneClass(state: MetricState): string {
  switch (state) {
    case 'ok':
      return 'tone-ok'
    case 'warning':
      return 'tone-warning'
    case 'danger':
      return 'tone-danger'
    case 'sampling':
      return 'tone-sampling'
    default:
      return 'tone-unavailable'
  }
}

function stateLabel(state: MetricState, kind: 'resource' | 'disk' = 'resource'): string {
  switch (state) {
    case 'ok':
      return t.overview.healthy
    case 'warning':
      return kind === 'disk' ? t.overview.lowSpace : t.overview.attention
    case 'danger':
      return t.overview.noSpace
    case 'sampling':
      return t.overview.sampling
    case 'unavailable':
      return t.overview.unavailableTag
    default:
      return t.overview.unavailableTag
  }
}

const memoryAdvice = computed(() => {
  const memory = snapshot.value?.memory
  if (!memory || memory.state === 'unavailable') return ''
  if (memory.high_usage) {
    return memory.swap.state === 'missing' ? t.overview.memoryHighAndMissing : t.overview.memoryHighOnly
  }
  if (memory.swap.state === 'missing') return t.overview.memorySwapMissing
  if (memory.swap.state === 'unavailable') return t.overview.memorySwapUnavailable
  return ''
})

function swapValue(swap: SwapOverview): string {
  if (swap.state === 'missing') return t.overview.swapMissing
  if (swap.state === 'unavailable') return t.overview.swapUnavailable
  return t.overview.swapHealthy(formatPercent(swap.percent), formatBytes(swap.used_bytes), formatBytes(swap.total_bytes))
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

function diskTitle(mount: string): string {
  return mount === '/' ? t.overview.systemDisk : t.overview.dataDisk(mount || '—')
}

function cpuPlaceholder(state: MetricState): string {
  return state === 'sampling' ? t.overview.waitingFirstSample : t.overview.unavailable
}

const networkPlaceholder = computed(() => {
  const network = snapshot.value?.network
  if (!network || network.state === 'unavailable') return t.overview.unavailable
  if (network.state === 'sampling') return t.overview.waitingFirstSample
  return '—'
})

const networkNote = computed(() => {
  const network = snapshot.value?.network
  if (!network) return ''
  if (network.state === 'unavailable') return t.overview.networkUnavailable
  if (network.state === 'sampling') return t.overview.networkSampling
  return t.overview.networkHint(refreshSeconds.value)
})

const networkSampledAt = computed(() => {
  const sampledAt = snapshot.value?.network.sampled_at ?? null
  return sampledAt ? formatClock(sampledAt) : t.overview.sampleNotYet
})

const publicIPText = computed(() => {
  const publicIP = snapshot.value?.public_ip
  if (!publicIP) return '—'
  if (publicIP.state === 'ok' && publicIP.address) return publicIP.address
  if (publicIP.state === 'unavailable') return t.overview.publicIPUnavailable
  return t.overview.publicIPUnknown
})

const greeting = computed(() => t.overview.eyebrow(props.session.username))
</script>

<template>
  <div class="overview-view">
    <header class="page-heading overview-heading">
      <div>
        <p class="eyebrow">{{ greeting }}</p>
        <h1>{{ t.overview.title }}</h1>
        <p class="page-lead">{{ t.overview.lead }}</p>
      </div>
      <div class="refresh-control">
        <span class="refresh-summary" role="status" aria-live="polite">{{ refreshSummary }}</span>
        <el-button size="large" :loading="refreshing" :disabled="initialLoading" @click="manualRefresh">
          {{ t.overview.refresh }}
        </el-button>
        <span class="refresh-note">{{ t.overview.autoRefresh(refreshSeconds) }} · {{ t.overview.autoRefreshPaused }}</span>
      </div>
    </header>

    <section v-if="initialLoading && !snapshot" class="overview-loading" role="status" aria-live="polite">
      <div class="loading-inline">
        <span class="loading-spinner" aria-hidden="true"></span>
        <div>
          <h2>{{ t.overview.loadingTitle }}</h2>
          <p>{{ t.overview.loadingText }}</p>
        </div>
      </div>
      <div class="skeleton-grid" aria-hidden="true">
        <div v-for="index in 4" :key="index" class="skeleton-card">
          <span class="skeleton-line is-short"></span>
          <span class="skeleton-line is-value"></span>
          <span class="skeleton-line"></span>
          <span class="skeleton-line is-medium"></span>
        </div>
      </div>
    </section>

    <el-card v-else-if="!snapshot" class="overview-state-card" shadow="never">
      <div class="overview-state-inner">
        <span class="state-glyph is-error" aria-hidden="true">!</span>
        <h2>{{ t.overview.errorTitle }}</h2>
        <el-alert :title="error || t.common.genericError" type="error" :closable="false" show-icon />
        <p class="overview-state-hint">{{ t.overview.lead }}</p>
        <el-button type="primary" size="large" :loading="initialLoading" @click="manualRefresh">
          {{ t.overview.retry }}
        </el-button>
      </div>
    </el-card>

    <template v-else>
      <el-alert
        v-if="hasUnavailable"
        class="overview-alert"
        :title="t.overview.partialTitle"
        :description="t.overview.partialText"
        type="warning"
        :closable="false"
        show-icon
      />
      <el-alert
        v-if="error"
        class="overview-alert"
        :title="t.overview.staleTitle"
        :description="t.overview.staleText(error)"
        type="warning"
        :closable="false"
        show-icon
      />

      <section class="overview-grid" :aria-label="t.overview.title">
        <article class="metric-card" :class="toneClass(snapshot.cpu.state)">
          <header class="metric-head">
            <div>
              <h2>{{ t.overview.cpuTitle }}</h2>
              <p>{{ t.overview.cpuSubtitle }}</p>
            </div>
            <span class="state-pill">{{ stateLabel(snapshot.cpu.state) }}</span>
          </header>
          <div v-if="snapshot.cpu.percent !== null" class="metric-primary">
            <strong class="metric-value">{{ formatPercent(snapshot.cpu.percent) }}</strong>
            <span class="metric-caption">{{ t.overview.cpuUsage }}</span>
          </div>
          <div v-else class="metric-primary is-placeholder">
            <strong class="metric-value is-text">{{ cpuPlaceholder(snapshot.cpu.state) }}</strong>
          </div>
          <div
            v-if="snapshot.cpu.percent !== null"
            class="meter"
            role="progressbar"
            :aria-label="t.overview.cpuTitle"
            aria-valuemin="0"
            aria-valuemax="100"
            :aria-valuenow="snapshot.cpu.percent"
          >
            <span class="meter-fill" :style="{ width: barWidth(snapshot.cpu.percent) }"></span>
          </div>
          <p v-if="snapshot.cpu.state === 'warning'" class="metric-advice">{{ t.overview.cpuBusy }}</p>
          <dl class="metric-details">
            <div>
              <dt>{{ t.overview.cores }}</dt>
              <dd>{{ snapshot.cpu.cores > 0 ? t.overview.coresValue(snapshot.cpu.cores) : '—' }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.loads }}</dt>
              <dd>{{ formatLoads(snapshot.cpu.load_1, snapshot.cpu.load_5, snapshot.cpu.load_15) }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.uptime }}</dt>
              <dd>{{ formatUptime(snapshot.system.uptime_seconds) }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.architecture }}</dt>
              <dd>{{ architectureLabel(snapshot.system.architecture) }}</dd>
            </div>
          </dl>
        </article>

        <article class="metric-card" :class="toneClass(snapshot.memory.state)">
          <header class="metric-head">
            <div>
              <h2>{{ t.overview.memoryTitle }}</h2>
              <p>{{ t.overview.memorySubtitle }}</p>
            </div>
            <span class="state-pill">{{ stateLabel(snapshot.memory.state) }}</span>
          </header>
          <div v-if="snapshot.memory.percent !== null" class="metric-primary">
            <strong class="metric-value">{{ formatPercent(snapshot.memory.percent) }}</strong>
            <span class="metric-caption">{{ t.overview.memoryUsage }}</span>
          </div>
          <div v-else class="metric-primary is-placeholder">
            <strong class="metric-value is-text">{{ snapshot.memory.state === 'sampling' ? t.overview.waitingFirstSample : t.overview.unavailable }}</strong>
          </div>
          <div
            v-if="snapshot.memory.percent !== null"
            class="meter"
            role="progressbar"
            :aria-label="t.overview.memoryTitle"
            aria-valuemin="0"
            aria-valuemax="100"
            :aria-valuenow="snapshot.memory.percent"
          >
            <span class="meter-fill" :style="{ width: barWidth(snapshot.memory.percent) }"></span>
          </div>
          <p v-if="memoryAdvice" class="metric-advice">{{ memoryAdvice }}</p>
          <p v-else-if="snapshot.memory.state === 'unavailable'" class="metric-note">{{ t.overview.memoryUnavailableNote }}</p>
          <dl class="metric-details">
            <div>
              <dt>{{ t.overview.memoryUsed }}</dt>
              <dd>{{ memoryUsedText }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.memoryAvailable }}</dt>
              <dd>{{ memoryAvailableText }}</dd>
            </div>
            <div class="detail-wide">
              <dt>{{ t.overview.swap }}</dt>
              <dd>{{ swapValue(snapshot.memory.swap) }}</dd>
            </div>
          </dl>
        </article>

        <article class="metric-card" :class="toneClass(diskSummaryState)">
          <header class="metric-head">
            <div>
              <h2>{{ t.overview.diskTitle }}</h2>
              <p>{{ t.overview.diskSubtitle }}</p>
            </div>
            <span class="state-pill">{{ stateLabel(diskSummaryState, 'disk') }}</span>
          </header>
          <p v-if="disks.length === 0" class="metric-note metric-empty">{{ t.overview.diskUnavailable }}</p>
          <div v-for="(disk, index) in disks" :key="disk.mount || index" class="disk-entry">
            <div v-if="disk.percent !== null" class="metric-primary">
              <strong class="metric-value">{{ formatPercent(disk.percent) }}</strong>
              <span class="metric-caption">{{ t.overview.diskUsage }} · {{ diskTitle(disk.mount) }}</span>
            </div>
            <div v-else class="metric-primary is-placeholder">
              <strong class="metric-value is-text">{{ disk.state === 'sampling' ? t.overview.waitingFirstSample : t.overview.unavailable }}</strong>
              <span class="metric-caption">{{ diskTitle(disk.mount) }}</span>
            </div>
            <div
              v-if="disk.percent !== null"
              class="meter"
              :class="toneClass(disk.state)"
              role="progressbar"
              :aria-label="diskTitle(disk.mount)"
              aria-valuemin="0"
              aria-valuemax="100"
              :aria-valuenow="disk.percent"
            >
              <span class="meter-fill" :style="{ width: barWidth(disk.percent) }"></span>
            </div>
            <p v-if="disk.state === 'danger'" class="metric-advice is-danger">{{ t.overview.diskDanger }}</p>
            <p v-else-if="disk.state === 'warning'" class="metric-advice">{{ t.overview.diskWarning }}</p>
            <p v-if="disk.state === 'unavailable'" class="metric-note">{{ t.overview.diskUnavailable }}</p>
            <dl class="metric-details disk-details">
              <div>
                <dt>{{ t.overview.diskUsed }}</dt>
                <dd>{{ disk.percent !== null ? `${formatBytes(disk.used_bytes)} / ${formatBytes(disk.total_bytes)}` : '—' }}</dd>
              </div>
              <div>
                <dt>{{ t.overview.diskAvailable }}</dt>
                <dd>{{ disk.percent !== null ? formatBytes(disk.available_bytes) : '—' }}</dd>
              </div>
            </dl>
          </div>
        </article>

        <article class="metric-card" :class="toneClass(snapshot.network.state)">
          <header class="metric-head">
            <div>
              <h2>{{ t.overview.networkTitle }}</h2>
              <p>{{ t.overview.networkSubtitle }}</p>
            </div>
            <span class="state-pill">{{ stateLabel(snapshot.network.state) }}</span>
          </header>
          <div class="rate-grid">
            <div class="rate-box">
              <span class="rate-label">{{ t.overview.download }}</span>
              <strong class="rate-value" :class="{ 'is-placeholder': snapshot.network.state !== 'ok' }">
                {{ snapshot.network.state === 'ok' ? formatRate(snapshot.network.rx_bytes_per_second) : networkPlaceholder }}
              </strong>
            </div>
            <div class="rate-box">
              <span class="rate-label">{{ t.overview.upload }}</span>
              <strong class="rate-value" :class="{ 'is-placeholder': snapshot.network.state !== 'ok' }">
                {{ snapshot.network.state === 'ok' ? formatRate(snapshot.network.tx_bytes_per_second) : networkPlaceholder }}
              </strong>
            </div>
          </div>
          <p class="metric-note">{{ networkNote }}</p>
          <dl class="metric-details">
            <div>
              <dt>{{ t.overview.sampledAt }}</dt>
              <dd>{{ networkSampledAt }}</dd>
            </div>
            <div>
              <dt>{{ t.overview.publicIP }}</dt>
              <dd>{{ publicIPText }}</dd>
            </div>
          </dl>
          <p class="metric-footnote">{{ t.overview.publicIPNote }}</p>
        </article>
      </section>

      <aside class="future-note">
        <span class="future-note-mark" aria-hidden="true">i</span>
        <div>
          <strong>{{ t.overview.futureTitle }}</strong>
          <p>{{ t.overview.futureText }}</p>
        </div>
      </aside>
    </template>
  </div>
</template>
