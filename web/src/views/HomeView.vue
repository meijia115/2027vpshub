<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  errorMessage,
  getDashboardOverview,
  isUnauthorized,
  runServiceAction,
  setSystemBBR,
  setSystemSwap,
} from '../api'
import { zhCN as t } from '../locales/zh-CN'
import type { AlertItem, DashboardOverview, ServiceStatus, SessionOverview } from '../types'
import ServiceLogModal from '../components/ServiceLogModal.vue'

export type NavViewKey =
  | 'home'
  | 'store'
  | 'sites'
  | 'proxy'
  | 'drive'
  | 'keepalive'
  | 'backup'
  | 'settings'

defineProps<{
  session: SessionOverview
}>()

const emit = defineEmits<{
  jump: [view: NavViewKey]
  signedOut: [message: string]
  activity: []
  hostMeta: [meta: { ip: string; os: string; arch: string; uptimeSec: number }]
}>()

const RING_CIRC = 263.89

const overview = ref<DashboardOverview | null>(null)
const loading = ref(true)
const fetchError = ref('')
const opNotice = ref('')
const opError = ref('')
const bbrBusy = ref(false)
const swapBusy = ref(false)
const customSwapOpen = ref(false)
const customSwapMB = ref(1024)
const serviceBusySlug = ref<string | null>(null)

const logModalVisible = ref(false)
const logSlug = ref('')
const logServiceName = ref('')

let pollTimer: number | undefined

function ringOffset(pct: number | null): string {
  if (pct === null || Number.isNaN(pct)) return String(RING_CIRC)
  const clamped = Math.max(0, Math.min(100, pct))
  return (RING_CIRC * (1 - clamped / 100)).toFixed(2)
}

function ringToneClass(pct: number | null, defaultTone: '' | 'blue' = ''): string {
  if (pct === null) return 'dim'
  if (pct >= 85) return 'red'
  if (pct >= 70) return 'amber'
  return defaultTone
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '--'
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GiB`
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${bytes} B`
}

function formatSpeed(bps: number | undefined): string {
  if (bps === undefined || !Number.isFinite(bps) || bps < 0) return '--'
  if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`
  return `${Math.round(bps)} B/s`
}

function formatSwapMB(mb: number): string {
  if (!mb || mb <= 0) return '已关闭'
  if (mb >= 1024 && mb % 1024 === 0) return `${mb / 1024} GB`
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`
  return `${mb} MB`
}

const loadPct = computed(() => (overview.value ? overview.value.gauges.load.pct : null))
const cpuPct = computed(() => (overview.value ? overview.value.gauges.cpu.pct : null))
const memPct = computed(() =>
  overview.value && overview.value.gauges.mem.total_mb > 0 ? overview.value.gauges.mem.pct : null,
)
const diskPct = computed(() =>
  overview.value && overview.value.gauges.disk.total_gb > 0 ? overview.value.gauges.disk.pct : null,
)

const alerts = computed<AlertItem[]>(() => overview.value?.alerts ?? [])

const healthBadge = computed(() => {
  if (fetchError.value && !overview.value) {
    return { cls: 'err', dot: 'err', text: '采集异常' }
  }
  const hasErrAlert = alerts.value.some((a) => a.level === 'error')
  const hasWarnAlert = alerts.value.some((a) => a.level === 'warn')
  const m = memPct.value ?? 0
  const d = diskPct.value ?? 0
  const l = loadPct.value ?? 0
  if (hasErrAlert || m >= 85 || d >= 90 || l >= 90) {
    return { cls: 'err', dot: 'err', text: m >= 85 ? '内存告急' : '运行告警' }
  }
  if (hasWarnAlert || m >= 70 || d >= 75 || l >= 70) {
    return { cls: 'warn', dot: 'warn', text: '负载注意' }
  }
  return { cls: 'ok', dot: '', text: '系统运行流畅' }
})

const trafficPct = computed(() => {
  const tr = overview.value?.traffic
  if (!tr || !tr.limit_bytes || tr.limit_bytes <= 0) return 0
  return Math.min(100, Number(((tr.used_bytes / tr.limit_bytes) * 100).toFixed(1)))
})

const trafficFillClass = computed(() => {
  if (trafficPct.value >= 90) return 'err'
  if (trafficPct.value >= 80) return 'warn'
  return ''
})

const trafficModeLabel = computed(() => {
  const mode = overview.value?.traffic.mode
  if (mode === 'block_outbound') return '保护：阻断出站'
  if (mode === 'safe_shutdown') return '保护：安全停机'
  return '保护：仅告警'
})

const servicesList = computed<ServiceStatus[]>(() => overview.value?.services ?? [])

const coreRunningCount = computed(() => overview.value?.summary.services_ok ?? 0)
const coreTotalCount = computed(() => overview.value?.summary.services_total ?? servicesList.value.length)

const currentSwapMB = computed(() => overview.value?.quick.swap_mb ?? overview.value?.gauges.swap.total_mb ?? 0)
const currentSwapLabel = computed(() => formatSwapMB(currentSwapMB.value))

const activeSwapPreset = computed<'1G' | '2G' | '4G' | 'off' | 'custom'>(() => {
  const mb = currentSwapMB.value
  if (mb <= 0) return 'off'
  if (mb >= 1000 && mb <= 1048) return '1G'
  if (mb >= 2000 && mb <= 2080) return '2G'
  if (mb >= 4000 && mb <= 4160) return '4G'
  return 'custom'
})

const openIPRemainingMinutes = computed(() => {
  const until = overview.value?.quick.ip_temp_until ?? 0
  if (!until) return 0
  const diff = Math.ceil((until - Date.now() / 1000) / 60)
  return diff > 0 ? diff : 0
})

function serviceIcon(slug: string): string {
  switch (slug.toLowerCase()) {
    case 'vpshub':
      return 'VH'
    case 'xray':
      return 'XR'
    case 'caddy':
      return 'CD'
    default:
      return slug.slice(0, 2).toUpperCase() || 'SV'
  }
}

function serviceBadge(svc: ServiceStatus): { cls: string; dot: string; text: string } {
  if (svc.status === 'unconfigured') {
    return { cls: 'warn', dot: 'warn', text: '占端口待配置' }
  }
  if (svc.status === 'running' || svc.active) {
    return { cls: 'ok', dot: '', text: '运行中' }
  }
  if (svc.status === 'error') {
    return { cls: 'err', dot: 'err', text: '异常' }
  }
  return { cls: '', dot: 'off', text: '已停止' }
}

async function fetchOverview(silent = false): Promise<void> {
  if (!silent) loading.value = true
  try {
    const data = await getDashboardOverview()
    overview.value = data
    fetchError.value = ''
    emit('hostMeta', {
      ip: data.host.ip || '',
      os: data.host.os || '',
      arch: data.host.arch || '',
      uptimeSec: data.host.uptime_sec || 0,
    })
  } catch (caught) {
    if (isUnauthorized(caught)) {
      stopPolling()
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    fetchError.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function toggleBBR(): Promise<void> {
  if (bbrBusy.value || !overview.value) return
  bbrBusy.value = true
  opError.value = ''
  opNotice.value = ''
  try {
    const next = !overview.value.quick.bbr_enabled
    const status = await setSystemBBR(next)
    overview.value.quick.bbr_enabled = status.enabled
    overview.value.quick.bbr_algo = status.algo
    opNotice.value = status.enabled ? `已启用 ${status.algo || 'BBR'} 拥塞控制。` : '已关闭 BBR 拥塞控制。'
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    opError.value = errorMessage(caught)
  } finally {
    bbrBusy.value = false
    emit('activity')
  }
}

async function applySwap(preset: '1G' | '2G' | '4G' | 'off' | 'custom', sizeMb?: number): Promise<void> {
  if (swapBusy.value) return
  swapBusy.value = true
  opError.value = ''
  opNotice.value = ''
  try {
    const result = await setSystemSwap(preset, sizeMb)
    if (overview.value) {
      overview.value.quick.swap_mb = result.total_mb
      overview.value.gauges.swap = {
        total_mb: result.total_mb,
        used_mb: result.used_mb,
        used_pct: result.used_pct,
      }
    }
    customSwapOpen.value = false
    opNotice.value =
      preset === 'off' ? 'Swap 虚拟内存已关闭。' : `Swap 已调整为 ${formatSwapMB(result.swapfile_mb || result.total_mb)}。`
    await fetchOverview(true)
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    opError.value = errorMessage(caught)
  } finally {
    swapBusy.value = false
    emit('activity')
  }
}

function submitCustomSwap(): void {
  const mb = Math.round(Number(customSwapMB.value))
  if (!Number.isFinite(mb) || mb < 128 || mb > 32768) {
    opError.value = '自定义 Swap 大小需在 128–32768 MB 之间。'
    return
  }
  void applySwap('custom', mb)
}

async function handleServiceAction(svc: ServiceStatus, action: 'start' | 'stop' | 'restart'): Promise<void> {
  if (serviceBusySlug.value) return
  if (svc.slug === 'vpshub' && action === 'restart') {
    if (!window.confirm('确认重启 VPS Hub 面板服务？页面将在数秒内短暂重连。')) return
  }
  serviceBusySlug.value = svc.slug
  opError.value = ''
  opNotice.value = ''
  try {
    await runServiceAction(svc.slug, action)
    opNotice.value = `${svc.name || svc.slug} 已执行${action === 'restart' ? '重启' : action === 'start' ? '启动' : '停止'}操作。`
    await fetchOverview(true)
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    opError.value = errorMessage(caught)
  } finally {
    serviceBusySlug.value = null
    emit('activity')
  }
}

function handleAlertAction(alert: AlertItem): void {
  if (alert.action === 'setup_swap') {
    void applySwap('1G')
    return
  }
  if (alert.action === 'traffic_settings') {
    emit('jump', 'proxy')
    return
  }
  if (alert.action?.startsWith('restart_')) {
    const slug = alert.action.slice('restart_'.length)
    const svc = servicesList.value.find((s) => s.slug === slug)
    if (svc) {
      void handleServiceAction(svc, 'restart')
    }
  }
}

function openLogs(svc: ServiceStatus): void {
  logSlug.value = svc.slug
  logServiceName.value = svc.name || svc.slug
  logModalVisible.value = true
  emit('activity')
}

function startPolling(): void {
  stopPolling()
  if (document.hidden) return
  pollTimer = window.setInterval(() => {
    if (!document.hidden) {
      void fetchOverview(true)
    }
  }, 5000)
}

function stopPolling(): void {
  if (pollTimer !== undefined) {
    window.clearInterval(pollTimer)
    pollTimer = undefined
  }
}

function onVisibilityChange(): void {
  if (document.hidden) {
    stopPolling()
  } else {
    void fetchOverview(true)
    startPolling()
  }
}

onMounted(() => {
  void fetchOverview()
  startPolling()
  document.addEventListener('visibilitychange', onVisibilityChange)
})

onBeforeUnmount(() => {
  stopPolling()
  document.removeEventListener('visibilitychange', onVisibilityChange)
})

defineExpose({ refresh: () => fetchOverview(false) })
</script>

<template>
  <section class="view">
    <div v-if="fetchError" class="alert-inline err">
      <span>状态采集失败：{{ fetchError }}</span>
      <button class="btn btn-sm" type="button" @click="fetchOverview(false)">{{ t.common.retry }}</button>
    </div>

    <div v-if="opError" class="alert-inline err">
      <span>{{ opError }}</span>
      <button class="btn btn-sm" type="button" @click="opError = ''">{{ t.common.close }}</button>
    </div>

    <div v-if="opNotice" class="alert-inline ok">
      <span>{{ opNotice }}</span>
      <button class="btn btn-sm" type="button" @click="opNotice = ''">{{ t.common.close }}</button>
    </div>

    <div
      v-for="(al, idx) in alerts"
      :key="`${al.code}-${idx}`"
      class="alert-inline"
      :class="{ err: al.level === 'error' }"
    >
      <span>{{ al.message }}</span>
      <button
        v-if="al.action === 'setup_swap'"
        class="btn btn-sm btn-primary"
        type="button"
        :disabled="swapBusy"
        @click="handleAlertAction(al)"
      >
        {{ swapBusy ? '开启中…' : '一键开启 1 GB Swap' }}
      </button>
      <button
        v-else-if="al.action?.startsWith('restart_')"
        class="btn btn-sm"
        type="button"
        :disabled="Boolean(serviceBusySlug)"
        @click="handleAlertAction(al)"
      >
        尝试拉起
      </button>
    </div>

    <!-- 状态：4 个宝塔圆环仪表盘 -->
    <div class="card">
      <div class="card-hd">
        <div class="card-title">
          <span>状态</span>
          <span class="card-sub">每 5 秒自动采集</span>
        </div>
        <span class="badge" :class="healthBadge.cls">
          <span class="dot" :class="healthBadge.dot" />
          {{ healthBadge.text }}
        </span>
      </div>

      <div class="card-bd">
        <div class="gauge-grid">
          <!-- 负载 -->
          <div class="gauge-item">
            <div class="gauge-title">负载状态</div>
            <div class="ring-wrap">
              <svg viewBox="0 0 100 100">
                <circle class="ring-track" cx="50" cy="50" r="42" />
                <circle
                  class="ring-fill"
                  :class="ringToneClass(loadPct)"
                  cx="50"
                  cy="50"
                  r="42"
                  :stroke-dasharray="RING_CIRC"
                  :stroke-dashoffset="ringOffset(loadPct)"
                />
              </svg>
              <div class="ring-center">
                <span class="ring-val">{{ loadPct !== null ? `${loadPct}%` : '--' }}</span>
                <span class="ring-unit">
                  {{ overview ? `${overview.gauges.load.cores}核基准` : t.common.unavailable }}
                </span>
              </div>
            </div>
            <div class="gauge-foot">
              {{
                loadPct === null
                  ? t.common.unavailable
                  : loadPct >= 85
                    ? '负载过重'
                    : loadPct >= 70
                      ? '负载偏高'
                      : '运行流畅'
              }}
            </div>
            <div class="gauge-meta mono">
              {{
                overview
                  ? `${overview.gauges.load.avg1.toFixed(2)} / ${overview.gauges.load.avg5.toFixed(2)} / ${overview.gauges.load.avg15.toFixed(2)}`
                  : '-- / -- / --'
              }}
            </div>
          </div>

          <!-- CPU -->
          <div class="gauge-item">
            <div class="gauge-title">CPU 使用率</div>
            <div class="ring-wrap">
              <svg viewBox="0 0 100 100">
                <circle class="ring-track" cx="50" cy="50" r="42" />
                <circle
                  class="ring-fill"
                  :class="ringToneClass(cpuPct, 'blue')"
                  cx="50"
                  cy="50"
                  r="42"
                  :stroke-dasharray="RING_CIRC"
                  :stroke-dashoffset="ringOffset(cpuPct)"
                />
              </svg>
              <div class="ring-center">
                <span class="ring-val">{{ cpuPct !== null ? `${cpuPct}%` : '--' }}</span>
                <span class="ring-unit">
                  {{ overview ? `${overview.gauges.cpu.cores} 核心` : t.common.unavailable }}
                </span>
              </div>
            </div>
            <div class="gauge-foot">{{ overview?.gauges.cpu.model || (overview ? `${overview.host.arch} 核心` : t.common.unavailable) }}</div>
            <div class="gauge-meta">{{ loading ? '采集中' : cpuPct !== null ? '运行正常' : t.common.unavailable }}</div>
          </div>

          <!-- 内存与 Swap -->
          <div class="gauge-item">
            <div class="gauge-title">内存使用率</div>
            <div class="ring-wrap">
              <svg viewBox="0 0 100 100">
                <circle class="ring-track" cx="50" cy="50" r="42" />
                <circle
                  class="ring-fill"
                  :class="ringToneClass(memPct)"
                  cx="50"
                  cy="50"
                  r="42"
                  :stroke-dasharray="RING_CIRC"
                  :stroke-dashoffset="ringOffset(memPct)"
                />
              </svg>
              <div class="ring-center">
                <span class="ring-val">{{ memPct !== null ? `${memPct}%` : '--' }}</span>
                <span class="ring-unit">
                  {{
                    overview && overview.gauges.mem.total_mb > 0
                      ? `${overview.gauges.mem.used_mb} / ${overview.gauges.mem.total_mb} MB`
                      : t.common.unavailable
                  }}
                </span>
              </div>
            </div>
            <div class="gauge-foot">
              {{
                overview && overview.gauges.mem.panel_rss_mb > 0
                  ? `面板占用 ${overview.gauges.mem.panel_rss_mb.toFixed(1)} MB`
                  : t.common.unavailable
              }}
            </div>
            <div class="gauge-meta">
              {{
                overview
                  ? overview.gauges.swap.total_mb > 0
                    ? `Swap：${formatSwapMB(overview.gauges.swap.total_mb)}（已用 ${overview.gauges.swap.used_pct}%）`
                    : 'Swap：未开启'
                  : 'Swap：--'
              }}
            </div>
          </div>

          <!-- 系统磁盘 -->
          <div class="gauge-item">
            <div class="gauge-title">系统磁盘 (/)</div>
            <div class="ring-wrap">
              <svg viewBox="0 0 100 100">
                <circle class="ring-track" cx="50" cy="50" r="42" />
                <circle
                  class="ring-fill"
                  :class="ringToneClass(diskPct)"
                  cx="50"
                  cy="50"
                  r="42"
                  :stroke-dasharray="RING_CIRC"
                  :stroke-dashoffset="ringOffset(diskPct)"
                />
              </svg>
              <div class="ring-center">
                <span class="ring-val">{{ diskPct !== null ? `${diskPct}%` : '--' }}</span>
                <span class="ring-unit">
                  {{
                    overview && overview.gauges.disk.total_gb > 0
                      ? `${overview.gauges.disk.used_gb.toFixed(1)} / ${overview.gauges.disk.total_gb.toFixed(1)} GB`
                      : t.common.unavailable
                  }}
                </span>
              </div>
            </div>
            <div class="gauge-foot">
              {{
                overview && overview.gauges.disk.total_gb > 0
                  ? `可用 ${overview.gauges.disk.free_gb.toFixed(1)} GB`
                  : t.common.unavailable
              }}
            </div>
            <div class="gauge-meta">{{ diskPct !== null && diskPct >= 85 ? '空间偏紧' : '根分区正常' }}</div>
          </div>
        </div>
      </div>
    </div>

    <!-- 概览 4 小格 + 本月出站流量 & 实时网速 -->
    <div class="row-2col-57">
      <div class="card">
        <div class="card-hd">
          <div class="card-title">概览</div>
          <span class="card-sub">点击直达对应模块</span>
        </div>
        <div class="card-bd">
          <div class="overview-4">
            <div class="stat-tile" @click="emit('jump', 'sites')">
              <div class="stat-num">{{ overview?.summary.sites_count ?? 0 }}</div>
              <div class="stat-lbl">网站</div>
            </div>
            <div class="stat-tile" @click="emit('jump', 'sites')">
              <div class="stat-num">{{ overview?.summary.certs_count ?? 0 }}</div>
              <div class="stat-lbl">HTTPS 证书</div>
            </div>
            <div class="stat-tile" @click="emit('jump', 'proxy')">
              <div
                class="stat-num"
                :style="{
                  color: overview?.summary.proxy_ready ? 'var(--green)' : 'var(--amber)',
                  fontSize: overview?.summary.proxy_ready ? '20px' : '16px',
                  paddingTop: overview?.summary.proxy_ready ? '0' : '3px',
                }"
              >
                {{ overview?.summary.proxy_ready ? '已就绪' : '待配置' }}
              </div>
              <div class="stat-lbl">代理节点</div>
            </div>
            <div class="stat-tile" @click="emit('jump', 'store')">
              <div class="stat-num" style="color: var(--green)">
                {{ coreRunningCount }} / {{ coreTotalCount }}
              </div>
              <div class="stat-lbl">核心服务</div>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-hd">
          <div class="card-title">
            <span>本月出站流量与实时网速</span>
            <span class="badge ok">{{ trafficModeLabel }}</span>
          </div>
          <button class="btn btn-sm" type="button" @click="emit('jump', 'proxy')">流量保护设置</button>
        </div>
        <div class="card-bd traffic-box">
          <div class="traffic-top">
            <span class="mono" style="font-size: 13px; font-weight: 600">
              {{
                overview
                  ? `${formatBytes(overview.traffic.used_bytes)} / ${overview.traffic.limit_bytes > 0 ? formatBytes(overview.traffic.limit_bytes) : '未设上限'}`
                  : '-- / --'
              }}
            </span>
            <span style="font-size: 12px; color: var(--muted)">
              {{
                overview
                  ? `已用 ${trafficPct}% · 每月 ${overview.traffic.reset_day || 1} 日重置`
                  : '等待采集'
              }}
            </span>
          </div>
          <div class="progress-bar">
            <div class="progress-fill" :class="trafficFillClass" :style="{ width: `${trafficPct}%` }" />
          </div>
          <div class="net-strip">
            <div class="net-cell">
              <span style="color: var(--muted)">实时上行 ↑</span>
              <span class="mono" style="color: var(--green)">{{ formatSpeed(overview?.traffic.tx_bps) }}</span>
            </div>
            <div class="net-cell">
              <span style="color: var(--muted)">实时下行 ↓</span>
              <span class="mono" style="color: var(--blue)">{{ formatSpeed(overview?.traffic.rx_bps) }}</span>
            </div>
            <div class="net-cell">
              <span style="color: var(--muted)">主网卡</span>
              <span class="mono">{{ overview?.traffic.nic || '--' }}</span>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- 下半区：左核心服务网格 + 右系统快捷优化 & 安全入口摘要 -->
    <div class="row-2col-84">
      <div class="card">
        <div class="card-hd">
          <div class="card-title">
            <span>核心服务与常用软件</span>
            <span class="card-sub">底座已就绪，其余按需安装</span>
          </div>
          <button class="btn btn-sm" type="button" @click="emit('jump', 'store')">打开软件商城</button>
        </div>
        <div class="card-bd">
          <div v-if="servicesList.length === 0" class="card-sub" style="padding: 12px 0">
            {{ loading ? '正在读取核心服务状态…' : '暂无服务状态数据。' }}
          </div>
          <div v-else class="soft-grid">
            <div v-for="svc in servicesList" :key="svc.slug" class="soft-tile">
              <div class="soft-top">
                <div class="soft-name-wrap">
                  <div class="soft-ico">{{ serviceIcon(svc.slug) }}</div>
                  <div>
                    <div class="soft-name">{{ svc.name || svc.slug }}</div>
                    <div class="soft-desc mono">
                      {{ svc.version || '-' }}
                      <template v-if="svc.port > 0"> · TCP {{ svc.port }}</template>
                      <template v-if="svc.rss_mb > 0"> · {{ svc.rss_mb.toFixed(1) }} MB</template>
                    </div>
                  </div>
                </div>
                <span class="badge" :class="serviceBadge(svc).cls">
                  <span class="dot" :class="serviceBadge(svc).dot" />
                  {{ serviceBadge(svc).text }}
                </span>
              </div>

              <div class="soft-foot">
                <span class="card-sub">{{ svc.detail || '就绪' }}</span>
                <div style="display: flex; gap: 6px">
                  <button class="btn btn-sm" type="button" @click="openLogs(svc)">日志</button>
                  <button
                    v-if="!svc.active && svc.status !== 'running' && svc.slug !== 'vpshub'"
                    class="btn btn-sm btn-primary"
                    type="button"
                    :disabled="serviceBusySlug === svc.slug"
                    @click="handleServiceAction(svc, 'start')"
                  >
                    启动
                  </button>
                  <button
                    class="btn btn-sm"
                    type="button"
                    :disabled="serviceBusySlug === svc.slug"
                    @click="handleServiceAction(svc, 'restart')"
                  >
                    {{ serviceBusySlug === svc.slug ? '处理中…' : '重启' }}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- 右侧：系统快捷优化 & 安全入口摘要 -->
      <div class="tool-stack">
        <div class="card">
          <div class="card-hd">
            <div class="card-title">系统快捷优化</div>
            <span class="card-sub">防杀进程保障</span>
          </div>
          <div class="card-bd">
            <div class="opt-row">
              <div class="opt-head">
                <div>
                  <div style="font-weight: 600">TCP BBR 拥塞控制</div>
                  <div class="card-sub">提升跨网传输稳定性</div>
                </div>
                <button
                  class="btn btn-sm"
                  :class="overview?.quick.bbr_enabled ? 'btn-primary' : ''"
                  type="button"
                  :disabled="bbrBusy || !overview"
                  @click="toggleBBR"
                >
                  {{
                    bbrBusy
                      ? '切换中…'
                      : overview?.quick.bbr_enabled
                        ? `已开启 (${overview.quick.bbr_algo || 'BBR'})`
                        : '未开启 · 点击启用'
                  }}
                </button>
              </div>
            </div>

            <div class="opt-row">
              <div class="opt-head">
                <div>
                  <div style="font-weight: 600">Swap 虚拟内存</div>
                  <div class="card-sub">
                    当前：<span class="mono">{{ currentSwapLabel }}</span>（推荐 ≥1 GB）
                  </div>
                </div>
              </div>
              <div class="seg-group">
                <button
                  class="seg-btn"
                  :class="{ 'is-on': activeSwapPreset === '1G' }"
                  type="button"
                  :disabled="swapBusy"
                  @click="applySwap('1G')"
                >
                  1 GB
                </button>
                <button
                  class="seg-btn"
                  :class="{ 'is-on': activeSwapPreset === '2G' }"
                  type="button"
                  :disabled="swapBusy"
                  @click="applySwap('2G')"
                >
                  2 GB
                </button>
                <button
                  class="seg-btn"
                  :class="{ 'is-on': activeSwapPreset === '4G' }"
                  type="button"
                  :disabled="swapBusy"
                  @click="applySwap('4G')"
                >
                  4 GB
                </button>
                <button
                  class="seg-btn"
                  :class="{ 'is-on': activeSwapPreset === 'off' }"
                  type="button"
                  :disabled="swapBusy"
                  @click="applySwap('off')"
                >
                  关闭
                </button>
                <button
                  class="seg-btn"
                  :class="{ 'is-on': customSwapOpen || activeSwapPreset === 'custom' }"
                  type="button"
                  :disabled="swapBusy"
                  @click="customSwapOpen = !customSwapOpen"
                >
                  自定义
                </button>
              </div>

              <div v-if="customSwapOpen" class="form-actions" style="margin-top: 4px">
                <input
                  v-model.number="customSwapMB"
                  class="dk-input dk-input-sm mono"
                  type="number"
                  min="128"
                  max="32768"
                  step="128"
                  style="width: 110px"
                  placeholder="MB"
                />
                <span class="card-sub">MB</span>
                <button class="btn btn-sm btn-primary" type="button" :disabled="swapBusy" @click="submitCustomSwap">
                  {{ swapBusy ? '应用中…' : '应用' }}
                </button>
              </div>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-hd">
            <div class="card-title">安全与面板入口</div>
            <button class="btn btn-sm" type="button" @click="emit('jump', 'settings')">设置</button>
          </div>
          <div class="card-bd kv-list">
            <div class="kv-item">
              <span style="color: var(--muted)">动态码 2FA</span>
              <span class="badge" :class="session.totp_enabled ? 'ok' : session.totp_pending ? 'warn' : ''">
                {{ session.totp_enabled ? '已开启' : session.totp_pending ? '待确认' : '未开启' }}
              </span>
            </div>
            <div class="kv-item">
              <span style="color: var(--muted)">人机验证</span>
              <span class="badge" :class="overview?.quick.captcha_enabled ? 'ok' : ''">
                {{ overview?.quick.captcha_enabled ? '已开启' : '未开启' }}
              </span>
            </div>
            <div class="kv-item">
              <span style="color: var(--muted)">IP 直连入口</span>
              <span
                class="badge"
                :class="
                  openIPRemainingMinutes > 0
                    ? 'warn'
                    : overview?.quick.ip_direct_mode === 'closed'
                      ? 'ok'
                      : 'blue'
                "
              >
                {{
                  openIPRemainingMinutes > 0
                    ? `临时开放 (${openIPRemainingMinutes}m)`
                    : overview?.quick.ip_direct_mode === 'closed'
                      ? '仅域名访问'
                      : '开放中（自签端口）'
                }}
              </span>
            </div>
            <div class="kv-item">
              <span style="color: var(--muted)">下载主源</span>
              <span class="mono" style="font-size: 11px; color: var(--text-2)">
                {{ overview?.quick.primary_source || 'guitu.alwaysdata.net' }}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>

    <ServiceLogModal
      v-model:visible="logModalVisible"
      :slug="logSlug"
      :service-name="logServiceName"
      @signed-out="emit('signedOut', $event)"
    />
  </section>
</template>
