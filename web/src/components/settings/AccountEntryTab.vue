<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElDialog } from 'element-plus'
import 'element-plus/es/components/dialog/style/css'
import {
  errorMessage,
  getAccountEntrySettings,
  getSession,
  isUnauthorized,
  updateAccountEntrySettings,
} from '../../api'
import { zhCN as t } from '../../locales/zh-CN'
import type { AccountEntrySettings, SessionOverview, UpdateAccountEntryRequest } from '../../types'

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
}>()

const loading = ref(true)
const saving = ref(false)
const error = ref('')
const notice = ref('')

const loaded = ref<AccountEntrySettings | null>(null)
const username = ref('')
const listenPort = ref<number>(23456)
const entryPath = ref('')
const boundDomain = ref('')
const ipDirectMode = ref<'open' | 'closed'>('open')
const currentPassword = ref('')

const switchModalVisible = ref(false)
const newUrl = ref('')
const countdown = ref(0)
const urlCopied = ref(false)
let countdownTimer: number | undefined

const hasBoundDomain = computed(() => boundDomain.value.trim().length > 0)
const canDisableIPDirect = computed(() => hasBoundDomain.value)

const openIPRemainingMinutes = computed(() => {
  const until = loaded.value?.ip_temp_until ?? 0
  if (!until) return 0
  const diff = Math.ceil((until - Date.now() / 1000) / 60)
  return diff > 0 ? diff : 0
})

function clearCountdown(): void {
  if (countdownTimer !== undefined) {
    window.clearInterval(countdownTimer)
    countdownTimer = undefined
  }
}

function startCountdown(seconds: number, targetUrl: string): void {
  clearCountdown()
  newUrl.value = targetUrl
  countdown.value = Math.max(3, seconds)
  urlCopied.value = false
  switchModalVisible.value = true
  countdownTimer = window.setInterval(() => {
    countdown.value -= 1
    if (countdown.value <= 0) {
      clearCountdown()
      window.location.href = targetUrl
    }
  }, 1000)
}

async function copyNewUrl(): Promise<void> {
  try {
    await navigator.clipboard.writeText(newUrl.value)
    urlCopied.value = true
  } catch {
    urlCopied.value = false
  }
}

function jumpNow(): void {
  clearCountdown()
  window.location.href = newUrl.value
}

async function load(): Promise<void> {
  loading.value = true
  error.value = ''
  try {
    const data = await getAccountEntrySettings()
    loaded.value = data
    username.value = data.username
    listenPort.value = data.listen_port || 23456
    entryPath.value = data.entry_path
    boundDomain.value = data.bound_domain || ''
    ipDirectMode.value = data.ip_direct_mode === 'closed' ? 'closed' : 'open'
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

function toggleIPDirect(mode: 'open' | 'closed'): void {
  if (mode === 'closed' && !canDisableIPDirect.value) {
    return
  }
  ipDirectMode.value = mode
}

async function save(): Promise<void> {
  if (saving.value) return
  error.value = ''
  notice.value = ''

  const cleanDomain = boundDomain.value.trim().toLowerCase()
  if (ipDirectMode.value === 'closed' && !cleanDomain) {
    error.value = '未绑定域名时不能关闭 IP 直连访问，请先填写并保存面板域名。'
    return
  }
  const portNum = Number(listenPort.value)
  if (!Number.isInteger(portNum) || portNum < 10000 || portNum > 65535 || [80, 443, 8443].includes(portNum)) {
    error.value = '面板端口必须在 10000–65535 之间，且不能使用 80 / 443 / 8443。'
    return
  }
  const cleanEntry = entryPath.value.trim().replace(/^\/+|\/+$/g, '')
  if (!cleanEntry) {
    error.value = '面板入口路径不能为空。'
    return
  }

  const payload: UpdateAccountEntryRequest = {
    listen_port: portNum,
    entry_path: cleanEntry,
    bound_domain: cleanDomain,
    ip_direct_mode: ipDirectMode.value,
  }
  if (username.value.trim() && username.value.trim() !== loaded.value?.username) {
    payload.username = username.value.trim()
  }
  if (currentPassword.value) {
    payload.current_password = currentPassword.value
  }

  saving.value = true
  try {
    const res = await updateAccountEntrySettings(payload)
    currentPassword.value = ''
    loaded.value = {
      username: res.username,
      listen_port: res.listen_port,
      entry_path: res.entry_path,
      bound_domain: res.bound_domain,
      ip_direct_mode: res.ip_direct_mode,
      ip_temp_until: loaded.value?.ip_temp_until ?? 0,
    }
    username.value = res.username
    listenPort.value = res.listen_port
    entryPath.value = res.entry_path
    boundDomain.value = res.bound_domain
    ipDirectMode.value = res.ip_direct_mode

    if (res.relogin_required) {
      emit('signedOut', '账号凭据已更新，请重新登录。')
      return
    }
    try {
      const nextSession = await getSession()
      if (nextSession) emit('sessionChanged', nextSession)
    } catch {}

    if (res.restart_scheduled || res.countdown_sec > 0) {
      startCountdown(res.countdown_sec || 4, res.new_url)
    } else {
      notice.value = '账号与入口设置已保存。'
    }
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
  } finally {
    saving.value = false
    emit('activity')
  }
}

onMounted(() => {
  void load()
})

onBeforeUnmount(clearCountdown)
</script>

<template>
  <div class="section-stack">
    <div v-if="error" class="alert-inline err">{{ error }}</div>
    <div v-if="notice" class="alert-inline ok">{{ notice }}</div>

    <div v-if="loading" class="card-sub" style="padding: 16px 0">正在加载账号与入口配置…</div>

    <form v-else class="section-stack" novalidate @submit.prevent="save">
      <div class="settings-panel-box">
        <div class="settings-box-head">
          <div>
            <div class="settings-box-title">账号与入口路径</div>
            <div class="card-sub">修改端口或入口路径时，系统将联动防火墙并平滑重启跳转新地址</div>
          </div>
          <span class="badge blue mono">/{{ loaded?.entry_path || entryPath }}</span>
        </div>

        <div class="field-grid">
          <div class="field">
            <label for="ae-username">管理员用户名</label>
            <input
              id="ae-username"
              v-model="username"
              class="dk-input"
              autocomplete="username"
              placeholder="admin"
              :disabled="saving"
            />
          </div>
          <div class="field">
            <label for="ae-current-pw">当前密码（仅修改用户名时按需验证）</label>
            <input
              id="ae-current-pw"
              v-model="currentPassword"
              class="dk-input"
              type="password"
              autocomplete="current-password"
              placeholder="未修改用户名可留空"
              :disabled="saving"
            />
          </div>
        </div>

        <div class="field-grid">
          <div class="field">
            <label for="ae-port">面板监听端口</label>
            <input
              id="ae-port"
              v-model.number="listenPort"
              class="dk-input mono"
              type="number"
              min="10000"
              max="65535"
              :disabled="saving"
            />
            <p class="field-hint">范围 10000–65535，不可使用 80 / 443 / 8443；保存后自动同步防火墙放行。</p>
          </div>
          <div class="field">
            <label for="ae-entry">面板入口路径</label>
            <input
              id="ae-entry"
              v-model="entryPath"
              class="dk-input mono"
              placeholder="例如 a8k3m9p2"
              :disabled="saving"
            />
            <p class="field-hint">单段路径名（不含斜杠或空格），修改后会生成新访问地址并倒计时切换。</p>
          </div>
        </div>
      </div>

      <div class="settings-panel-box">
        <div class="settings-box-head">
          <div>
            <div class="settings-box-title">域名绑定与 IP 直连策略</div>
            <div class="card-sub">绑定域名后可关闭 IP + 自签端口直连，仅保留域名入口</div>
          </div>
          <span
            class="badge"
            :class="openIPRemainingMinutes > 0 ? 'warn' : ipDirectMode === 'closed' ? 'ok' : 'blue'"
          >
            {{
              openIPRemainingMinutes > 0
                ? `临时开放 (${openIPRemainingMinutes} 分钟)`
                : ipDirectMode === 'closed'
                  ? '仅域名访问'
                  : 'IP 直连开放中'
            }}
          </span>
        </div>

        <div class="field">
          <label for="ae-domain">面板绑定域名（选填）</label>
          <input
            id="ae-domain"
            v-model="boundDomain"
            class="dk-input mono"
            placeholder="例如 panel.example.com（只填域名，不含 https:// 与端口）"
            :disabled="saving"
          />
          <p class="field-hint">请在「网站与证书」完成反代或 DNS 解析后填写；清空域名时会自动恢复允许 IP 直连。</p>
        </div>

        <div class="field">
          <label>IP + 自签端口直连访问</label>
          <div class="form-actions">
            <button
              class="btn"
              :class="{ 'btn-primary': ipDirectMode === 'open' }"
              type="button"
              :disabled="saving"
              @click="toggleIPDirect('open')"
            >
              保持开放（允许 IP 直连）
            </button>
            <button
              class="btn"
              :class="{ 'btn-primary': ipDirectMode === 'closed' }"
              type="button"
              :disabled="saving || !canDisableIPDirect"
              @click="toggleIPDirect('closed')"
            >
              关闭 IP 直连（仅限域名访问）
            </button>
          </div>

          <div v-if="!canDisableIPDirect" class="alert-inline" style="margin-top: 6px">
            <span>防呆保护：尚未绑定面板正式域名，禁止关闭 IP 直连访问，以免导致无法进入面板。</span>
          </div>
          <div v-else-if="ipDirectMode === 'closed'" class="alert-inline info" style="margin-top: 6px">
            <span>
              已选择关闭 IP 直连。若后续域名解析或证书异常，可在服务器 SSH 执行
              <code class="mono">sudo vps_openip</code> 临时开放原 IP + 端口 + 入口路径（默认 30 分钟，到期自动关闭）。
            </span>
          </div>
        </div>
      </div>

      <div class="form-actions">
        <button class="btn btn-primary" type="submit" :disabled="saving">
          {{ saving ? t.common.saving : '保存账号与入口设置' }}
        </button>
        <button class="btn" type="button" :disabled="saving" @click="load">重新读取</button>
      </div>
    </form>

    <!-- 平滑改端口 / 入口倒计时弹窗 -->
    <el-dialog
      v-model="switchModalVisible"
      title="面板入口已更新 · 即将平滑跳转"
      width="500px"
      :close-on-click-modal="false"
      @close="clearCountdown"
    >
      <div class="form-stack">
        <p class="field-hint" style="color: var(--text-2)">
          新端口 / 入口路径已写入并正在重启服务。请先复制并保存下方新访问地址，避免迷路：
        </p>

        <div class="entry-highlight-box">
          <span class="card-sub">新的面板完整访问地址</span>
          <div class="entry-url-text">{{ newUrl }}</div>
          <div class="form-actions">
            <button class="btn btn-sm" type="button" @click="copyNewUrl">
              {{ urlCopied ? '已复制新地址' : '一键复制新地址' }}
            </button>
          </div>
        </div>

        <div class="alert-inline info">
          <span>将于 <strong class="mono">{{ countdown }}</strong> 秒后自动跳转到新地址…</span>
        </div>
      </div>

      <template #footer>
        <button class="btn" type="button" @click="switchModalVisible = false; clearCountdown()">留在当前页</button>
        <button class="btn btn-primary" type="button" @click="jumpNow">立即前往新地址</button>
      </template>
    </el-dialog>
  </div>
</template>
