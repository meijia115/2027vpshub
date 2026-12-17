<script setup lang="ts">
import { onMounted, ref } from 'vue'
import {
  errorMessage,
  getSmtpSettings,
  isUnauthorized,
  sendTestSmtpEmail,
  updateSmtpSettings,
} from '../../api'
import { zhCN as t } from '../../locales/zh-CN'
import type { EventToggles, UpdateSmtpRequest } from '../../types'

const emit = defineEmits<{
  signedOut: [message: string]
  activity: []
}>()

const loading = ref(true)
const saving = ref(false)
const testing = ref(false)
const error = ref('')
const notice = ref('')

const enabled = ref(false)
const host = ref('')
const port = ref(465)
const tlsMode = ref<'tls' | 'starttls' | 'none'>('tls')
const username = ref('')
const password = ref('')
const hasPassword = ref(false)
const from = ref('')
const to = ref('')
const events = ref<EventToggles>({
  login_alert: false,
  bruteforce_alert: true,
  service_crash: true,
  openip_alert: true,
  disk_low: true,
  traffic_warn: true,
  backup_failed: true,
})

function buildPayload(): UpdateSmtpRequest {
  return {
    enabled: enabled.value,
    host: host.value.trim(),
    port: Number(port.value) || 465,
    tls_mode: tlsMode.value,
    username: username.value.trim(),
    password: password.value || undefined,
    from: from.value.trim(),
    to: to.value.trim(),
    events: {
      ...events.value,
      backup_failed: true,
    },
  }
}

async function load(): Promise<void> {
  loading.value = true
  error.value = ''
  try {
    const data = await getSmtpSettings()
    enabled.value = data.enabled
    host.value = data.host
    port.value = data.port || 465
    tlsMode.value = data.tls_mode || 'tls'
    username.value = data.username
    hasPassword.value = data.has_password
    password.value = ''
    from.value = data.from
    to.value = data.to
    events.value = {
      ...data.events,
      backup_failed: true,
    }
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

async function save(): Promise<void> {
  if (saving.value) return
  error.value = ''
  notice.value = ''
  saving.value = true
  try {
    const saved = await updateSmtpSettings(buildPayload())
    hasPassword.value = saved.has_password
    password.value = ''
    events.value = { ...saved.events, backup_failed: true }
    notice.value = saved.enabled ? 'SMTP 与邮件告警配置已保存并启用。' : 'SMTP 与邮件告警配置已保存。'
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

async function sendTest(): Promise<void> {
  if (testing.value) return
  error.value = ''
  notice.value = ''
  testing.value = true
  try {
    const res = await sendTestSmtpEmail(buildPayload())
    notice.value = res.message || '测试邮件已发送，请检查收件箱。'
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
  } finally {
    testing.value = false
    emit('activity')
  }
}

onMounted(() => {
  void load()
})
</script>

<template>
  <div class="section-stack">
    <div v-if="error" class="alert-inline err">{{ error }}</div>
    <div v-if="notice" class="alert-inline ok">{{ notice }}</div>

    <div v-if="loading" class="card-sub" style="padding: 16px 0">正在加载邮件通知设置…</div>

    <form v-else class="section-stack" novalidate @submit.prevent="save">
      <div class="settings-panel-box">
        <div class="settings-box-head">
          <div>
            <div class="settings-box-title">SMTP 发信服务器</div>
            <div class="card-sub">支持 QQ、163、Gmail、企业邮与 Resend 等标准 SMTP 服务</div>
          </div>
          <label style="display: inline-flex; align-items: center; gap: 6px; font-size: 12px; cursor: pointer">
            <input v-model="enabled" type="checkbox" :disabled="saving" />
            <span>启用邮件通知</span>
          </label>
        </div>

        <div class="field-grid-3">
          <div class="field">
            <label for="smtp-host">SMTP 服务器</label>
            <input
              id="smtp-host"
              v-model="host"
              class="dk-input mono"
              placeholder="例如 smtp.qq.com"
              :disabled="saving"
            />
          </div>
          <div class="field">
            <label for="smtp-port">端口</label>
            <input
              id="smtp-port"
              v-model.number="port"
              class="dk-input mono"
              type="number"
              min="1"
              max="65535"
              :disabled="saving"
            />
          </div>
          <div class="field">
            <label for="smtp-tls">加密方式</label>
            <select id="smtp-tls" v-model="tlsMode" class="dk-select" :disabled="saving">
              <option value="tls">SSL / TLS（默认 465）</option>
              <option value="starttls">STARTTLS（默认 587）</option>
              <option value="none">不加密（仅内网调试）</option>
            </select>
          </div>
        </div>

        <div class="field-grid">
          <div class="field">
            <label for="smtp-user">SMTP 账号</label>
            <input
              id="smtp-user"
              v-model="username"
              class="dk-input mono"
              placeholder="通常与发件邮箱一致"
              :disabled="saving"
            />
          </div>
          <div class="field">
            <label for="smtp-pass">密码 / 授权码</label>
            <input
              id="smtp-pass"
              v-model="password"
              class="dk-input"
              type="password"
              :placeholder="hasPassword ? '已加密保存，留空则保持原密码' : '输入 SMTP 密码或授权码'"
              :disabled="saving"
            />
          </div>
        </div>

        <div class="field-grid">
          <div class="field">
            <label for="smtp-from">发件人邮箱</label>
            <input
              id="smtp-from"
              v-model="from"
              class="dk-input mono"
              type="email"
              placeholder="noreply@example.com"
              :disabled="saving"
            />
          </div>
          <div class="field">
            <label for="smtp-to">接收告警邮箱</label>
            <input
              id="smtp-to"
              v-model="to"
              class="dk-input mono"
              type="email"
              placeholder="admin@example.com"
              :disabled="saving"
            />
          </div>
        </div>

        <div class="form-actions">
          <button class="btn btn-primary" type="submit" :disabled="saving || testing">
            {{ saving ? t.common.saving : '保存邮件配置' }}
          </button>
          <button class="btn" type="button" :disabled="saving || testing" @click="sendTest">
            {{ testing ? '发送测试中…' : '发送测试邮件' }}
          </button>
        </div>
      </div>

      <div class="settings-panel-box">
        <div class="settings-box-head">
          <div>
            <div class="settings-box-title">告警事件开关</div>
            <div class="card-sub">按需开启通知事件；备份失败为数据底线告警，强制开启不可关闭</div>
          </div>
        </div>

        <table class="tbl">
          <tbody>
            <tr>
              <td><strong>备份失败告警</strong></td>
              <td style="color: var(--muted)">数据库或文件备份失败时立即邮件告警</td>
              <td style="text-align: right">
                <span class="badge ok" style="margin-right: 8px">必开保护</span>
                <input type="checkbox" checked disabled />
              </td>
            </tr>
            <tr>
              <td>核心服务异常崩溃 / 拉起告警</td>
              <td style="color: var(--muted)">VPS Hub / Xray / Caddy 进程异常退出时通知</td>
              <td style="text-align: right">
                <input v-model="events.service_crash" type="checkbox" :disabled="saving" />
              </td>
            </tr>
            <tr>
              <td>月流量预警 / 触发保护告警</td>
              <td style="color: var(--muted)">出站流量达到 80% / 90% / 100% 阈值时通知</td>
              <td style="text-align: right">
                <input v-model="events.traffic_warn" type="checkbox" :disabled="saving" />
              </td>
            </tr>
            <tr>
              <td>磁盘空间不足告警</td>
              <td style="color: var(--muted)">系统根目录磁盘剩余低于安全阈值时通知</td>
              <td style="text-align: right">
                <input v-model="events.disk_low" type="checkbox" :disabled="saving" />
              </td>
            </tr>
            <tr>
              <td>连续登录失败 / 爆破锁定告警</td>
              <td style="color: var(--muted)">触发登录临时锁定或人机验证拦截时通知</td>
              <td style="text-align: right">
                <input v-model="events.bruteforce_alert" type="checkbox" :disabled="saving" />
              </td>
            </tr>
            <tr>
              <td><span class="mono">vps_openip</span> 临时入口开放提醒</td>
              <td style="color: var(--muted)">通过 SSH 临时重开 IP 直连入口时通知</td>
              <td style="text-align: right">
                <input v-model="events.openip_alert" type="checkbox" :disabled="saving" />
              </td>
            </tr>
            <tr>
              <td>管理员登录成功通知</td>
              <td style="color: var(--muted)">每次成功登录面板时发送通知邮件</td>
              <td style="text-align: right">
                <input v-model="events.login_alert" type="checkbox" :disabled="saving" />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </form>
  </div>
</template>
