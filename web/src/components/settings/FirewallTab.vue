<script setup lang="ts">
import { onMounted, ref } from 'vue'
import {
  createFirewallRule,
  deleteFirewallRule,
  errorMessage,
  getFirewallSettings,
  isUnauthorized,
} from '../../api'
import { zhCN as t } from '../../locales/zh-CN'
import type { FirewallRule, FirewallStatus } from '../../types'

const emit = defineEmits<{
  signedOut: [message: string]
  activity: []
}>()

const loading = ref(true)
const submitting = ref(false)
const deletingId = ref<number | null>(null)
const error = ref('')
const notice = ref('')
const status = ref<FirewallStatus | null>(null)

const proto = ref<'tcp' | 'udp' | 'tcp+udp'>('tcp')
const portRange = ref('')
const action = ref<'allow' | 'deny'>('allow')
const comment = ref('')

async function load(): Promise<void> {
  loading.value = true
  error.value = ''
  try {
    status.value = await getFirewallSettings()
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

async function addRule(): Promise<void> {
  if (submitting.value) return
  error.value = ''
  notice.value = ''
  if (!portRange.value.trim()) {
    error.value = '请填写端口或端口范围（如 8080 或 20000:50000）。'
    return
  }
  submitting.value = true
  try {
    status.value = await createFirewallRule({
      proto: proto.value,
      port_range: portRange.value.trim(),
      action: action.value,
      comment: comment.value.trim(),
    })
    portRange.value = ''
    comment.value = ''
    notice.value = '防火墙规则已添加并生效。'
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
  } finally {
    submitting.value = false
    emit('activity')
  }
}

async function removeRule(rule: FirewallRule): Promise<void> {
  if (rule.locked || deletingId.value !== null) return
  if (!window.confirm(`确认删除 ${rule.proto.toUpperCase()} ${rule.port_range} 规则？`)) return
  deletingId.value = rule.id
  error.value = ''
  notice.value = ''
  try {
    status.value = await deleteFirewallRule(rule.id)
    notice.value = '防火墙规则已删除。'
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
  } finally {
    deletingId.value = null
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

    <div class="settings-panel-box">
      <div class="settings-box-head">
        <div>
          <div class="settings-box-title">端口防火墙规则</div>
          <div class="card-sub">
            防锁死保护：当前 SSH 端口 (<span class="mono">{{ status?.ssh_port ?? '--' }}</span>) 与面板端口
            (<span class="mono">{{ status?.panel_port ?? '--' }}</span>) 已自动锁定，禁止误删或封禁
          </div>
        </div>
        <div class="form-actions">
          <span class="badge" :class="status?.active ? 'ok' : ''">
            后端：{{ status?.backend || '检测中' }}{{ status?.active ? ' · 已启用' : '' }}
          </span>
          <button class="btn btn-sm" type="button" :disabled="loading" @click="load">{{ t.common.refresh }}</button>
        </div>
      </div>

      <form class="form-stack" novalidate @submit.prevent="addRule">
        <div class="field-grid-3" style="grid-template-columns: 120px 160px 120px 1fr auto">
          <div class="field">
            <label for="fw-proto">协议</label>
            <select id="fw-proto" v-model="proto" class="dk-select" :disabled="submitting">
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="tcp+udp">TCP + UDP</option>
            </select>
          </div>
          <div class="field">
            <label for="fw-port">端口 / 范围</label>
            <input
              id="fw-port"
              v-model="portRange"
              class="dk-input mono"
              placeholder="443 或 20000:50000"
              :disabled="submitting"
            />
          </div>
          <div class="field">
            <label for="fw-action">策略</label>
            <select id="fw-action" v-model="action" class="dk-select" :disabled="submitting">
              <option value="allow">放行</option>
              <option value="deny">封禁</option>
            </select>
          </div>
          <div class="field">
            <label for="fw-comment">用途备注</label>
            <input
              id="fw-comment"
              v-model="comment"
              class="dk-input"
              placeholder="例如 HTTP 引导 / 自定义服务"
              :disabled="submitting"
            />
          </div>
          <div class="field" style="justify-content: flex-end">
            <button class="btn btn-primary" type="submit" :disabled="submitting" style="height: 32px">
              {{ submitting ? '添加中…' : '+ 添加规则' }}
            </button>
          </div>
        </div>
      </form>

      <table class="tbl">
        <thead>
          <tr>
            <th>协议</th>
            <th>端口 / 范围</th>
            <th>策略</th>
            <th>用途备注</th>
            <th>保护状态</th>
            <th style="text-align: right">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-if="loading && !status">
            <td colspan="6" style="color: var(--muted); text-align: center">正在读取防火墙规则…</td>
          </tr>
          <tr v-else-if="!status || status.rules.length === 0">
            <td colspan="6" style="color: var(--muted); text-align: center">暂无规则记录</td>
          </tr>
          <tr v-for="rule in status?.rules || []" :key="rule.id">
            <td class="mono">{{ rule.proto.toUpperCase() }}</td>
            <td class="mono"><strong>{{ rule.port_range }}</strong></td>
            <td>
              <span class="badge" :class="rule.action === 'allow' ? 'ok' : 'err'">
                {{ rule.action === 'allow' ? '放行' : '封禁' }}
              </span>
            </td>
            <td style="color: var(--muted)">{{ rule.comment || '-' }}</td>
            <td>
              <span v-if="rule.locked" class="badge blue">防失联锁定</span>
              <span v-else class="card-sub">普通规则</span>
            </td>
            <td style="text-align: right">
              <button
                class="btn btn-sm btn-danger"
                type="button"
                :disabled="rule.locked || deletingId === rule.id"
                :title="rule.locked ? 'SSH 与面板端口受防锁死保护，不可删除' : '删除此规则'"
                @click="removeRule(rule)"
              >
                {{ rule.locked ? '已锁定' : deletingId === rule.id ? '删除中…' : '删除' }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
