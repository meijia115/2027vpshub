<script setup lang="ts">
import { ref, watch } from 'vue'
import { ElDialog } from 'element-plus'
import 'element-plus/es/components/dialog/style/css'
import { errorMessage, getServiceLogs, isUnauthorized } from '../api'
import { zhCN as t } from '../locales/zh-CN'

const props = defineProps<{
  visible: boolean
  slug: string
  serviceName: string
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  signedOut: [message: string]
}>()

const loading = ref(false)
const error = ref('')
const lines = ref<string[]>([])
const copied = ref(false)

async function loadLogs(): Promise<void> {
  if (!props.slug) return
  loading.value = true
  error.value = ''
  copied.value = false
  try {
    const res = await getServiceLogs(props.slug, 200)
    lines.value = Array.isArray(res.lines) ? res.lines : []
  } catch (caught) {
    if (isUnauthorized(caught)) {
      emit('update:visible', false)
      emit('signedOut', t.panel.sessionExpired)
      return
    }
    error.value = errorMessage(caught)
  } finally {
    loading.value = false
  }
}

async function copyLogs(): Promise<void> {
  try {
    await navigator.clipboard.writeText(lines.value.join('\n'))
    copied.value = true
    window.setTimeout(() => {
      copied.value = false
    }, 2000)
  } catch {
    copied.value = false
  }
}

watch(
  () => [props.visible, props.slug] as const,
  ([vis]) => {
    if (vis) {
      void loadLogs()
    }
  },
)
</script>

<template>
  <el-dialog
    :model-value="visible"
    :title="`${serviceName || slug} · 最近 200 行日志`"
    width="760px"
    destroy-on-close
    @update:model-value="$emit('update:visible', $event)"
  >
    <div class="form-stack">
      <div class="kv-item">
        <span class="card-sub mono">journalctl -u {{ slug }} -n 200</span>
        <div class="form-actions">
          <button class="btn btn-sm" type="button" :disabled="loading || lines.length === 0" @click="copyLogs">
            {{ copied ? t.common.copied : t.common.copy }}
          </button>
          <button class="btn btn-sm btn-primary" type="button" :disabled="loading" @click="loadLogs">
            {{ loading ? '读取中…' : t.common.refresh }}
          </button>
        </div>
      </div>

      <div v-if="error" class="alert-inline err">{{ error }}</div>

      <pre v-else class="log-pre">{{ loading && lines.length === 0 ? '正在读取日志…' : lines.length > 0 ? lines.join('\n') : '暂无日志输出。' }}</pre>
    </div>

    <template #footer>
      <button class="btn" type="button" @click="$emit('update:visible', false)">{{ t.common.close }}</button>
    </template>
  </el-dialog>
</template>
