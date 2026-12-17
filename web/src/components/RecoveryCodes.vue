<script setup lang="ts">
import { computed, ref } from 'vue'
import { ElAlert, ElButton } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/button/style/css'
import { zhCN as t } from '../locales/zh-CN'

const props = defineProps<{
  codes: string[]
}>()

defineEmits<{
  saved: []
}>()

const copyState = ref<'idle' | 'copied' | 'failed'>('idle')
const copyLabel = computed(() => {
  if (copyState.value === 'copied') return t.recovery.copied
  if (copyState.value === 'failed') return t.recovery.copyFailed
  return t.recovery.copyAll
})

async function copyAll(): Promise<void> {
  try {
    if (!navigator.clipboard) {
      throw new Error('clipboard unavailable')
    }
    await navigator.clipboard.writeText(props.codes.join('\n'))
    copyState.value = 'copied'
  } catch {
    copyState.value = 'failed'
  }
}
</script>

<template>
  <section class="recovery-panel" aria-labelledby="recovery-heading">
    <div class="section-heading">
      <p class="eyebrow">{{ t.totp.heading }}</p>
      <h3 id="recovery-heading">{{ t.recovery.heading }}</h3>
    </div>
    <el-alert
      :title="t.recovery.description"
      :description="t.recovery.warning"
      type="warning"
      :closable="false"
    />
    <div class="recovery-grid" role="list" :aria-label="t.recovery.heading">
      <code v-for="code in codes" :key="code" role="listitem">{{ code }}</code>
    </div>
    <div class="recovery-actions">
      <el-button size="large" @click="copyAll">{{ copyLabel }}</el-button>
      <el-button type="primary" size="large" @click="$emit('saved')">{{ t.recovery.saved }}</el-button>
    </div>
  </section>
</template>
