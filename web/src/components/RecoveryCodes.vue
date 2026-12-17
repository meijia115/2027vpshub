<script setup lang="ts">
import { computed, ref } from 'vue'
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
  <section class="form-stack" aria-labelledby="recovery-heading">
    <div id="recovery-heading" class="settings-box-title">{{ t.recovery.heading }}</div>
    <div class="alert-inline">
      <span>{{ t.recovery.description }} {{ t.recovery.warning }}</span>
    </div>
    <div class="recovery-grid" role="list" :aria-label="t.recovery.heading">
      <code v-for="code in codes" :key="code" role="listitem">{{ code }}</code>
    </div>
    <div class="form-actions">
      <button class="btn" type="button" @click="copyAll">{{ copyLabel }}</button>
      <button class="btn btn-primary" type="button" @click="$emit('saved')">{{ t.recovery.saved }}</button>
    </div>
  </section>
</template>
