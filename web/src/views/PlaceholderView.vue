<script setup lang="ts">
import { computed } from 'vue'
import { zhCN as t } from '../locales/zh-CN'
import type { NavViewKey } from './HomeView.vue'

type PlaceholderKey = Exclude<NavViewKey, 'home' | 'settings'>

const props = defineProps<{
  view: PlaceholderKey
}>()

const emit = defineEmits<{
  backHome: []
}>()

const info = computed(() => t.placeholders[props.view])
</script>

<template>
  <section class="view">
    <div class="card">
      <div class="card-hd">
        <div class="card-title">{{ info.title }}</div>
        <span class="badge">{{ info.badge }}</span>
      </div>
      <div class="card-bd" style="display: flex; flex-direction: column; gap: 12px">
        <div style="color: var(--muted); line-height: 1.8">
          {{ info.desc }}
        </div>
        <div class="form-actions">
          <button class="btn btn-sm" type="button" @click="emit('backHome')">返回首页概览</button>
        </div>
      </div>
    </div>
  </section>
</template>
