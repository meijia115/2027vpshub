<script setup lang="ts">
import { ref } from 'vue'
import type { SessionOverview } from '../types'
import AccountEntryTab from '../components/settings/AccountEntryTab.vue'
import LoginSecurityTab from '../components/settings/LoginSecurityTab.vue'
import FirewallTab from '../components/settings/FirewallTab.vue'
import SmtpTab from '../components/settings/SmtpTab.vue'

type SettingsTab = 'account' | 'security' | 'firewall' | 'smtp'

defineProps<{
  session: SessionOverview
}>()

const emit = defineEmits<{
  signedOut: [message: string]
  sessionChanged: [session: SessionOverview]
  activity: []
}>()

const activeTab = ref<SettingsTab>('account')
</script>

<template>
  <section class="view">
    <div class="card">
      <div class="card-hd">
        <div class="card-title">系统设置</div>
        <span class="card-sub">账号入口 · 登录安全 · 防火墙 · 邮件通知</span>
      </div>
      <div class="card-bd" style="display: flex; flex-direction: column; gap: 12px">
        <div class="subtabs" role="tablist" aria-label="系统设置分组">
          <button
            class="subtab"
            :class="{ 'is-active': activeTab === 'account' }"
            type="button"
            role="tab"
            @click="activeTab = 'account'"
          >
            账号与入口
          </button>
          <button
            class="subtab"
            :class="{ 'is-active': activeTab === 'security' }"
            type="button"
            role="tab"
            @click="activeTab = 'security'"
          >
            登录安全
          </button>
          <button
            class="subtab"
            :class="{ 'is-active': activeTab === 'firewall' }"
            type="button"
            role="tab"
            @click="activeTab = 'firewall'"
          >
            防火墙
          </button>
          <button
            class="subtab"
            :class="{ 'is-active': activeTab === 'smtp' }"
            type="button"
            role="tab"
            @click="activeTab = 'smtp'"
          >
            邮件通知
          </button>
        </div>

        <AccountEntryTab
          v-if="activeTab === 'account'"
          @signed-out="emit('signedOut', $event)"
          @session-changed="emit('sessionChanged', $event)"
          @activity="emit('activity')"
        />
        <LoginSecurityTab
          v-else-if="activeTab === 'security'"
          :session="session"
          @signed-out="emit('signedOut', $event)"
          @session-changed="emit('sessionChanged', $event)"
          @activity="emit('activity')"
        />
        <FirewallTab
          v-else-if="activeTab === 'firewall'"
          @signed-out="emit('signedOut', $event)"
          @activity="emit('activity')"
        />
        <SmtpTab
          v-else
          @signed-out="emit('signedOut', $event)"
          @activity="emit('activity')"
        />
      </div>
    </div>
  </section>
</template>
