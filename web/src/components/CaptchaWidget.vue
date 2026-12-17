<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'

declare global {
  interface Window {
    turnstile?: {
      render: (container: HTMLElement, opts: Record<string, unknown>) => string
      reset: (widgetId?: string) => void
      remove: (widgetId?: string) => void
    }
    grecaptcha?: {
      ready: (cb: () => void) => void
      render: (container: HTMLElement, opts: Record<string, unknown>) => number
      reset: (widgetId?: number) => void
    }
  }
}

const props = defineProps<{
  provider: 'turnstile' | 'recaptcha' | ''
  siteKey: string
  disabled?: boolean
}>()

const emit = defineEmits<{
  token: [value: string]
  error: [message: string]
}>()

const containerRef = ref<HTMLElement | null>(null)
const statusText = ref('')
const loadError = ref('')
let turnstileId: string | null = null
let recaptchaId: number | null = null
let mounted = true

function cleanup(): void {
  if (turnstileId !== null && window.turnstile) {
    try {
      window.turnstile.remove(turnstileId)
    } catch {}
    turnstileId = null
  }
  if (recaptchaId !== null && window.grecaptcha) {
    try {
      window.grecaptcha.reset(recaptchaId)
    } catch {}
    recaptchaId = null
  }
  if (containerRef.value) {
    containerRef.value.innerHTML = ''
  }
}

function loadScript(src: string, id: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const existing = document.getElementById(id) as HTMLScriptElement | null
    if (existing) {
      if (existing.dataset.loaded === '1') {
        resolve()
        return
      }
      existing.addEventListener('load', () => resolve(), { once: true })
      existing.addEventListener('error', () => reject(new Error('load failed')), { once: true })
      return
    }
    const script = document.createElement('script')
    script.id = id
    script.src = src
    script.async = true
    script.defer = true
    script.addEventListener('load', () => {
      script.dataset.loaded = '1'
      resolve()
    })
    script.addEventListener('error', () => {
      reject(new Error('script blocked or network error'))
    })
    document.head.appendChild(script)
  })
}

async function renderWidget(): Promise<void> {
  cleanup()
  emit('token', '')
  loadError.value = ''
  if (!props.provider || !props.siteKey.trim()) {
    statusText.value = ''
    return
  }

  statusText.value =
    props.provider === 'turnstile'
      ? '正在加载 Cloudflare Turnstile 验证组件…'
      : '正在加载 Google reCAPTCHA 验证组件…'

  try {
    if (props.provider === 'turnstile') {
      await loadScript(
        'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',
        'vpshub-turnstile-sdk',
      )
      if (!mounted || !containerRef.value || !window.turnstile) return
      statusText.value = ''
      turnstileId = window.turnstile.render(containerRef.value, {
        sitekey: props.siteKey.trim(),
        theme: 'dark',
        callback: (token: string) => {
          loadError.value = ''
          emit('token', token)
        },
        'expired-callback': () => emit('token', ''),
        'error-callback': () => {
          emit('token', '')
          loadError.value = 'Turnstile 验证加载失败，请检查 Site Key 或网络连通性。'
          emit('error', loadError.value)
        },
      })
    } else if (props.provider === 'recaptcha') {
      await loadScript(
        'https://www.google.com/recaptcha/api.js?render=explicit',
        'vpshub-recaptcha-sdk',
      )
      if (!mounted || !containerRef.value || !window.grecaptcha) return
      window.grecaptcha.ready(() => {
        if (!mounted || !containerRef.value || !window.grecaptcha) return
        statusText.value = ''
        recaptchaId = window.grecaptcha.render(containerRef.value, {
          sitekey: props.siteKey.trim(),
          theme: 'dark',
          callback: (token: string) => {
            loadError.value = ''
            emit('token', token)
          },
          'expired-callback': () => emit('token', ''),
          'error-callback': () => {
            emit('token', '')
            loadError.value = 'reCAPTCHA 验证加载失败，请检查 Site Key 或网络连通性。'
            emit('error', loadError.value)
          },
        })
      })
    }
  } catch {
    if (!mounted) return
    statusText.value = ''
    loadError.value = '人机验证脚本未能加载（可能因离线或安全策略限制），请确认网络与 Site Key 后重试。'
    emit('error', loadError.value)
  }
}

function reset(): void {
  emit('token', '')
  if (props.provider === 'turnstile' && turnstileId !== null && window.turnstile) {
    window.turnstile.reset(turnstileId)
  } else if (props.provider === 'recaptcha' && recaptchaId !== null && window.grecaptcha) {
    window.grecaptcha.reset(recaptchaId)
  } else {
    void renderWidget()
  }
}

defineExpose({ reset, reload: renderWidget })

watch(
  () => [props.provider, props.siteKey] as const,
  () => {
    void renderWidget()
  },
)

onMounted(() => {
  void renderWidget()
})

onBeforeUnmount(() => {
  mounted = false
  cleanup()
})
</script>

<template>
  <div class="captcha-slot" :data-provider="provider || 'none'">
    <div class="captcha-slot-head">
      <span>{{ provider === 'turnstile' ? 'Cloudflare Turnstile' : provider === 'recaptcha' ? 'Google reCAPTCHA' : '人机验证' }}</span>
      <button v-if="provider && siteKey" class="btn btn-sm" type="button" :disabled="disabled" @click="renderWidget">
        重载验证
      </button>
    </div>
    <div ref="containerRef" />
    <div v-if="statusText" class="field-hint">{{ statusText }}</div>
    <div v-if="loadError" class="field-hint" style="color: var(--red)">{{ loadError }}</div>
  </div>
</template>
