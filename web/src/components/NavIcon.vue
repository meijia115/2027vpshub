<script setup lang="ts">
defineProps<{
  name: string
}>()
</script>

<template>
  <svg
    class="nav-glyph"
    viewBox="0 0 24 24"
    width="20"
    height="20"
    fill="none"
    stroke="currentColor"
    stroke-width="1.8"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
    focusable="false"
  >
    <template v-if="name === 'overview'">
      <path d="M4 10.5 12 4l8 6.5" />
      <path d="M6.5 9.5V20h11V9.5" />
      <path d="M10 20v-5h4v5" />
    </template>
    <template v-else-if="name === 'shop'">
      <path d="M5 9h14l-1 11H6L5 9Z" />
      <path d="M8.5 9V7.5a3.5 3.5 0 0 1 7 0V9" />
    </template>
    <template v-else-if="name === 'sites'">
      <circle cx="12" cy="12" r="8" />
      <path d="M4 12h16" />
      <path d="M12 4c2.4 2.2 3.6 4.9 3.6 8s-1.2 5.8-3.6 8c-2.4-2.2-3.6-4.9-3.6-8S9.6 6.2 12 4Z" />
    </template>
    <template v-else-if="name === 'proxy'">
      <path d="M4 7h8a4 4 0 0 1 4 4v6" />
      <path d="m13 14 3 3 3-3" />
      <path d="M4 12h5" />
      <path d="M4 17h6" />
    </template>
    <template v-else-if="name === 'storage'">
      <ellipse cx="12" cy="6" rx="7" ry="3" />
      <path d="M5 6v6c0 1.7 3.1 3 7 3s7-1.3 7-3V6" />
      <path d="M5 12v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6" />
    </template>
    <template v-else-if="name === 'keepalive'">
      <circle cx="12" cy="12" r="8" />
      <path d="M12 7.5V12l3 2" />
    </template>
    <template v-else-if="name === 'backups'">
      <path d="M4 8h16v11H4z" />
      <path d="M3 4h18v4H3z" />
      <path d="M9.5 12h5" />
    </template>
    <template v-else-if="name === 'security'">
      <circle cx="12" cy="12" r="3.1" />
      <path d="M12 3v2.2M12 18.8V21M3 12h2.2M18.8 12H21" />
      <path d="m5.6 5.6 1.6 1.6m9.6 9.6 1.6 1.6m0-12.8-1.6 1.6m-9.6 9.6-1.6 1.6" />
    </template>
    <circle v-else cx="12" cy="12" r="8" />
  </svg>
</template>
