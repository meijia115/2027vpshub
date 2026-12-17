<script setup lang="ts">
import { ElAlert, ElCard, ElTag } from 'element-plus'
import 'element-plus/es/components/alert/style/css'
import 'element-plus/es/components/card/style/css'
import 'element-plus/es/components/tag/style/css'
import { zhCN as t } from './locales/zh-CN'
</script>

<template>
  <div class="page">
    <header class="topbar">
      <a class="brand" href="/" :aria-label="t.brand">
        <span class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 32 32" role="presentation">
            <path d="M5 7l11 19L27 7h-5.7L16 18.3 10.7 7z" fill="currentColor" />
          </svg>
        </span>
        <span class="brand-name">{{ t.brand }}</span>
      </a>
      <span class="topbar-note">{{ t.eyebrow }}</span>
    </header>

    <main class="main">
      <section class="hero" aria-labelledby="page-title">
        <el-tag class="status-tag" type="success" effect="light" round size="large">
          <span class="tag-dot" aria-hidden="true"></span>
          {{ t.statusTag }}
        </el-tag>
        <h1 id="page-title">{{ t.title }}</h1>
        <p class="lead">{{ t.lead }}</p>
      </section>

      <el-card class="status-card" shadow="never">
        <div class="card-heading">
          <div>
            <p class="card-eyebrow">{{ t.cardEyebrow }}</p>
            <h2>{{ t.cardTitle }}</h2>
          </div>
          <span class="normal-pill">
            <span class="normal-dot" aria-hidden="true"></span>
            {{ t.statusNormal }}
          </span>
        </div>
        <p class="card-description">{{ t.cardDescription }}</p>
        <el-alert
          class="notice"
          :title="t.noticeTitle"
          :description="t.notice"
          type="info"
          :closable="false"
        />
      </el-card>
    </main>

    <footer class="footer">{{ t.footer }}</footer>
  </div>
</template>
