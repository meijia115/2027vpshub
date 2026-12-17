// All user-facing M1 copy lives here. Later modules add their own namespaced
// entries instead of scattering Chinese strings across templates.
export const zhCN = {
  brand: 'VPS Hub',
  eyebrow: '轻量服务器控制面板',
  statusTag: '基础服务运行中',
  title: 'VPS Hub 已启动',
  lead: '面板的基础骨架已经就绪，可以正常打开。',
  cardEyebrow: '当前状态',
  cardTitle: '服务响应正常',
  cardDescription: '页面和健康检查由同一个 Go 程序提供，不需要额外安装运行环境。',
  statusNormal: '运行正常',
  noticeTitle: '这是一期 M1 骨架版本',
  notice:
    '目前只提供启动状态和健康检查。登录、软件商城、网站与证书等功能会在后续阶段分批交付。',
  footer: 'VPS Hub · 把复杂的服务器运维变简单',
} as const
