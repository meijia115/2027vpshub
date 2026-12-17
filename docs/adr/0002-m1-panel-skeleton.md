# ADR-0002：M1 最小 Go 面板与低资源基线

- 状态：已采纳（M1 本地实现与测试完成）
- 日期：2026-12-17
- 依据：`vps_hub_v2.md` §1.2、§2、§5、§7（一期）

## 决定

1. **运行形态**：Go 1.27 标准库 `net/http`，`CGO_ENABLED=0`、`-trimpath`、`-s -w` 构建 Linux 单二进制；Vue 生产构建通过 `web` 包的 `//go:embed all:dist` 嵌入。运行时不读取前端源码，不需要 Node、pnpm、Python 或系统 CA 包。
2. **M1 路由只做骨架**：`GET /healthz` 返回稳定 JSON `{"status":"ok","service":"vpshub","version":"..."}`；`GET /` 返回嵌入的中文首页；`/assets/{name}` 只允许单段、白名单字符的哈希静态文件；`/favicon.svg`。不做仪表盘、登录占位页或半成品管理 API。
3. **HTTP/HTTPS 与安全默认**：默认仅 `127.0.0.1:10443` 的本地 HTTP 开发模式。传 `--tls-cert` 和 `--tls-key` 后在同一监听上使用 HTTPS，最低 TLS 1.2，并发送 HSTS；缺少任一项直接启动失败。M1 不绑定 80、443、8443，不生成或管理证书；二期才在同一个 Go 程序里按红线接入 TCP 80 HTTP 引导入口，Caddy 8443 与 Xray 443 的归属性不在本阶段改变。
4. **服务器超时与退出**：`ReadHeaderTimeout=5s`、`ReadTimeout=15s`、`WriteTimeout=30s`、`IdleTimeout=60s`、最大请求头 64 KiB；收到 SIGINT/SIGTERM 后在默认 10 秒内 `Shutdown` 排空请求，超时则强制关闭并返回错误。只依赖 `context` 取消，不启用后台轮询。
5. **请求日志与错误**：结构化 `slog` 只记录方法、路径（不含查询串）、状态码、毫秒耗时；健康检查降到 Debug，避免监控刷日志。错误响应不回显内部信息；recover 中间件捕获 panic、记录不含 panic 值和请求头的日志、返回通用 500。路径由 Go 1.22+ `ServeMux` 与单段资源名校验双重约束，避免穿越和目录列表。
6. **前端按需**：Vue 3.5、TypeScript 5.9 严格模式、Vite 8、Element Plus 2.14。只从 `element-plus/es/components/...` 导入三个组件及其 CSS，不使用全量 `app.use(ElementPlus)`；中文文案集中在 `web/src/locales/zh-CN.ts`，不加载外部字体/CDN。M1 没有前端路由和管理页，保持极小构建体积。
7. **内存基线**：GitHub Actions 运行 `49989782736` 在 Ubuntu 24.04 上实际启动构建出的 Linux amd64 静态二进制，访问 `/healthz` 与 `/` 后静置 2 秒，读取 `/proc/<pid>/status`：**`VmRSS = 7824 KiB（7.64 MiB）`、`VmHWM = 7824 KiB`**，发送 `SIGTERM` 后正常优雅退出。工作流已把空闲 `VmRSS > 81920 KiB` 设为构建失败条件，目标仍为 ≤ 80 MiB，没有放宽。Windows 10 本机参考基线为工作集 9.06 MiB、峰值 9.06 MiB、私有提交 46.08 MiB（新公钥重建后的实测）；静态二进制 amd64 **7,475,360 字节**、arm64 **6,946,976 字节**，CI 确认静态链接。Linux CI 数据是骨架在托管运行器上的真实 RSS，不等同于 1C1G 真实 VPS 的完整生产压测；ARM 运行验收仍待 ARM 环境。
8. **公开密钥内置入口**：`keys` 包直接嵌入并返回公钥副本，`internal/registry` 再用它验签。测试只用临时生成的测试密钥；生产私钥从不出现在仓库、日志或测试夹具中。M1 的 `VerifyManifest` 只作为后续安装/升级的信任原语，尚未接入下载流程。

## 未做 / 边界

- 真实用户、2FA、入口路径、会话、CSRF、限流等登录能力是后续一期内容；当前骨架**不可公网裸露**。
- M1 的 HTTP 模式直接提供本地面板，并不是正式的公网入口。正式 TCP 80 引导入口（只做跳转和 `/.well-known/acme-challenge/`）严格留到二期按 v2.0 实现，本阶段未偷跑也不申请证书。
- 没有安装脚本、systemd 单元、Xray/Caddy 配置，因此 M1 只证明“新项目能安全构建、签名、发布并被验证”的底座和可运行最小面板，不代表一期完整完成。
