# VPS Hub

VPS Hub 是面向零代码基础用户的轻量 VPS 运维、建站与网盘控制面板。项目按 `vps_hub_v2.md`（v2.0，2026-12-17）分阶段交付，代码采用 [MIT 许可证](LICENSE)。

> **当前状态：M1（新项目骨架 + 签名发布底座）已完成，并通过首次线上发布验收（2026-12-17）。**
> 最新成功发布 `0.1.0-m1.2`：GitHub Actions 全部 6 个作业通过，Alwaysdata 主源与 GitHub Release 兜底已实际下载、验签并核对 SHA-256 与大小。详见[验证与上线验收报告](docs/M1_TEST_REPORT.md)。

`main` 已是新仓库默认分支；`m1-foundation` 保留为同一代码线的审查分支。当前 Release：<https://github.com/meijia115/2027vpshub/releases/tag/registry-v1>，最新运行：<https://github.com/meijia115/2027vpshub/actions/runs/49989782736>。

2026-12-17 已完成一次**未上线前密钥轮换**：第一把私钥在尚未配置 Secrets、尚未发布前丢失且无法恢复，旧公钥作废；当前公钥指纹（SPKI DER 的 SHA-256 前 16 位）为 `c0f641fea4698e12`。新私钥已由项目所有者离线备份、配置到 GitHub Secrets，并已清理本机临时文件；未入库、未出现在日志中，详见[验证与上线验收报告](docs/M1_TEST_REPORT.md)。

M1 只交付底座。面板目前**没有登录、2FA、权限控制或任何管理功能**，默认只监听本机 `127.0.0.1`，不能直接暴露到公网；这些安全能力属于后续里程碑。

## M1 交付了什么

- **Go 最小面板**：纯标准库、单静态二进制；启动时可选择 HTTP 或 HTTPS；提供 `GET /healthz`、极简中文首页、安全响应头、请求日志和优雅退出。
- **嵌入式前端**：Vue 3 + TypeScript 严格模式 + Vite + Element Plus；只按需引入 `ElAlert`、`ElCard`、`ElTag` 三个组件，生产资源通过 `go:embed` 放进二进制。目标 VPS 运行面板不需要 Node、pnpm、Python 或前端源码。
- **全新签名信任根**：`keys/registry_ed25519_public.pem` 是唯一公钥源，既被 Go 的 `keys` 包静态嵌入，也由 Node 签名工具读取。面板验签入口在 `internal/registry`；M1 只提供验签原语，不包含下载或自动升级。
- **签名发布流水线**：`.github/workflows/registry.yml` 构建前端和 `linux/amd64`、`linux/arm64` 面板，生成清单、Ed25519 签名、`SHA256SUMS`，先发 GitHub Release 兜底镜像，再通过显式 FTPS 上传 Alwaysdata 并回读验证，最后独立从主源 HTTPS 下载再验一次。
- **离线自动化测试**：覆盖 HTTP/HTTPS 真实监听与退出、清单字段与危险输入、原始字节签名验签、校验和、FTPS 调用顺序、上传失败、回读不一致与重试耗尽等。

## 目录说明

| 路径 | 用途 |
| --- | --- |
| `cmd/vpshub/` | Linux 面板主程序入口 |
| `internal/app/` | 路由、安全头、静态资源、HTTP/HTTPS 监听、优雅退出 |
| `internal/registry/` | 内置公钥的 Go 验签入口；后续升级逻辑的信任边界 |
| `internal/buildinfo/` | 构建时注入的版本、提交、构建时间 |
| `keys/` | 公开的 Ed25519 公钥（可公开）和内嵌入口；绝不包含私钥 |
| `web/` | Vue 前端源码、依赖锁定、Vite 配置和内嵌入口 |
| `scripts/lib/ed25519.mjs` | Node 签名/验签/密钥格式校验工具 |
| `scripts/plan_panel.py` | 生成 `vpshub` 的发布计划片段；后续各采集器在这里并行扩展 |
| `scripts/finalize_manifest.py` | 通用清单生成器：校验计划、从磁盘字节计算 SHA-256 与大小 |
| `scripts/sign_manifest.mjs`、`verify_manifest.mjs` | 对清单原始字节签名、验签 |
| `scripts/make_checksums.py` | 只为清单声明的资产、清单和签名生成 `SHA256SUMS` |
| `scripts/publish_alwaysdata.py` | 必需成功的显式 FTPS 主源上传与回读 |
| `scripts/verify_release.mjs` | 独立验证本地目录或 Alwaysdata HTTPS 上的完整发布 |
| `scripts/tests/` | Python、Node 离线测试；只用临时测试密钥和本机回环 HTTP |
| `.github/workflows/registry.yml` | 唯一发布工作流 |
| `docs/` | 工程决定（ADR）与真实验证报告 |

## 本地开发与测试

开发机需要 Go 1.27.5、Node.js 24（最低 22.12）、pnpm 11.28.5、Python 3.12。它们只用于开发和 CI，不是面板在 VPS 上的运行依赖。

前端产物不入库，因此**先构建前端，再跑 Go 测试/编译**：

```bash
cd web
pnpm install --frozen-lockfile
pnpm build
cd ..

go vet ./...
go test ./...
# 有 C 编译器的环境可再跑：go test -race ./...

python3 -m compileall -q scripts
python3 -m unittest discover -s scripts/tests -p 'test_*.py' -v
node --test scripts/tests/test_signing.mjs scripts/tests/test_release.mjs
```

本机启动 HTTP 骨架：

```bash
go run ./cmd/vpshub --listen 127.0.0.1:10443
# 另开终端
curl http://127.0.0.1:10443/healthz
# {"status":"ok","service":"vpshub","version":"0.1.0-dev"}
```

启用 HTTPS（自签证书或正式证书均可，由后续安装流程生成/管理；不要把私钥提交到仓库）：

```bash
go run ./cmd/vpshub --listen 127.0.0.1:10443 --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem
```

参数：`--listen`（默认 `127.0.0.1:10443`）、`--tls-cert`、`--tls-key`（必须成对给出，不提供则为 HTTP）、`--shutdown-timeout`（默认 `10s`）、`--version`。M1 **不监听 80/443/8443**：TCP 80 的 Go HTTP 引导入口和 ACME 验证属于二期，443 永远归 Xray、8443 归 Caddy，底座不使用这些端口。

HTTPS 模式至少 TLS 1.2，自动发送 HSTS；HTTP 模式不发送 HSTS。首页资源带 CSP、`X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy` 等响应头，前端资源带内容哈希并长期缓存，HTML 使用 `no-cache`。

## 发布契约（M1）

### 清单

`dist/deps-manifest.json` 是 UTF-8 JSON，`schema_version: 1`，字段遵循 v2.0 §6.2：

- 顶层：`schema_version`、`snapshot_tag`、`sequence`、`issued_at`、`synced_at`、`packages`。
- 每个包：`slug`、`display_name`、`repo`、`version`、`policy`、`upgrade`、`synced_at`、`assets`。
- 每个资产键是 `amd64`、`arm64` 或 `noarch`，值为 `filename`、`sha256`、`size`。
- M1 实际包含 `slug: "vpshub"`、`policy: "semver"`、`upgrade: true`，资产为两个静态 Linux 二进制。`policy` 允许 `pinned`、`latest`、`semver`，只是版本策略声明，不改变 v2.0 的升级白名单。
- 未来采集器只需产出同格式的包描述并合并进计划；安装脚本作为 `vpshub` 包的 `noarch` 资产或独立包加入，不需要改签名和上传格式。本里程碑**没有**伪造一个尚不能安装系统的安装脚本。

### 签名、校验和、上传顺序

- `deps-manifest.sig` 是 **64 字节 Ed25519 签名值的标准 Base64 单行 + LF**；签名对象是 `deps-manifest.json` 的原始字节，不是重新序列化后的 JSON。
- 签名前会先确认环境里的私钥与仓库公钥是同一对，避免“用错钥匙还发布成功”。签名结果必须先用仓库公钥验签，之后才生成 `SHA256SUMS`。
- `SHA256SUMS` 只覆盖清单实际声明的资产、`deps-manifest.json` 和 `deps-manifest.sig`，按文件名排序；`dist/` 中其他临时文件绝不会被夹带上传。
- **Alwaysdata 上传顺序**：全部资产 → `deps-manifest.sig` → `deps-manifest.json` → `SHA256SUMS`。先放新签名再放新清单，可避免客户端短暂看到“新清单 + 旧签名”；若期间读不到匹配文件，验签失败即保留旧状态。每个文件先写到同目录的隐藏临时名，再改名，并逐个通过 FTP 回读；全部结束后再经公开 HTTPS 逐个回读比对。超过重试次数仍不一致则整个工作流失败。
- `publish_alwaysdata.py` **没有跳过开关**。缺少 `ALWAYSDATA_FTP_USER` / `ALWAYSDATA_FTP_PASSWORD`、上传/改名/回读失败、公开 HTTPS 内容不一致都会以非零退出。工作流还有一个前置 `preflight` 作业，在任何发布前直接报缺少哪些 Secret；发布作业不写“失败也继续”。
- 工作流最后还有一个独立 `verify-primary` 作业：从 Alwaysdata 重新下载清单与签名，先用仓库公钥验签，再解析清单，逐个下载资产核对 SHA-256 与字节大小。这样“上传脚本自己说成功”不算数。

版本与标签：工作流版本为 `0.1.0-m1.<GitHub run_number>`（语义化预发布版本），滚动 Release 标签为 `registry-v1`，`sequence` 取发布时的 Unix 秒并依靠工作流并发组串行，保证递增。GitHub Release 是兜底镜像；M1 还没有运行时下载器，后续下载器在主源失败时必须用中文说明原因并取得用户明确同意，才可访问 GitHub，禁止静默切源。

### 签名工具的边界

`scripts/lib/ed25519.mjs` 只接受一行 Base64 的 PKCS#8 PEM 作为 `REGISTRY_SIGNING_KEY`，拒绝原始多行 PEM、错误填充、非 Ed25519 密钥和与仓库公钥不匹配的私钥。所有错误信息与日志都不会回显环境变量或密钥内容。测试只生成临时密钥，不读取真实私钥。

## GitHub 仓库配置

在 `https://github.com/meijia115/2027vpshub` → **Settings → Secrets and variables → Actions** 配置。值只能由项目所有者本人粘贴，**不要发到对话、Issue、提交、日志或截图中**。

### Secrets（三个都必需）

| 名称 | 内容 |
| --- | --- |
| `REGISTRY_SIGNING_KEY` | 全新 Ed25519 私钥 PKCS#8 PEM 的 Base64，**一整行**。不放引号、不加代码块、不加说明文字。 |
| `ALWAYSDATA_FTP_USER` | 对 Alwaysdata 站点根目录有写权限的 FTP 用户名 |
| `ALWAYSDATA_FTP_PASSWORD` | 该 FTP 用户的密码 |

### Variables（可选，留空用默认值）

| 名称 | 默认值 | 说明 |
| --- | --- | --- |
| `ALWAYSDATA_FTP_HOST` | `ftp-guitu.alwaysdata.net` | Alwaysdata 的 FTP 主机名 |
| `ALWAYSDATA_FTP_PORT` | `21` | 当前上传器实现的是**显式 FTPS（AUTH TLS / STARTTLS）**；默认 21。不要填需要隐式 TLS 的 990。 |
| `ALWAYSDATA_REMOTE_DIR` | `www` | FTP 登录目录下的相对路径，对应网站根目录；不得含 `..` 或绝对路径 |
| `PUBLIC_BASE_URL` | `https://guitu.alwaysdata.net` | 上传后公开 HTTPS 回读和独立验签的基地址；生产必须 HTTPS |

M1 的私钥内容与私钥文件位置**绝不记录在仓库中**，只在交接消息与受保护的本机临时目录出现；公开指纹与轮换记录可以入库。需要轮换密钥时，先在受保护的仓库外新建目录并用 `scripts/generate_registry_key.mjs` 生成新对，将新公钥原子替换到仓库、同步更新 Go/Node 测试里的指纹并走正常评审与发布；生成脚本拒绝覆盖已有文件，也从不打印私钥。

## 首次发布记录与后续发布

首次发布前，项目所有者已停用旧项目写入并清理旧站点、配置三个 Secrets、离线备份新私钥并明确确认。2026-12-17 首次手动派发与前两次真实发布均成功；最新 `0.1.0-m1.2` 包含 Linux amd64 空载 RSS 门禁（实测 7.64 MiB，超过 80 MiB 会让流水线失败）。

后续发布：

1. 通过评审后把代码或工作流改动推送到 `main`，或在 GitHub 仓库 `Actions → Build signed registry snapshot → Run workflow` 手动运行；同一时间只允许一个发布会话。
2. 不需要重填 Secrets；它们由 GitHub 加密保存。若轮换密钥，必须重新离线备份新私钥、更新对应测试中的公开指纹并经评审后才可发布，旧私钥按作废处理。
3. 每次检查 `preflight`、`verify`、两个 `binaries`、`publish`、`verify-primary` 全部通过；从 Alwaysdata 下载并独立验签是验收的一部分。最新状态和本次发布的原始哈希以[验证与上线验收报告](docs/M1_TEST_REPORT.md)为准。

## 工程决定与延伸阅读

- [ADR-0001：M1 签名发布底座](docs/adr/0001-m1-signed-release-foundation.md)
- [ADR-0002：M1 最小 Go 面板与低资源基线](docs/adr/0002-m1-panel-skeleton.md)
- [M1 验证与上线验收报告](docs/M1_TEST_REPORT.md)
- 需求基线：工作目录上一级的 `vps_hub_v2.md`，不在本仓库内修改。

## 许可证

本项目代码采用 [MIT License](LICENSE)。前端及构建依赖沿用各自许可证，均只用于构建期，不把第三方源码复制进本项目。
