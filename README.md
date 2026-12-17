# VPS Hub

VPS Hub 是面向零代码基础用户的轻量 VPS 运维、建站与网盘控制面板。项目按 `vps_hub_v2.md`（v2.0，2026-12-17）分阶段交付，代码采用 [MIT 许可证](LICENSE)。

> **当前状态：M2（面板安全基座与管理员登录）已于 2026-12-17 完成合并、发布和独立上线验收，验收结论：通过。最新线上版本 `0.2.0-m2.3`，Alwaysdata 主源与 GitHub Release 兜底均已发布；从主源实际下载的清单、签名、校验和与双架构二进制全部通过验签、SHA-256 和大小核对。M3 尚未开始。**
>
> M2 发布提交为 `7a718138ea56366f0c9afff8d655537a1a02140c`（保留审查历史的非快进合并提交），发布运行 [49999424073](https://github.com/meijia115/2027vpshub/actions/runs/49999424073) 的六个作业全部 success：preflight、verify（含 race）、amd64/arm64 两个静态二进制、签名与 GitHub 兜底、Alwaysdata 强制上传回读，以及独立 `verify-primary`。独立下载验收见 [M2 验证与交付报告](docs/M2_TEST_REPORT.md) 第 8 节。
>
> M2 设计与资源证据：[ADR-0003](docs/adr/0003-m2-auth-security-foundation.md)；只读评审 CI [49997865752](https://github.com/meijia115/2027vpshub/actions/runs/49997865752) 的 Linux amd64 空载 RSS 实测 **32,160 KiB（31.41 MiB）**，低于未放宽的 80 MiB 门禁，竞态测试通过。历史审查分支仍保留：<https://github.com/meijia115/2027vpshub/tree/m2-auth-foundation>。

## M2 交付了什么

- **本机显式初始化**：`vpshub init` 创建全新数据目录和管理员；没有默认账号或默认密码可供直接使用。交互式密码输入不回显，自动化用 `--password-stdin`；密码只存 Argon2id 哈希。入口路径留空则生成 144 位随机路径。
- **持久化安全状态**：纯 Go 嵌入式 SQLite（`modernc.org/sqlite`）、版本化迁移和 SQL 校验和、事务回滚、迁移前一致性备份、私有限制文件权限；`master.key` 与 `panel.db` 分开保存。TOTP 密钥用 AES-256-GCM 加密，恢复码只存带主密钥的 HMAC 摘要。
- **管理员认证**：Argon2id（`m=19456 KiB,t=2,p=1`，最多 2 个并发派生）+ 恒定时间验证；未知账号也走 dummy 验证，错误提示不暴露账号是否存在。修改密码撤销所有旧会话。
- **会话与请求防护**：256 位随机服务端会话（数据库只存 SHA-256）、`HttpOnly`/`SameSite=Strict`/限定 Path 的 Cookie（HTTPS 时 `Secure`）、登录总是换新会话、空闲/绝对过期、退出/改密/关闭 2FA 后服务端失效。所有写 API 统一校验同源 `Origin`/`Referer` 与 CSRF（预认证登录用签名 double-submit，已认证用服务端派生 token）；JSON-only、无 CORS、无外部 CDN。
- **入口与匿名面**：根路径 `GET /` 返回 404；登录页面、API 只在配置的随机/自定义 `/<入口>/` 下。匿名只开放必要静态资源、健康检查、入口首页与登录两步；其余 API（包括未知路径）未认证一律 401。
- **防爆破与审计**：账号+来源、账号全局、来源全局三层临时锁定，自动过期不永久锁死；成功/失败/锁定/改密/2FA 变更/恢复码使用/退出写 SQLite 审计与结构化日志，日志不记录密码、Cookie、Token、TOTP 密钥/动态码或恢复码；路径日志用 `/{entry}` 脱敏。保留可插拔 `AlertSink` 事件接口，M2 不实现 SMTP。
- **TOTP 二步验证**：RFC 6238 兼容（6 位、30 秒、SHA-1、±1 步长）；未确认的待绑定状态不算启用、不影响密码登录；确认成功才启用并一次性展示 10 个恢复码；记录已用步长防重放；恢复码单次使用并显示剩余数量；重新生成使旧码全部失效；关闭/重新生成/改密均要求重新验证。`Service.EmergencyResetTOTP` 是留给未来 `vps_reset` 的本机特权接口，**没有任何 HTTP 路由**。
- **中文最小界面**：登录页、密码 + 动态码/恢复码两步登录、受保护的最小欢迎与安全状态页、修改密码、TOTP 扫码/手动密钥绑定、一次性恢复码、重新生成恢复码、关闭 2FA。延续 M1 干净中文风格，Element Plus 组件按需引入，二维码由后端本地生成，无外部字体/CDN/统计脚本。

**M2 明确未做**：一键安装脚本、systemd 单元、证书生成、80/443/8443 监听、Xray/Caddy、网站/代理/网盘/保活/备份/商城/在线升级、SMTP、Captcha、完整 `vps_openip` / `vps_reset` CLI、网页修改账号/入口/会话策略界面。以上属于后续阶段；M2 仍默认只监听 `127.0.0.1:10443`，当前不应直接公网裸露。

## M2 本地使用

开发机需要 Go 1.27.5、Node.js 24（最低 22.12）、pnpm 11.28.5、Python 3.12；它们只用于开发和 CI，不是面板在目标 VPS 上的运行依赖。

```bash
cd web
pnpm install --frozen-lockfile
pnpm build
cd ..

# Windows 下输出名可用 vpshub.exe；以下为 Linux/macOS 写法
go build -o vpshub ./cmd/vpshub

# 数据目录必须尚不存在；终端会提示两次输入密码，输入不回显
./vpshub init --data-dir /tmp/vpshub-data --username admin --entry-path my-local-entry-123

# 启动后打开初始化输出中打印的入口地址；默认只监听本机回环
./vpshub serve --data-dir /tmp/vpshub-data --listen 127.0.0.1:10443
```

- 入口留空（不传 `--entry-path`）会生成 24 字符随机入口并在初始化输出中打印一次；请像密码一样保管，不要贴到公开场合。
- 也可用 `--password-stdin` 从标准输入读取一行密码供自动化/测试使用，不要把真实密码写在命令参数或 Shell 历史中。
- 可选安全策略（均有安全默认值，超出允许范围会在初始化时拒绝，不创建任何数据）：`--idle-timeout`（默认 30m，5m–24h）、`--absolute-timeout`（默认 12h，1h–7d）、`--lockout-threshold`（默认 5，2–20）、`--lockout-duration`（默认 15m）、`--failure-window`（默认 15m）、`--max-otp-attempts`（默认 5，3–10）。
- 重复运行 `init` 或指向已有目录会被拒绝，不会覆盖原有管理员/数据。服务启动时如果缺少 `master.key` 会直接失败，不会自动重新生成。
- 本地 HTTPS 可显式传 `--tls-cert` 与 `--tls-key`（必须成对）。M2 **不生成/管理证书、不监听 80/443/8443**；HTTPS 模式下会话/预认证/挑战 Cookie 自动带 `Secure`，并发送 HSTS；普通 HTTP 仅用于回环开发测试。

健康检查与边界可手工验证：

```bash
curl -i http://127.0.0.1:10443/healthz          # 200，no-store，不含敏感信息
curl -i http://127.0.0.1:10443/                # 404，不暴露登录界面
curl -i http://127.0.0.1:10443/<入口>/           # 200，中文登录 SPA
curl -i http://127.0.0.1:10443/<入口>/api/session # 未登录：401
```

匿名端点与受保护端点清单、Cookie/CSRF/限速/TOTP 防重放设计见 [ADR-0003](docs/adr/0003-m2-auth-security-foundation.md)。

## 本地开发与测试（M2）

先构建前端，再跑 Go 测试（Go 通过 `go:embed` 嵌入 `web/dist`）：

```bash
cd web
pnpm install --frozen-lockfile
pnpm build
cd ..

gofmt -l cmd internal keys web/embed.go
go vet ./...
go test -count=1 ./...
# 有 C 编译器的环境：go test -race -count=1 ./...

python3 -m compileall -q scripts
python3 -m unittest discover -s scripts/tests -p 'test_*.py' -v
node --test scripts/tests/test_signing.mjs scripts/tests/test_release.mjs
```

本机 Windows 验证环境没有 C 编译器，`-race` 由 Linux CI（`m2-checks.yml`、`registry.yml` 的 verify 作业）运行并通过，结果记录在 [M2 验证报告](docs/M2_TEST_REPORT.md)。测试只用临时数据目录、临时密码/测试密钥与本机回环服务，不读取任何真实签名私钥、FTP 账密或生产数据。

## 目录说明

| 路径 | 用途 |
| --- | --- |
| `cmd/vpshub/` | 面板入口：`init` 本机初始化、`serve` 监听/优雅退出、`version` |
| `internal/store/` | SQLite 打开/PRAGMA、私有限制、版本化迁移与迁移前一致性备份 |
| `internal/vault/` | 0600 主密钥创建/读取、AES-256-GCM、域分离 HMAC |
| `internal/auth/` | 口令/策略、会话、CSRF 预认证、限速审计、TOTP/恢复码与本机应急接口 |
| `internal/app/` | HTTP 路由、同源/CSRF 中间件、Cookie、静态资源、安全响应头、脱敏日志 |
| `internal/registry/`、`keys/` | M1 签名公钥内嵌与验签原语（未改） |
| `web/` | Vue 3 + TypeScript 严格模式 + Vite + Element Plus 源码与 `embed` 入口 |
| `docs/adr/0001…0002`、`docs/M1_TEST_REPORT.md` | M1 发布底座/骨架/线上验收历史记录（M1 报告的当时证据不变，顶部仅加 M2 后续状态注记） |
| `docs/adr/0003-m2-auth-security-foundation.md`、`docs/M2_TEST_REPORT.md` | M2 设计决定、依赖与资源/测试/验收报告 |
| `.github/workflows/registry.yml` | 唯一发布工作流：只更新 M2 版本前缀与冒烟初始化步骤，验签/Alwaysdata 强制逻辑/RSS 门禁未变；在 `main` 的发布路径变化时触发，审查分支与纯文档推送不会运行它 |
| `.github/workflows/m2-checks.yml` | 只读审查 CI：前端类型检查/构建、gofmt/vet/测试/race、M1 离线回归、Linux 静态二进制与 80 MiB RSS 门禁；无发布步骤/无 Secrets |
| `scripts/` | M1 签名、清单、校验和、发布与独立验签脚本，及只读 CI 辅助诊断；运行时面板完全不依赖它们 |

## 发布契约（M1，保持有效）

`main` 的签名发布链仍以 Alwaysdata 为主源、GitHub 为兜底；M2 保留这条链的验签、哈希、强制上传与回读逻辑，并在 2026-12-17 获批合并后由 `registry.yml` 实际完成 M2 线上发布。

### 清单与签名

- `dist/deps-manifest.json` 是 UTF-8 JSON，`schema_version: 1`，字段遵循 v2.0 §6.2：顶层 `schema_version`、`snapshot_tag`、`sequence`、`issued_at`、`synced_at`、`packages`；每包 `slug`、`display_name`、`repo`、`version`、`policy`、`upgrade`、`synced_at`、`assets`。面板包 `slug: "vpshub"`、`policy: "semver"`、`upgrade: true`，资产为 `amd64`、`arm64` 静态 Linux 二进制。
- `deps-manifest.sig` 是 64 字节 Ed25519 签名值的标准 Base64 单行 + LF，签名对象是清单**原始字节**。签名前确认私钥与仓库公钥为同一对；签名后先用仓库公钥验签，再生成 `SHA256SUMS`。
- `SHA256SUMS` 只覆盖清单实际声明的资产、`deps-manifest.json`、`deps-manifest.sig`，按文件名排序；上传器再次核对清单/签名/校验和/资产并拒绝多余或缺失文件。
- **Alwaysdata 上传顺序**：全部资产 → `deps-manifest.sig` → `deps-manifest.json` → `SHA256SUMS`；每个文件先写隐藏临时名再改名，先 FTPS 回读、全部结束后再公开 HTTPS 回读。缺 `ALWAYSDATA_FTP_USER`/`ALWAYSDATA_FTP_PASSWORD`、上传/改名/回读失败、公开 HTTPS 内容不一致都会使工作流失败；没有跳过开关。最后独立 `verify-primary` 作业重新从 Alwaysdata 下载、验签并核对每个资产 SHA-256 与大小。
- 版本/标签：M2 已发布版本为 `0.2.0-m2.3`（发布时 `GITHUB_RUN_NUMBER=3`）；滚动 Release 标签仍 `registry-v1`。M1 的 `0.1.0-m1.2` 记录保留在 [M1 报告](docs/M1_TEST_REPORT.md)。
- 切源红线：运行时/安装器默认只访问 Alwaysdata 主源；主源失败时必须用中文说明原因并取得用户明确同意后才可访问 GitHub 兜底，脚本禁止静默切源。M2 没有实现运行时下载器，这条规则未被违反。

### 当前内置公钥

唯一公钥源 `keys/registry_ed25519_public.pem`，SPKI DER 的 SHA-256 前 16 位指纹 `c0f641fea4698e12`。M1 线上验收、轮换历史与原公钥哈希见 [M1 验证与上线验收报告](docs/M1_TEST_REPORT.md)。私钥只存 GitHub Secret 与所有者离线备份；**任何私钥、FTP 账密、新 Secrets 都不应出现在代码、日志、测试夹具、文档或对话中**。

## GitHub 仓库配置（沿用 M1）

在 `https://github.com/meijia115/2027vpshub` → **Settings → Secrets and variables → Actions**。值只由项目所有者本人粘贴，**不要发到对话、Issue、提交、日志或截图**。

| 类型 | 名称 | 用途 |
| --- | --- | --- |
| Secret | `REGISTRY_SIGNING_KEY` | Ed25519 私钥 PKCS#8 PEM 的一行 Base64；发布签名用 |
| Secret | `ALWAYSDATA_FTP_USER` | 对 Alwaysdata 站点根目录有写权限的 FTP 用户名 |
| Secret | `ALWAYSDATA_FTP_PASSWORD` | 该 FTP 用户密码 |
| Variable | `ALWAYSDATA_FTP_HOST` | 默认 `ftp-guitu.alwaysdata.net` |
| Variable | `ALWAYSDATA_FTP_PORT` | 默认 `21`，显式 FTPS（STARTTLS）；不要填隐式 TLS 的 990 |
| Variable | `ALWAYSDATA_REMOTE_DIR` | 默认 `www`，对应网站根目录；不得含 `..` 或绝对路径 |
| Variable | `PUBLIC_BASE_URL` | 默认 `https://guitu.alwaysdata.net`；独立回读/验签基地址，生产必须 HTTPS |

M2 没有新增 Secrets，也没有向代码、日志、测试、文档或对话输出任何 Secret 值；发布时仅由既有 GitHub Actions 运行器按原工作流读取已配置的 Secrets。只读 `m2-checks.yml` 明确只有 `contents: read`，不引用 `secrets.*`，无法发布。

## 发布记录与后续步骤

- M1 历史线上版本为 `0.1.0-m1.2`，两次真实发布/独立验签记录在 [M1 报告](docs/M1_TEST_REPORT.md)。
- **M2 发布（2026-12-17）**：负责人评审通过审查分支 `m2-auth-foundation @ 116a776` 后，用非快进合并提交 `7a718138ea56366f0c9afff8d655537a1a02140c` 合并到 `main` 并推送。该次 push 触发唯一一次发布运行 [49999424073](https://github.com/meijia115/2027vpshub/actions/runs/49999424073)，六个作业全部 success；工作流发布 `vpshub 0.2.0-m2.3`，Alwaysdata 强制上传/回读与 `verify-primary` 成功，GitHub Release 兜底步骤成功。
- **独立主源验收（最终复核）**：本轮新建目录并重新从 `https://guitu.alwaysdata.net/` 实际下载 `deps-manifest.json`、`deps-manifest.sig`、`SHA256SUMS`、`vpshub-0.2.0-m2.3-linux-amd64`、`vpshub-0.2.0-m2.3-linux-arm64`；仓库验签脚本与仅用 Node 内置 `crypto` 的独立验签均通过，两个资产 SHA-256 与大小均与已签名清单一致，GNU `sha256sum --strict -c SHA256SUMS` 四条全部 `OK`，`SHA256SUMS` 条目集合精确无多余。详细哈希/大小见 [M2 报告第 8 节](docs/M2_TEST_REPORT.md)。
- 发布收尾只更新 `README.md` 与 `docs/` 证据，不修改 `registry.yml` 的触发路径（不匹配 `registry.yml` 的 `paths`），因此不会触发无意义的再次发版；本次 M2 发布没有改签名密钥、强制 Alwaysdata 步骤或 80 MiB RSS 门禁。
- **上线验收结论：通过，M2 可按已评审范围交付；无需项目负责人再配置或放行。** M3 及之后模块尚未开始，待另行下达任务书，不提前推进。

## 工程决定与延伸阅读

- [ADR-0001：M1 签名发布底座](docs/adr/0001-m1-signed-release-foundation.md)
- [ADR-0002：M1 最小 Go 面板与低资源基线](docs/adr/0002-m1-panel-skeleton.md)
- [ADR-0003：M2 持久化配置、管理员认证与安全基座](docs/adr/0003-m2-auth-security-foundation.md)
- [M1 验证与上线验收报告](docs/M1_TEST_REPORT.md)
- [M2 验证与交付报告](docs/M2_TEST_REPORT.md)
- 需求基线：工作目录上一级的 `vps_hub_v2.md`，不在本仓库内修改。

## 许可证

本项目代码采用 [MIT License](LICENSE)。第三方 Go 模块与前端构建依赖沿用各自许可证（详见 ADR-0003），不把第三方源码复制进本项目。
