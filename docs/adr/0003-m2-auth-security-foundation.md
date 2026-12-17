# ADR-0003：M2 持久化配置、管理员认证与安全基座

- 状态：已接受；已合并至 `main` 并于 2026-12-17 发布（`0.2.0-m2.3`），上线验收通过
- 日期：2026-12-17
- 依据：`vps_hub_v2.md` §1.2、§2、§4.8.1、§4.8.2、§5、§7（一期）；`developer_kickoff_prompt.md`
- 关联：[M2 验证报告](../M2_TEST_REPORT.md)、[ADR-0002（M1 面板骨架）](0002-m1-panel-skeleton.md)

## 1. 范围与原则

M2 只交付后续安装脚本有资格部署的**安全基座**：本机初始化、管理员密码登录、会话、CSRF、入口路径、临时锁定、审计、TOTP 二步验证与恢复码，以及一个可实际操作的中文最小面板。没有实现安装脚本、systemd、Xray/Caddy、证书、网站、代理、网盘、备份、在线升级、`vps_openip` 或完整 `vps_reset`。

安全默认值优先于便利：

- **没有默认账号或默认密码**。数据库初始化完成后管理员行仍为空；只有显式运行 `vpshub init` 并输入符合策略的密码才创建一个管理员。
- **默认只监听 `127.0.0.1:10443`**。没有绑定 80/443/8443、没有自动申请证书、没有向公网默认开放。
- **不读取、不修改、不打印既有签名私钥、FTP 账密、GitHub Secrets 或 Alwaysdata 线上 M1 产物**。新增的本地主密钥只属于运行时数据目录，不入库。
- **所有请求统一走同一套规则**：`/{入口}/api/` 下只有明确列出的匿名端点可绕过会话，其他路径先认证再路由；所有改变状态的 API 请求都统一校验同源与 CSRF，不能通过换表单编码、未知路径或错误方法绕过。

## 2. 存储选型：嵌入式 SQLite（纯 Go 驱动）

### 2.1 决定

使用 `modernc.org/sqlite v1.64.0` 驱动，把状态保存在数据目录的单个 `panel.db` 中；数据库采用 WAL、`synchronous=FULL`、外键约束与 `busy_timeout=5000ms`。进程内通过 `database/sql` 只保留一个连接（`SetMaxOpenConns(1)`），让低流量面板的事务与 PRAGMA 行为确定、避免进程内的锁竞争；SQLite 自身的 WAL 与事务提供崩溃安全。

选择理由：

1. **可备份、可检查**：单文件 SQLite 是标准格式，可用 SQLite 工具离线检查；M4 的备份模块可直接做一致性快照。
2. **真正的原子事务**：改密同时撤销所有会话、确认 TOTP 同时启用并生成恢复码、修改配置同时写审计，失败时全部回滚。
3. **版本化 schema 自然**：`schema_migrations` 记录版本、名称、SQL 校验和与应用时间，不需要自造序列化格式。
4. **运行零外部服务**：不常驻数据库进程，目标 VPS 不需要 Node/Python；`CGO_ENABLED=0` 可静态构建 amd64/arm64。

没有选择纯 JSON 或手写文件：它们难以保证多步安全操作的事务性、并发写入和陈旧数据校验。没有选择 bbolt 等 KV 库：虽然也可靠，但版本化关系数据、审计查询和未来设置项用 SQL 更清晰。没有选择 `mattn/go-sqlite3`：它需要 CGO，无法在 `CGO_ENABLED=0` 下得到目标要求的单静态二进制。

代价：相比 M1 骨架，二进制增加约 5 MB，本机 Windows 空载工作集从 M1 的 9.06 MiB 升到约 32 MiB；仍低于 80 MiB 门禁。Linux 实测见 M2 报告。

### 2.2 schema v1（只建 M2 确实使用的表）

| 表 | 用途 |
| --- | --- |
| `schema_migrations` | 已应用迁移的版本、名称、SQL SHA-256、时间 |
| `admins` | 单管理员：用户名、Argon2id PHC 哈希、改密时间、创建时间 |
| `settings` | 键值配置（`entry_path`、`security_policy` JSON），新设置项按命名空间追加并校验 |
| `sessions` | 会话令牌 SHA-256、用户、创建/最近活动/绝对到期时间、撤销时间 |
| `login_challenges` | 密码通过后的一次性 2FA 挑战：令牌摘要、用户、过期时间、尝试次数 |
| `totp_credentials` | 每个用户的 AES-256-GCM 密钥密文、是否确认、启用时间、已用 TOTP 步长 |
| `recovery_codes` | 恢复码的带密钥 HMAC-SHA-256 摘要、创建时间、使用时间 |
| `login_throttle` | 仅存 HMAC 后的桶键：失败次数、窗口起点、临时锁定到期时间 |
| `audit_events` | 结构化安全事件：类型、时间、可选用户 ID、来源 HMAC、固定字段 JSON |

没有提前创建网站、代理、SMTP、Captcha、备份等空表或空 API。`settings` 表是后续设置项的统一扩展点。

### 2.3 文件权限与原子初始化

- 数据目录必须不存在；`vpshub init` 先验证用户名、口令与策略，再在同文件系统的**同级临时目录**中完成：生成主密钥 → 创建 SQLite → 应用迁移 → 在一个事务里写管理员、入口、策略与审计 → 关闭数据库/刷盘 → 原子重命名为数据目录。
- 任一步失败会删除临时目录；已存在的数据目录一律拒绝覆盖。重复运行 `init` 不会创建第二个管理员或破坏旧数据。
- 进程启动时设置私有限制（Unix `umask 0077`），数据目录 0700、`panel.db`/`master.key` 及其 WAL/SHM 文件 0600；启动时校验目录与密钥文件不能被组/其他用户访问，不符合则拒绝启动而不是默默放宽。Windows 上 POSIX mode 不映射 ACL，本机仅作为开发与功能验收环境，正式目标为 Linux。
- `master.key` 是 32 字节密码学随机数，用 `O_EXCL` 创建并拒绝覆盖。**服务启动时如果缺少主密钥，直接失败，绝不自动重新生成**，避免让既有 TOTP 悄悄变得无法解密。
- 备份提醒：`panel.db` 与 `master.key` 必须作为一对一起保护/备份，且备份包本身必须加密；单独泄露数据库不足以解密 TOTP 种子，但单独泄露两者即可。M2 没有实现备份模块。

### 2.4 迁移、备份与回退

- 迁移文件通过 `go:embed` 编入，文件名 `NNNN_name.sql`，版本必须从 1 连续；每条 SQL 的 SHA-256 在每次启动时与已应用记录核对，修改已应用迁移会被拒绝。
- 所有待应用迁移在**同一个事务**中执行并写 `schema_migrations`。任何语句或版本记录失败都整体回滚，数据库保持升级前的 schema 与数据；比当前二进制更新的数据库会被拒绝启动。
- 有已应用迁移且存在待升级项时，先用 `VACUUM INTO` 生成 0600 的同目录一致性备份（SQLite 会自行读取当前 WAL 快照；文件名 `panel.db.pre-vN-<UTC时间>-<随机>.bak`），再进入迁移事务。失败后备份保留，可直接作为人工回退依据。
- M2 实际只有 v1 初始迁移；测试用临时迁移覆盖了“v1 成功 → 后续迁移插入数据 → 最后一条失败 → 插入数据回滚、版本仍为 v1、备份仍在且内容正确”，并覆盖迁移文件被篡改、版本跳跃、重复、空 SQL 等情况。

## 3. 密码、会话与 CSRF

### 3.1 管理员口令

- **Argon2id**（`golang.org/x/crypto/argon2`）：默认 `m=19456 KiB, t=2, p=1`，16 字节随机盐，32 字节输出，PHC 字符串存参数；进程内信号量最多同时 2 个派生，单次 19 MiB、合计上限约 38 MiB，防止并发登录把低配 VPS 内存打满。
- 验证用 `subtle.ConstantTimeCompare`。未知账号也执行一次等价代价的 dummy Argon2 验证并返回与错误密码完全相同的响应，避免用响应文本/明显时间差枚举账号。
- 口令策略：12–128 个 Unicode 字符且不超过 512 字节；不允许首尾空格；至少三类（大写、小写、数字、其他/中文与符号）；至少 6 个不同字符；不能包含管理员账号名。**不截断**，全量参与哈希。
- 修改密码必须验证当前密码、拒绝与当前密码相同，并重新 Hash；事务中更新哈希后撤销**所有**会话。之后旧密码登录失败，新密码可登录。支持后续强制重哈希的参数记录在 `NeedsRehash` 辅助函数中，M2 不在登录时自动改库。

### 3.2 会话令牌与 Cookie

- 会话令牌为 32 字节 CSPRNG 随机数（256 bit，base64url 43 字符），只通过 Cookie 发送给浏览器；数据库只存其 SHA-256，不存原始令牌。
- Cookie 名 `vpshub_session`，`HttpOnly`、`SameSite=Strict`、`Path=/<入口>/api`，HTTPS 监听时加 `Secure`，`Max-Age` 等于绝对有效期。本机 HTTP 模式不加 `Secure` 仅供回环开发测试，README 不把它当作公网部署方式。
- 每次登录成功总是生成新令牌；若请求带有旧会话令牌，先撤销它（防会话固定）。退出、改密、关闭 TOTP、重置 TOTP 都由服务端修改/删除会话记录，不只是清浏览器 Cookie。
- 空闲到期：每次已认证请求在事务中验证 `now < last_seen + idle_timeout` 并滑动 `last_seen`；绝对到期 `now < created_absolute_expires` 永不延长。过期或被撤销的令牌再次请求立即 401；空闲过期会话会标记撤销，不能靠回拨时钟复活。
- 策略持久化在 `settings.security_policy`：默认空闲 30 分钟、绝对 12 小时、失败阈值 5、锁定 15 分钟、失败窗口 15 分钟、单次挑战最多 5 次动态码尝试。`vpshub init` 可用 `--idle-timeout`、`--absolute-timeout`、`--lockout-threshold`、`--lockout-duration`、`--failure-window`、`--max-otp-attempts` 配置；范围校验防止关闭安全策略。M2 不提供网页修改这些策略的界面，留给后续账号/入口管理页。

### 3.3 CSRF 与来源校验

- 所有非 GET/HEAD 的 API 请求都必须同时满足：
  1. `Origin`（缺省时用 `Referer`）与本次请求的 scheme、Host、有效端口同源；`Origin: null`、多值、跨源、带 `Sec-Fetch-Site` 且不是 `same-origin` 全部拒绝。
  2. `X-CSRF-Token` 单值，且：
     - 登录两步（`auth/login`、`auth/totp`）以恒定时间等于签名过的预认证 Cookie `vpshub_preauth`（`HttpOnly`、`SameSite=Strict`、`Path=/<入口>/api/auth`、30 分钟有效）。JSON 中的 token 只能被同源脚本读取，跨站无法设置自定义头或读取响应。
     - 已认证请求等于由服务端从当前原始会话令牌通过 HMAC-SHA-256 派生的 CSRF 值；该值不存入数据库。
- JSON-only：写接口必须是 `application/json`，拒绝未知字段、尾随 JSON 或超过 16 KiB 的请求体；表单编码/纯文本 415。没有启用任何 CORS 响应头。
- `GET /api/session` 只返回当前状态与 CSRF，不改变业务状态；`GET /api/auth/context` 只签发预认证 token。除此之外所有 API 路径（包括未知路径）先要求有效会话，再检查 CSRF，再路由，因此不存在匿名触达的管理写入口。

## 4. 入口路径与匿名端点清单

- 入口段由初始化时生成：18 字节 CSPRNG base64url（144 bit，24 字符），或由本机管理员显式 `--entry-path` 指定 8–64 位 URL 安全字符；服务启动时从数据库读取并校验，**不能把入口回退到根路径**。当前 M2 不支持在线改入口；服务层通过 `settings` 持有该值，后续平滑切换属于 M3/M4。
- 请求日志的路径先经过 `safeLogPath`：入口段固定记成 `/{entry}`，未知路径记成 `/{unmatched}`，查询串永不记录。Referrer-Policy 为 `no-referrer`，前端不请求任何外部 CDN/字体/统计。

**匿名可访问（全部是只读或登录必需）：**

| 方法与路径 | 作用 |
| --- | --- |
| `GET /healthz` | 仅返回服务名、版本、`ok`；`no-store` |
| `GET /favicon.svg` | 内嵌小图标 |
| `GET /assets/{单段白名单文件名}` | 带内容哈希的 JS/CSS 等前端资源，长期缓存 |
| `GET /<入口>/` | 登录 SPA 的 `index.html`，`no-cache` |
| `GET /<入口>/api/auth/context` | 签发 30 分钟预认证 CSRF，`no-store` |
| `POST /<入口>/api/auth/login` | JSON 用户名+密码；需同源与预认证 CSRF；返回“需要 2FA”或建会话 |
| `POST /<入口>/api/auth/totp` | JSON 动态码/恢复码；需同源、预认证 CSRF 与 `HttpOnly` 登录挑战 Cookie |

**必须有效会话**：`GET /<入口>/api/session`、`POST /<入口>/api/auth/logout`、`POST /<入口>/api/security/password`、`POST /<入口>/api/security/totp/setup`、`POST /<入口>/api/security/totp/confirm`、`POST /<入口>/api/security/totp/disable`、`POST /<入口>/api/security/recovery-codes/regenerate`。其他任何入口下路径返回 404；根路径 `/`、无尾斜杠入口、大小写变体、多段/点段/重复斜杠的绕过尝试都到不了受保护 API。

安全响应头沿用并加强 M1：CSP（仅 self，二维码用 `data:` 图片，无内联脚本）、`nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、COOP/CORP、`Permissions-Policy`；HTTPS 才发 HSTS。panic 值、请求头与请求体不写日志、不回显；所有 API 与健康/登录页均 `no-store`/`no-cache`，静态哈希资源才允许长期缓存。

## 5. TOTP、恢复码与密钥管理

- TOTP 由 `github.com/pquerna/otp v1.5.0` 的 `totp`/`hotp` 实现：SHA-1、6 位、30 秒周期、RFC 6238 兼容，密钥 20 字节（160 bit）CSPRNG，签发者 `VPS Hub`，账户名为管理员用户名。二维码由 `github.com/skip2/go-qrcode` 在服务端本地渲染成 `data:image/png;base64,...`，仅随 setup 响应发送一次，不落盘、不访问外网。
- 校验允许当前步长 ±1（最多 3 个 30 秒步长），比常见 ±1 更有限。记录 `last_used_step`：任何不大于已用步长的码都视为重放；确认/登录/重新生成恢复码在同一个 SQLite 事务中原子推进步长，禁止同一码在有效窗口重复使用。
- 待绑定密钥用 **AES-256-GCM**（Go 标准库）加密后存 `totp_credentials.secret_ciphertext`。格式为版本字节 `0x01 || 12 字节随机 nonce || ciphertext || 16 字节 tag`；AAD 绑定 `vpshub-totp-v1:user:<id>`，防止把密文挪给其他用户或版本。主密钥只在内存与 0600 的 `master.key`，不与数据库同文件。
- **待确认不等于已启用**：setup 只写入 `confirmed=0`；密码登录只认 `confirmed=1`。确认必须提交当前动态码；错误码不启用也不生成恢复码。未确认状态不会把管理员锁在外面，重复 setup 会替换待确认密钥。
- 确认成功生成 **10 个一次性恢复码**，每个 20 位（100 bit，来自 CSPRNG；字母表去掉了 `0/O/1/I` 等易混字符），显示成 5 组 4 位，仅在本次响应出现一次。数据库只存 `HMAC-SHA-256(master_key, "recovery-code" || userID || code)`，不是明文，也不是可被数据库转储直接验证的无盐摘要；验证使用恒定时间比较并单条条件 UPDATE 保证并发/重复使用只成功一次。每次成功提示剩余数量；重新生成在一个事务里删除旧集并写新集。
- 关闭 TOTP、重新生成恢复码都要求当前密码 + 当前动态码或未用恢复码；关闭后删除 TOTP/恢复码并撤销所有会话，密码-only 登录才恢复。错误尝试计入同一组临时锁定桶。
- **本机特权边界**：`Service.EmergencyResetTOTP(ctx, userID)` 是留给未来 `vps_reset` 的服务层接口：它不经过 HTTP，仅在已拥有本机数据目录/root 权限的进程中调用，删除 TOTP/恢复码、清除登录挑战并撤销会话，写 `security.totp.emergency_reset` 审计。M2 不实现 `vps_reset` 命令、人机验证、邮件告警 SMTP；`AlertSink` 接口已留给后续通知模块。

## 6. 失败限速、锁定与审计

- 三个持久桶同时计数：`账号+来源` 阈值 N、`账号全局` 2N、`来源全局` 4N；N、窗口、锁定时长来自安全策略。所有桶都只保存带主密钥 HMAC 的键，不保存原始 IP/用户名；窗口滑出后清零，锁定**自动过期**，绝不永久封户。账号全局阈值较宽用于减缓分布式猜密码，同时保留来源/组合桶的快速锁定。
- 连续失败达到阈值当次即返回 `429` 与 `Retry-After`；锁定期间即便密码正确也拒绝、不创建会话。锁定到期自动允许重试，成功登录/重设/确认成功后清理对应桶。每次失败、锁定、限速、2FA 挑战失败、密码/2FA 变更都有持久审计。
- 审计事件先写 SQLite `audit_events`（同一事务参与关键状态变更），提交后镜像结构化 `slog` 的 `security audit`；只写固定事件名、用户 ID、来源哈希前 16 位，不写口令、Cookie、Token、TOTP 码/种子、恢复码或请求体。审计表保留最近 10000 条并在每 128 条事件时低频清理，避免无限增长；没有后台轮询协程。
- 对未知账号、错误密码返回同一中文提示；对会话过期、错误挑战等区分只发生在用户已掌握密码之后，不构成账号枚举。HTTP 层统一把未预期内部错误映射为通用 500，只把诊断写入服务端日志。

## 7. 新增依赖、许可证与资源影响

Go 直接依赖（均锁定在 `go.mod`/`go.sum`）：

| 模块 | 版本 | 许可证 | 用途与说明 |
| --- | --- | --- | --- |
| `modernc.org/sqlite` | v1.64.0 | BSD-3-Clause | 纯 Go SQLite 驱动；带来 libc/mathutil/memory 等传递依赖；本项目选中版本为当前解析到的固定版本 |
| `github.com/pquerna/otp` | v1.5.0 | Apache-2.0 | 成熟 TOTP/HOTP 实现；传递依赖 `boombuler/barcode`（MIT） |
| `github.com/skip2/go-qrcode` | `v0.0.0-20200617195104-da1b6568686e` | MIT | 本地二维码 PNG 渲染，无传递依赖；自 2020 年后无新版本，属稳定单一用途库，已隔离在 setup 流程，若替换不影响数据格式 |
| `golang.org/x/crypto` | v0.62.0 | BSD-3-Clause | Argon2id；当前稳定主版本 |
| `golang.org/x/term` | v0.49.0 | BSD-3-Clause | 本机交互式隐藏口令输入（仅 CLI，运行面板不需要终端以外的组件） |

主要传递依赖：`modernc.org/libc`、`mathutil`、`memory`、`github.com/google/uuid`、`remyoudompheng/bigfft`（BSD-3-Clause），`github.com/mattn/go-isatty`、`github.com/ncruces/go-strftime`、`github.com/dustin/go-humanize`（MIT），`golang.org/x/sys`（BSD-3-Clause）。全部保持各自许可证，没有复制第三方源码进本项目；仓库根许可证仍为 MIT。

安全与维护核查（2026-12-17）：`go run golang.org/x/vuln/cmd/govulncheck@latest ./...` 结果 **No vulnerabilities found.**（仅覆盖 Go 模块可达代码的已知漏洞数据；不是对所有传递源码或前端包的绝对保证）。前端没有新增 npm 包，沿用 M1 的 Vue/Element Plus 版本，只增加按需引入的既有组件；生产 JS 从 M1 95.7 KB 增至约 172.8 KB，CSS 从 23.0 KB 增至约 59.0 KB（未压缩）。

资源实测与门禁：Windows 开发机空载工作集约 32.1 MiB（M1 9.06 MiB；仅参考）；Linux amd64 CI 实测与 80 MiB 门禁结果见 [M2_TEST_REPORT.md](../M2_TEST_REPORT.md)。`registry.yml` 只更新了版本前缀和冒烟步骤，使其先用临时随机口令初始化再启动；验签、哈希、GitHub 兜底、Alwaysdata 强制上传/回读与独立验签步骤未改。

## 8. 明确不做与已知边界

- 不做 Captcha、SMTP/邮件告警实际发送、完整 `vps_reset` CLI、在线修改账号/入口/策略界面、平滑切换端口/入口、安装脚本、systemd、证书、80/443/8443 监听、Xray/Caddy、网站/代理/网盘/备份/在线升级等后续阶段功能。
- 当前策略只在初始化时通过 CLI 持久化，M2 没有网页修改会话/锁定阈值的表单；服务端已读取持久化配置，后续可以在 `settings` 上扩展经过校验的更新接口。
- 当前认证只支持单个管理员，符合 M2 的单账号范围；`admins` 表通过 `id=1` 约束明确这一点，后续需要多用户时应走正式迁移。
- M2 的 HTTP 模式不带 `Secure` Cookie，是为本机回环验收保留；对外部署必须在 TLS 终止处使用 HTTPS 模式（后续安装脚本会生成自签证书并由 systemd 启动）。面板尚未宣称可直接暴露公网。
- 若 `master.key` 丢失，TOTP 密文与恢复码摘要无法使用，这是设计使然（防数据库单独泄露），也会影响正常二步登录；本机应急路径是未来接入 `EmergencyResetTOTP` 的 `vps_reset`，属于后续阶段。
- 账号/来源锁定只能按 TCP 来源地址（不信任 `X-Forwarded-For`）识别；后续反向代理接入时需要显式的可信代理配置，不能直接相信任意转发头。
