# VPS Hub M2 验证与交付报告

- 日期：2026-12-17（Asia/Shanghai）
- 范围：仅 M2「面板安全基座与管理员登录」；不含安装脚本、systemd 实际部署、证书、80/443/8443 监听、Xray/Caddy、网站/代理/网盘/保活/备份/在线升级、SMTP、Captcha、完整 `vps_openip`/`vps_reset` CLI。
- 结论：**M2 已通过项目负责人评审，合并到 `main`、完成线上发布并通过最终独立上线验收；验收结论：通过。最新线上版本 `0.2.0-m2.3`。** 实现、中文界面、本地自动化测试、真实无头浏览器验收、Linux 竞态测试和 Linux 空载 RSS 门禁均通过；获批合并触发的发布工作流六个作业全部 success（签名、GitHub 兜底、Alwaysdata 强制上传回读、独立 `verify-primary` 全部通过）；发布后从 Alwaysdata 主源独立下载五个文件复验，Ed25519 验签、SHA-256、大小和版本全部一致。**M2 上线验收通过，无需项目负责人再操作；M3 尚未开始。**
- 审查分支：<https://github.com/meijia115/2027vpshub/tree/m2-auth-foundation>
- 评审通过的代码提交：审查分支 `116a7761f3fd8409fa52864a9aaaafc2be171d3a`（实现自 `625f95f`，经 Linux 测试目录修正 `35026c1` 与文档/CI 提交到 `116a776`）。
- 合并发布提交：`7a718138ea56366f0c9afff8d655537a1a02140c`（`--no-ff`，保留分支全部历史）；其后仅追加文档更新，不改变发布内容或触发发布。
- 设计依据：[ADR-0003](adr/0003-m2-auth-security-foundation.md)、[ADR-0001](adr/0001-m1-signed-release-foundation.md)、[ADR-0002](adr/0002-m1-panel-skeleton.md)
- 线上状态：发布前 `main` 基线 `58aefc56a2a52228070fb4bd9e03b9ff6e56b4ab`（M1 `0.1.0-m1.2`，Linux amd64 空载 `VmRSS = 7824 KiB / 7.64 MiB`）；发布后最新线上版本 **`0.2.0-m2.3`**，发布提交 `7a718138ea56366f0c9afff8d655537a1a02140c`。整个 M2 过程没有改签名私钥、没有读取/输出任何 FTP 账密或 Secrets 值、没有降低 80 MiB RSS 门禁；生产发布只由获批合并触发的既有 `registry.yml` 在 GitHub Actions 中完成。

## 1. 交付内容

### 1.1 后端与存储

- 本机 `vpshub init`：显式创建全新数据目录与单个管理员；拒绝已有目录与默认/弱口令；交互式密码隐藏输入，自动化用 `--password-stdin`；入口留空时生成 144 位随机路径；策略可配置并有范围校验。
- 嵌入式 SQLite（`modernc.org/sqlite v1.64.0`，纯 Go）：WAL、`synchronous=FULL`、外键、单连接串行化；目录 0700、数据库/密钥/WAL/SHM 0600、Unix `umask 0077`；主密钥独立 0600 文件，缺失时拒绝启动而不自动重建。
- schema v1 仅包含实际使用的表：`schema_migrations`、`admins`、`settings`、`sessions`、`login_challenges`、`totp_credentials`、`recovery_codes`、`login_throttle`、`audit_events`。迁移带版本/SQL 校验和；全部待应用迁移在一个事务内执行；有历史迁移时先做 `VACUUM INTO` 一致性备份；失败整体回滚并保留旧数据/备份。
- Argon2id 口令哈希（生产默认 `m=19456 KiB,t=2,p=1`，16 字节盐，32 字节输出，最多 2 个并发派生）、恒定时间比较、未知账号 dummy 验证、12–128 字符三类字符策略、不截断、改密后撤销全部会话。
- 256 位随机会话令牌（库内只存 SHA-256）、`HttpOnly`/`SameSite=Strict`/限定入口 API Path 的 Cookie、HTTPS 时 `Secure`；登录总是重建会话，退出/空闲过期/绝对过期/改密/关闭 2FA 后服务端失效；空闲时间滑动、绝对时间不滑动。
- 所有写 API 统一 `Origin`/`Referer` 同源校验 + CSRF：匿名登录两步使用签名预认证 Token，已认证请求使用服务端派生 Token；JSON-only、未知字段/尾随数据/超限拒绝、无 CORS。所有 `/入口/api/` 请求先认证再路由，未知路径也不能匿名绕过。
- 账号+来源（N）、账号全局（2N）、来源全局（4N）三层短期锁定，返回 `429` + `Retry-After`，自动过期恢复；失败/锁定/限速/2FA/改密/恢复码/退出/应急重置写持久审计与结构化日志。请求日志把入口段脱敏为 `/{entry}`，查询串/请求体/未知路径不入日志；审计表保留最近 10000 条，无后台轮询协程。
- TOTP（`pquerna/otp v1.5.0`，SHA-1/6 位/30 秒/±1 步长）密钥 20 字节 CSPRNG；AES-256-GCM 加密（`0x01 || nonce || ciphertext || tag`，AAD 绑定版本和用户）；待确认不算启用；确认成功才生成 10 个一次性恢复码；以 `last_used_step` 原子防重放；恢复码为 100 bit 随机数，数据库只存带主密钥的 HMAC-SHA-256，单次使用并报告剩余数量；重新生成使旧码全部失效；关闭/重新生成需密码+动态码或恢复码。
- `Service.EmergencyResetTOTP(ctx, userID)` 作为未来 `vps_reset` 的本机特权服务边界保留，**无 HTTP 路由**；`AlertSink` 为后续邮件告警的可插拔接口，M2 未接 SMTP。

### 1.2 中文界面

- 登录页：错误提示不泄露账号是否存在；连续失败提示；429 后显示约多少秒可重试；动态码/恢复码二步页和返回密码步骤。
- 最小受保护面板：欢迎、当前安全状态（2FA、空闲超时、绝对有效期、失败锁定策略）、退出登录。
- 修改密码表单；TOTP 绑定（当前密码验证 → 本地二维码 + 手动密钥 → 输入当前 6 位码确认 → 一次性显示 10 个恢复码 → 明确“我已安全保存”继续）；开启后显示剩余恢复码、重新生成恢复码、关闭 2FA。
- 沿用 M1 米白/松绿视觉与严格 TypeScript；Element Plus 仅按需引入 `ElAlert`、`ElButton`、`ElCard`、`ElInput`、`ElTag` 及对应样式。无新增前端依赖、无外部 CDN/字体/统计脚本；二维码为后端本地 PNG data URL。
- 前端增加空闲自动回登录页计时与请求 401 后回登录页；服务端会话过期仍是最终强制边界。

### 1.3 未做 / 边界

- 没有一键安装脚本、systemd、实际自签证书生成、80/443/8443 监听、Xray/Caddy 配置；面板仍默认只监听 `127.0.0.1:10443`，HTTP 模式仅为回环本地验收，不可直接公网裸露。
- 没有 SMTP 实际发送、Captcha、网页修改账号/入口/端口/会话策略界面；策略目前由 `vpshub init` 参数持久化，安全更新服务/以后页面属于后续。
- 没有完整 `vps_openip` 或 `vps_reset` CLI；没有在线升级器、自动备份、网站/代理/网盘/保活/商城等 M3+ 功能。
- `master.key` 丢失会导致 TOTP 密文与恢复码不可用，这是防止“单拿数据库就能解密”的设计代价；必须与数据库成对保护/备份，未来通过 `EmergencyResetTOTP` 接入本机自救。Windows 仅做开发功能验收，POSIX 权限校验在 Linux CI 生效；Windows ACL 未在本轮验证。

## 2. 实际环境与检查结果

| 项目 | 实测 |
| --- | --- |
| 本地环境 | Windows 10 企业版 LTSC 10.0.19044；Go `go1.27.5 windows/amd64`；Node v24.22.3；pnpm 11.28.5；Python 3.12.14；Edge 159.0.4402.55 无头模式（CDP，1440×1000） |
| Linux CI 环境 | Ubuntu 24.04 GitHub 托管运行器；Go 由 `go.mod` 指定；只读工作流不引用任何 Secrets |
| 前端类型检查/生产构建 | `pnpm build`（`vue-tsc --noEmit && vite build`）退出码 0；产物 `index.html` 558 B、CSS 58,976 B（gzip 9.39 KB）、JS 172,770 B（gzip 62.35 KB），无 sourcemap |
| Go 格式 | `gofmt -l cmd internal keys web/embed.go` 为空；CI 的格式检查步骤成功 |
| Go 静态检查 | `go vet ./...` 通过 |
| Go 单元与 HTTP 集成测试 | `go test -count=1 ./...` 全部包通过：**51 个顶层测试、101 个含子测试的 pass 事件，0 失败、0 跳过**；总语句覆盖率 **75.4%**（`internal/app` 84.3%、`internal/auth` 74.0%、`internal/store` 74.2%、`internal/vault` 78.5%、`cmd/vpshub` 68.5%）；M1 的 `registry`/`keys` 测试仍通过 |
| Go 竞态测试 | 本地 Windows 无 C 编译器，未运行；**Linux CI `go test -race -count=1 ./...` 成功**（见下节运行记录） |
| M1 Python 离线回归 | `python -m compileall -q scripts` 通过；`python -m unittest discover -s scripts/tests -p 'test_*.py'`：**22 通过，0 失败** |
| M1 Node 离线回归 | `node --test scripts/tests/test_signing.mjs scripts/tests/test_release.mjs`：**9 通过，0 失败** |
| 工作流静态检查 | `actionlint.exe .github/workflows/registry.yml .github/workflows/m2-checks.yml` 退出码 0 |
| Go 依赖漏洞扫描 | 2026-12-17 本地 `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` → **No vulnerabilities found.**（只覆盖 Go 可达代码，不等于前端/所有传递代码的绝对保证） |

### 2.1 Linux CI 运行记录

- 运行 [49997006062](https://github.com/meijia115/2027vpshub/actions/runs/49997006062)（提交 `35026c1dc684970900e510d7ae11e78eeb044770`，工作流 `M2 review checks (read-only)`）：**completed / success**；全部 17 个实际步骤成功（另含运行器收尾步骤），包括前端构建、Go 格式、vet、非 race 测试、**race 测试**、M1 Python/Node 离线回归、Linux amd64 静态二进制构建与 fresh-state 冒烟，以及 80 MiB RSS 门禁。该工作流只有 `contents: read`，没有发布步骤、没有引用发布 Secrets，也没有触发 `registry.yml`。
- 之前两次同一只读工作流的失败仅用于定位 Linux 测试夹具差异：M1 测试辅助代码把可被组/其他用户访问的临时目录直接传给要求私有目录的 `Open`。实现本身正确的私有目录拒绝在 Linux 首次暴露；已把测试夹具改为显式创建 0700 叶子目录后通过。没有放宽生产权限检查。
- 工作流上的唯一额外提示是 GitHub 对旧一代 Node 20 Actions 运行时的弃用警告（现有 action 版本被运行器强制用 Node 24），不是测试失败。
- 加入 RSS 公共 check annotation 后，最终文档/CI 提交 `d4584d625af2591a32e8fa08cf54744ec2f6b57f` 的只读运行 [49997865752](https://github.com/meijia115/2027vpshub/actions/runs/49997865752) 同样 **completed / success**（17 个实际步骤全成功）。该次运行的真实 RSS 数值以公共 check annotation `M2 Linux idle RSS` 给出，见第 4.2 节；读取该数值不需要访问日志或任何凭据。

### 2.2 覆盖的主要风险（自动化）

- **存储/密钥/迁移**：主密钥 0600、拒绝覆盖/缺失不重建、加解密、nonce 不复用、篡改密文/错误 AAD 失败、MAC 域分离；新库 schema、重开幂等、修改已应用迁移被拒、未知/更新版本被拒、迁移版本连续性；**后续迁移失败时插入数据回滚、版本保持 v1、一致性备份存在且可读**；文件权限与数据目录检查。
- **口令与初始化**：Argon2 PHC 参数/错误/篡改、生产默认值、口令长度/类别/用户名包含/不截断；重复/已有目录初始化拒绝且不覆盖、验证失败前无文件落盘、日志与数据库原始字节无明文口令。
- **登录/会话/限速**：错误密码与未知账号同响应、会话令牌只存摘要、Cookie 属性、CSRF 派生值不等于会话秘密、登录轮换/旧会话撤销、空闲滑动过期/绝对过期/过期后不可用、退出幂等、改密撤销全部、三层锁定触发/429/自动恢复/成功清除、并发 12 会话登录/认证/并发退出只产生一次撤销审计。
- **TOTP/恢复码**：RFC 步长窗口/过期/格式错/重放；待确认不影响密码登录；错误确认不启用不生成恢复码；确认成功才启用并生成 10 个唯一恢复码；明文/无盐摘要不入库；密码+TOTP 登录；同一 TOTP 步不可重放；恢复码大小写/连字符归一化、单次使用、剩余数量、错误挑战 3 次耗尽销毁；重新生成作废旧码、保留当前会话/撤销其他会话；关闭要求密码+动态码或恢复码并清空；`EmergencyResetTOTP` 撤销会话/清除 2FA；并发确认只成功一次；原始数据库/WAL 字节和结构化日志/审计详情不含长秘密明文。
- **HTTP 安全**：真实 TCP HTTP/HTTPS 服务、健康检查、入口首页与静态资源缓存、安全头/HSTS 仅 HTTPS；每个受保护写端点逐一验证缺失/错误 CSRF、缺失/外源 Origin、跨站 Sec-Fetch-Site 被 403 拒绝且状态不变；登录两步同样验证；未认证访问所有受保护 API/未知 API 先 401；根路径、无尾斜杠、大小写、重复斜杠、点段、编码斜杠等入口绕过尝试不返回受保护资源；Cookie `HttpOnly`/`SameSite=Strict`/Path/`Secure`(HTTPS) 和挑战 Cookie；429 `Retry-After` 与临时锁定恢复；请求体 Content-Type/畸形 JSON/未知字段/尾随值/超限拒绝；入口路径/查询串/密码/令牌不进日志；panic 不回显详情；优雅退出与端口释放。

## 3. 全新本机初始化 → 登录 → 2FA → 退出 → 重新登录 → 恢复码实际证据

以下为 2026-12-17 在 Windows 10 开发机对最终本地构建（版本 `0.2.0-m2.local`，提交 `35026c1`）的真实执行，不是单元测试桩：

### 3.1 初始化与文件

```text
INIT_EXIT=0
VPS Hub 管理员初始化完成。
数据目录：…\2027vpshub\.work\m2\local-data
管理员账号：admin
入口路径：/m2-local-review-path/
会话空闲超时：5 分钟；绝对有效期：1 小时
PASSWORD_PLAINTEXT_FOUND=False
文件：master.key 32 bytes；panel.db 90112 bytes
```

初始化使用 `--password-stdin` 传入临时测试口令（不是生产秘密，未写入仓库、报告或日志）；数据目录从空开始，初始化命令输出没有打印口令。随后启动 `vpshub serve --data-dir … --listen 127.0.0.1:18443`；stderr 结构化日志只含监听地址/版本与脱敏请求路径，不含入口路径、口令或 Cookie。

### 3.2 本机 HTTP 实测（`curl`，本地最终二进制）

```text
HEALTH status=200 body={"status":"ok","service":"vpshub","version":"0.2.0-m2.local"} cache_no_store=True csp=True
ROOT status=404 leaks_login_ui=False
ENTRY status=200 cache_no_cache=True x_frame_deny=True referrer_no_referrer=True hsts_absent_on_http=True
UNAUTH_SESSION status=401 body={"error":"未登录或登录已过期，请重新登录","code":"unauthorized"} cache_no_store=True
AUTH_CONTEXT status=200 cache_no_store=True csrf_in_body=True
  Set-Cookie: vpshub_preauth=<redacted>; Path=/m2-local-review-path/api/auth; Max-Age=1800; HttpOnly; SameSite=Strict
LOGIN_NO_CSRF status=403 body={"error":"请求校验失败，请刷新页面后重试","code":"csrf_invalid"}
```

（原始记录在本地忽略目录 `.work/m2/http-evidence.txt`，已对预认证 Token 值打码；无生产秘密。）

### 3.3 无头 Edge 真浏览器验收（23 项全部通过）

用 CDP 驱动真实 Edge 159（真实 cookie jar、真实 JSON fetch、真实 DOM 输入/点击），走同一 Go 二进制嵌入的最终生产前端与 SQLite 数据；TOTP 码由独立 Node HMAC 步骤生成，不调用服务内部函数。执行日志摘要：

1. 未登录浏览器只看到中文登录页；根路径 404；错误密码显示“用户名或密码不正确”并留在登录页。
2. 密码登录进入最小受保护面板；初始安全概览显示 2FA 未启用、5 分钟空闲/1 小时绝对/5 次失败临时锁定。
3. 打开 2FA 绑定：输入当前密码后显示本地生成的二维码（`data:image/png;base64,...` 且浏览器自然宽度 > 0）和 32 字符手动密钥；错误动态码不完成绑定；正确动态码确认后显示 **10 个唯一恢复码**；点击“我已安全保存，继续”后界面显示 2FA 已开启、剩余 10 个。
4. 退出登录后提示“已安全退出登录”；再次登录变成“再输入一次动态码”步骤；使用当前动态码成功进入，恢复码数量仍为 10。
5. 用恢复码 A 登录成功，页面提示“已使用一个恢复码，还剩 9 个”；退出后再用同一恢复码 A 被拒绝（“验证码不正确，请重试”），再用另一恢复码 B 成功，面板显示还有 8 个。
6. 界面修改密码：当前密码、新密码、确认新密码，成功后显示“密码已更新，所有旧登录已退出”并回到登录页；旧密码失败，新密码 + 新动态码成功。
7. 界面重新生成恢复码：重新输入新密码 + 新动态码，得到另一组 10 个不同恢复码；确认“已安全保存”后剩余回到 10；退出后旧恢复码失效，新恢复码可登录一次并显示还剩 9 个。
8. 界面关闭 2FA：输入新密码 + 动态码确认，提示“两步验证已关闭，所有设备已退出”；退出后新密码直接登录到面板（不再要求动态码），安全概览显示“两步验证 · 未启用”、无恢复码。
9. 全程浏览器未观察到任何 HTTP 5xx，也没有未捕获 JavaScript 异常。

本地验收证据保存在忽略目录：`.work/m2/ui-evidence.json`、`.work/m2/ui_acceptance.mjs` 与 `.work/m2/screenshots/`（截图包含临时测试二维码/恢复码，未入库、不应当作真实秘密）。这些文件不随 Git 提交。

### 3.4 Definition of Done 对照

| 要求 | 结果 | 证据 |
| --- | --- | --- |
| 分支有真实实现与中文界面，自动化测试真实通过 | **完成** | 本分支代码、51 个顶层 Go 测试（101 含子测试）/75.4% 覆盖、前端构建、Edge 23 项验收、Linux CI 成功 |
| ADR/设计说明：选型、秘密/会话/TOTP、入口/匿名面、迁移回滚、依赖/资源 | **完成** | [ADR-0003](adr/0003-m2-auth-security-foundation.md) 与本报告 |
| 本地实测：初始化→登录→绑定（未验证不启用/验证后启用）→退出→密码+动态码→恢复码一次→再用失败；错误密码/未登录/无 CSRF 拒绝 | **完成** | 3.1–3.3 实际命令/浏览器检查；自动化覆盖同类 HTTP/服务层断言 |
| 实际资源：M1 vs M2 Linux/本机空载 RSS、二进制大小，≤80 MiB | **完成** | 第 4 节；Linux RSS 来自真实 CI 门禁，Windows 为补充参考 |
| 大白话先结论后证据的报告，列出分支/提交、未做、风险 | **完成** | 本报告；未合并/未发布状态明确标注 |

## 4. 资源与体积实测

### 4.1 二进制大小（剥离符号、`-trimpath -buildvcs=false`）

| 产物 | M1（字节） | M2 本地构建（字节） | 变化 |
| --- | ---: | ---: | ---: |
| Linux amd64 面板 | 7,475,360（7.13 MiB） | **12,648,608（12.06 MiB）** | +5,173,248（约 +69%） |
| Linux arm64 面板 | 6,946,976（6.62 MiB） | **11,862,176（11.31 MiB）** | +4,915,200（约 +71%） |
| Windows amd64 冒烟二进制（仅本地，不入发布清单） | 7,681,536（7.33 MiB） | **12,753,408（12.16 MiB）** | +5,071,872（约 +66%） |

M2 本地 Linux 二进制在 `CGO_ENABLED=0` 下交叉编译；Linux CI 的构建步骤用真实 `file` 输出确认静态链接并实际运行成功。主要增量为现代 SQLite 引擎（纯 Go）与 TOTP/Argon2 支持；没有引入 CGO 或额外常驻进程。

### 4.2 空载内存

#### Linux amd64（正式门禁口径）

| 指标 | M1 基线 | M2 实测 |
| --- | ---: | ---: |
| 测量环境 | GitHub Actions Ubuntu 24.04，真实启动 Linux amd64 静态二进制，访问健康/首页后静置 2 秒读 `/proc/<pid>/status` | 同一 Ubuntu 24.04 CI；先 `init` 全新私有 SQLite 状态，再启动服务、访问健康、入口首页、前端 JS、`auth/context`、确认匿名 `/api/session` 401，然后静置 2 秒读 `/proc/<pid>/status` |
| `VmRSS` | 7,824 KiB = **7.64 MiB** | **32,160 KiB = 31.41 MiB** |
| `VmHWM`（峰值） | 7,824 KiB | **32,160 KiB** |
| 上限 | 81,920 KiB = 80 MiB | **81,920 KiB = 80 MiB（没有放宽）** |
| 结论 | 通过 | **通过**；超出 81,920 KiB 会使 CI 构建失败 |

数值来源：运行 [49997865752](https://github.com/meijia115/2027vpshub/actions/runs/49997865752) 的公共 check annotation `M2 Linux idle RSS`，原文为 `M2_REVIEW_IDLE_RSS_KIB=32160; M2_REVIEW_IDLE_RSS_MIB=31.41; M2_REVIEW_VMHWM_KIB=32160; M2_LIMIT_KIB=81920`；对应步骤 “Initialize fresh M2 state, smoke-test HTTP, and enforce 80 MiB RSS gate” 成功。M2 相对 M1 的 7.64 MiB 增加约 23.77 MiB（约 4.1 倍），主要来自纯 Go SQLite 引擎与页缓存；距 80 MiB 上限仍有约 48.59 MiB 余量，门禁仍为 81,920 KiB，没有放宽。

这是 GitHub 托管 Ubuntu 运行器上的空闲基线，不等同于 1C1G 真实 VPS 上承载完整业务后的长期内存/压测；ARM（Linux arm64）本轮只在本地交叉编译并核对字节级构建，GitHub 托管 arm64 runner 不原生执行 ARM 指令，ARM 运行验收待真实 ARM 目标机或后续 ARM 环境。

#### Windows 本机补充（不是 Linux 门禁替代）

最终 Windows 二进制（临时数据目录、访问健康/入口/JS/认证上下文后静置 2 秒，`Get-Process` 采样）：

| 指标 | M1 参考 | M2 实测 |
| --- | ---: | ---: |
| 工作集 | 9.06 MiB | **32.1 MiB（33,656,832 B）** |
| 峰值工作集 | 9.06 MiB | **32.1 MiB（33,660,928 B）** |
| 私有提交 | 46.08 MiB | **67.6 MiB（70,918,144 B）** |
| 线程 / 句柄 | 9 / 126 | **12 / 148** |

工作集增长主要来自嵌入式 SQLite 的页缓存与纯 Go 驱动；仍低于 80 MiB 目标，但 Windows 数据只作开发机参考，Linux CI 才是本轮资源门禁依据。

### 4.3 前端体积

| 产物 | M1 | M2 | 说明 |
| --- | ---: | ---: | --- |
| JS（未压缩 / gzip） | 95,671 B / 37.39 KB | **172,770 B / 62.35 KB** | 增加登录、面板、2FA、恢复码界面与按需 Element Plus 组件 |
| CSS（未压缩 / gzip） | 23,002 B / 5.00 KB | **58,976 B / 9.39 KB** | 按需组件样式 + 响应式中文界面 |
| `index.html` | 558 B | 558 B | 仍无外部资源引用 |

## 5. 依赖变更与许可证

详见 [ADR-0003 §7](adr/0003-m2-auth-security-foundation.md)。摘要：新增/直接使用 `modernc.org/sqlite v1.64.0`（BSD-3-Clause）、`github.com/pquerna/otp v1.5.0`（Apache-2.0）、`github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e`（MIT）、`golang.org/x/crypto v0.62.0`（BSD-3-Clause）、`golang.org/x/term v0.49.0`（BSD-3-Clause），版本全部锁定于 `go.mod`/`go.sum`；传递依赖许可证均为 BSD-3-Clause/MIT 等宽松许可，没有复制第三方源码进项目；前端未新增 npm 包。`govulncheck` 本地结果为无已知可达漏洞。二维码库自 2020 年无新版本，是唯一维护活跃度较低的依赖，但只做无网络、无状态本地 PNG 编码，已隔离；若未来替换不影响 TOTP 数据格式。

## 6. 未在本机验证的项目与风险说明

1. **真实 Linux VPS（1C1G）与真实 ARM 运行**：本轮 Linux 验证是 GitHub 托管 Ubuntu amd64 运行器；没有真实 1C1G VPS、没有 ARM 运行环境。Linux CI 已给出新的 amd64 空载基线，ARM 运行验收仍待后续。
2. **真实公网 HTTPS/反代部署**：本地 HTTPS fixture 与真实 Go TLS 监听测试验证了 TLS 1.2+、HSTS、`Secure` Cookie、CSRF/Origin 的 https 同源；没有在真实域名/证书/自签证书浏览器流程或反向代理下验收，因为 M2 范围不包含安装脚本、证书生成或 Caddy 反代。
3. **真实 SMTP/Captcha/邮件告警**：未实现，仅有 `AlertSink` 边界与标记事件；不能声称邮件告警已可用。
4. **网页修改账号/入口/端口/策略**：未实现；当前只能通过本机 `init` 参数设置策略/入口。在线平滑切换属于后续阶段，M2 只让服务从持久化设置读取并保留扩展点。
5. **审计保留策略**：SQLite 安全审计只保留最近 10000 条，是 M2 的自限；更长期归档/外部日志轮转属于后续稳定性工作。
6. **主密钥运维**：`master.key` 与 `panel.db` 必须成对备份并保护备份包；丢失主密钥会使 TOTP 密文/恢复码失效，需未来 `vps_reset` 接入 `EmergencyResetTOTP`。M2 没有完成备份/恢复模块。
7. **Windows ACL**：Windows 只做功能/构建/浏览器验收，文件权限策略在 Linux 上强制；没有把 Windows 作为生产部署目标验收。

## 7. 评审结果与后续步骤

1. 项目负责人已评审审查分支 `m2-auth-foundation @ 116a776` 与只读 CI [49998381613](https://github.com/meijia115/2027vpshub/actions/runs/49998381613)（success，Linux 空载 RSS 31.41 MiB 在门禁内），确认未发现阻断问题并批准合并与发布。
2. 2026-12-17 用 `--no-ff` 合并到 `main`（合并提交 `7a718138ea56366f0c9afff8d655537a1a02140c`）并推送；该 push 唯一一次触发 `Build signed registry snapshot`，发布运行 [49999424073](https://github.com/meijia115/2027vpshub/actions/runs/49999424073) **success**。证据见第 8 节。
3. 发布后的收尾提交只更新 `README.md`、ADR 状态与本 `docs/` 内报告，不修改 `registry.yml` 的触发路径（发布路径不含 `docs/`、`README.md`），因此不会再次触发发布；最终 `main` 与 `origin/main` 一致，最新发布仍以成功且与签名清单一致的 `0.2.0-m2.3` 为准。
4. **M2 上线验收结论：通过。** 已评审范围完成合并、发布、独立验签、哈希与大小复核，无需项目负责人再配置或放行；M3 及后续任务尚未开始，待另行下达任务书。本报告不声称 M2 之外功能已完成。

## 8. 线上发布与独立验收证据（2026-12-17 发布后补充）

### 8.1 合并与发布工作流

- **批准依据**：项目负责人评审消息确认分支 `m2-auth-foundation @ 116a776`、只读 CI `49998381613 success`、代码审阅无阻断问题、Linux 空载 RSS 31.41 MiB 在 80 MiB 门禁内，批准合并并发布。
- **合并提交**：`7a718138ea56366f0c9afff8d655537a1a02140c`，`--no-ff` 合并，保留 `625f95f`、`5c3791e`、`35026c1`、`d4584d6`、`116a776` 与父提交 `58aefc5` 的完整历史。
- **唯一发布运行**：[Build signed registry snapshot #49999424073](https://github.com/meijia115/2027vpshub/actions/runs/49999424073)，提交 `7a71813`，**completed / success**。六个作业逐个核对如下（均为 `completed successfully`）：

| 作业 | 结果 | 核验要点 |
| --- | --- | --- |
| `preflight` | **success** | 三个既有发布 Secrets 存在、签名密钥格式匹配固定公钥、Alwaysdata 配置有效；未输出秘密 |
| `verify` | **success** | 前端类型检查/构建、Go 格式、`go vet`、Go 单元/集成测试、**Go race 测试**、Python/Node 离线回归、构建后的前端制品上传全部成功 |
| `binaries / Static Linux binary (amd64)` | **success** | 静态构建、amd64 冒烟及 **80 MiB 空载 RSS 门禁**、上传二进制全部成功 |
| `binaries / Static Linux binary (arm64)` | **success** | 静态构建、上传 arm64 二进制成功；冒烟步骤因矩阵只针对 amd64 而按配置跳过，作业整体成功 |
| `publish` | **success** | 生成 vpshub 计划/最终清单、Ed25519 签名并验签、`SHA256SUMS` 生成与全包验证、**GitHub Release 兜底镜像发布**、**Alwaysdata 主源强制 FTPS 上传与回读**全部成功 |
| `verify-primary` | **success** | 独立从 Alwaysdata HTTPS 主源重新下载，先验签再核对每个资产的大小与 SHA-256，成功 |

发布版本由 `GITHUB_RUN_NUMBER=3` 生成：**`0.2.0-m2.3`**，符合 `0.2.0-m2.<run_number>` 预期。`registry.yml` 的验签、哈希、Alwaysdata 必成条件、公共回读和独立主源复核步骤没有改动；本次仍在 `verify` 中实际运行了 race 与 80 MiB 门禁。GitHub 侧的 `publish` 步骤 `Publish GitHub Release fallback mirror` 成功，Alwaysdata 主源与 GitHub 兜底均已更新；M1 线上版本 `0.1.0-m1.2` 成为历史记录。

### 8.2 Alwaysdata 主源独立下载与验签

操作时间：2026-12-17（Asia/Shanghai）发布完成后及最终收尾复核；下载来源：`https://guitu.alwaysdata.net/`（真实公网 HTTPS，Alwaysdata 主源）。最终复核新建本地忽略目录 `.work/final-verify/primary/`，重新实际 GET 下载五个文件（均 HTTP 200，响应 `Content-Length` 与落盘字节数一致），再执行：

```text
$ node scripts/verify_manifest.mjs .work/final-verify/primary/deps-manifest.json .work/final-verify/primary/deps-manifest.sig
[verify] Ed25519 signature OK

$ node scripts/verify_release.mjs --dir .work/final-verify/primary --public-key keys/registry_ed25519_public.pem
[verify-release] Ed25519 signature OK (...)
[verify-release] vpshub 0.2.0-m2.3: 1 package(s), 2 asset(s) match SHA-256 and size

$ sha256sum --strict -c SHA256SUMS
deps-manifest.json: OK
deps-manifest.sig: OK
vpshub-0.2.0-m2.3-linux-amd64: OK
vpshub-0.2.0-m2.3-linux-arm64: OK
```

以上验签使用仓库内固定公钥 `keys/registry_ed25519_public.pem`（指纹 `c0f641fea4698e12`）；没有改公钥、没有用私钥做任何操作。最终复核另用仅依赖 Node 内置 `crypto` 的独立脚本直接按原始字节验签：固定公钥指纹一致，Ed25519 验证为真（篡改清单一个字节的对照样本为假）；签名文件是严格单行 Base64 编码的 64 字节签名，`SHA256SUMS` 四条名称集合精确等于签名清单声明的清单、签名及两个资产且排序正确。`verify_manifest.mjs` 对清单**原始字节**验签；`verify_release.mjs` 先验签再解析，按清单核对两个资产 SHA-256 与字节大小；`sha256sum --strict -c` 独立核对校验和文件四项。下载后的 `file` 检查显示 amd64 为 x86-64 静态链接 stripped ELF、arm64 为 ARM aarch64 静态链接 stripped ELF。

### 8.3 最新清单与五个文件校验结果

最终复核从主源重新下载的最新 `deps-manifest.json`（839 B）内容摘要：

- `schema_version = 1`、`snapshot_tag = registry-v1`
- `sequence = 1797492036`、`issued_at = synced_at = 2026-12-17T07:20:36Z`
- 包 `slug = vpshub`，`version = 0.2.0-m2.3`，`policy = semver`，`upgrade = true`
- 资产键 `amd64`、`arm64`，文件名/大小/哈希见下表

| 文件（均从主源实际下载） | 字节大小 | 实测 SHA-256 | 核对结果 |
| --- | ---: | --- | --- |
| `deps-manifest.json` | 839 | `d161322fefbab03b1eda3240bc95e140dd47b377ff288840b7de502aa769e1d8` | 与 `SHA256SUMS` 一致 |
| `deps-manifest.sig` | 89 | `2171d4b2b98c1d93f67638b41fd261e260f9941b20ae7acb963dc4e6f9e8788f` | 与 `SHA256SUMS` 一致；Ed25519 对原始清单验签通过 |
| `SHA256SUMS` | 361 | `0a169ff9bbe0f27c402f651e4bfd5e80bddf10cbb2e58501fef4de70f9e9c680` | 校验和文件自身不在其内容中，单独计算并报告；其条目集合精确为清单声明的两个资产 + 清单 + 签名，4 条无缺失无多余 |
| `vpshub-0.2.0-m2.3-linux-amd64` | 12,648,608 | `da20f0a541ad449034342a0620aa3a37f02a89c018fe5c658c2e9fdc26bc15a2` | 与 `SHA256SUMS` 一致；与清单 `size`/`sha256` 一致；静态 x86-64 ELF |
| `vpshub-0.2.0-m2.3-linux-arm64` | 11,862,176 | `a8de384ed83fa2f35ad62f0437acd539a4b13e32d4f50d35b76a1da3d323259b` | 与 `SHA256SUMS` 一致；与清单 `size`/`sha256` 一致；静态 aarch64 ELF |

下载的 amd64/arm64 字节大小与本地同源码、同构建选项产出的 12,648,608 B / 11,862,176 B 完全一致。发布工作流自身的 amd64 冒烟与 80 MiB RSS 门禁步骤成功；评审只读 CI 公开测得的 31.41 MiB 仍是本轮最新可公开复核的具体 Linux 空载数值（发布作业日志受 GitHub 登录限制，未用任何凭据绕过）。

### 8.4 最终结论与仍留到后续的事项

**M2 上线验收结论：通过。** M2 获批合并触发发布，六个作业全部 success；最终复核重新从 Alwaysdata 主源下载的版本仍为 `0.2.0-m2.3`，五个文件的验签、哈希、大小和版本均符合签名信任链与清单。发布后没有改任何代码、密钥、Alwaysdata 强制步骤或 RSS 门禁；收尾提交仅更新文档，不匹配发布触发路径，没有产生新的运行。最终 `main` 与 `origin/main` 一致，最终提交哈希见交付消息。

仍留到后续：M3 任务书及后续阶段的安装脚本/systemd/证书/网站/代理/网盘/备份/商城/SMTP/Captcha/完整 `vps_reset`/`vps_openip` 等都没有在 M2 提前实现。真实 1C1G VPS 压测、ARM 原生运行与真实公网 HTTPS 反代部署仍按报告第 6 节留待后续环境验证。**在负责人给出 M3 任务书之前，不推进 M3。**
