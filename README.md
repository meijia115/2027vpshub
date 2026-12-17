# VPS Hub

VPS Hub 是面向零代码基础用户的轻量 VPS 运维、建站与网盘控制面板。项目按 `vps_hub_v2.md`（v2.0，2026-12-17）分阶段交付，代码采用 [MIT 许可证](LICENSE)。

> **当前状态：M4 底座软件签名源已通过负责人评审、合并到 `main` 并正式上线；最新线上版本 `0.4.0-m4.5`。** 正式发布运行 [50017336238](https://github.com/meijia115/2027vpshub/actions/runs/50017336238)（`run_number=5`，4m35s）的六个作业全部 success：preflight、verify（含 Go race、Python/Node 离线回归）、amd64/arm64 构建（含 80 MiB RSS 门禁）、publish（采集 Xray/Caddy 官方最新并强制上传 Alwaysdata/回读）、独立 verify-primary。已从主源独立下载并验签 12 个文件，9 个资产 SHA-256/大小与 11 条 `SHA256SUMS` 全部一致。M4 仅补供应链，未安装/启动 Xray/Caddy。
>
> M4 本次正式发布实际采集 Xray-core **`v26.11.9`**、Caddy **`v2.11.9`**（发布时最新，以主源签名清单为准）；设计与上线验收证据见 [ADR-0005](docs/adr/0005-m4-base-package-supply-chain.md)、[M4 上线验收报告](docs/M4_REVIEW_REPORT.md)。
>
> 历史：M3 安装器 v1 已上线（`0.3.0-m3.4`，发布运行 [50011063139](https://github.com/meijia115/2027vpshub/actions/runs/50011063139)），见 [ADR-0004](docs/adr/0004-m3-signed-installer.md)、[M3 验证与上线验收报告](docs/M3_TEST_REPORT.md)；M2 已发布提交为 `7a718138ea56366f0c9afff8d655537a1a02140c`，见 [M2 验证与交付报告](docs/M2_TEST_REPORT.md)。M2 设计与资源证据：[ADR-0003](docs/adr/0003-m2-auth-security-foundation.md)；Linux amd64 空载 RSS 实测 **32,160 KiB（31.41 MiB）**，低于未放宽的 80 MiB 门禁。

## M5 候选：一键安装器 v2（待评审，未合并、未发布）

审查分支 `m5-installer-v2` 在已验收的 M4 `main`（`54d3486`）上扩展安装链，候选发布版本前缀为 `0.5.0-m5.<run_number>`。**正式线上仍是 M4，尚未发布 M5；本轮不改面板前端/API、签名信任根、强制上传回读或 80 MiB 面板 RSS 门禁。** 设计取舍与证据见 [ADR-0007](docs/adr/0007-m5-installer-runtime.md)、[M5 评审报告](docs/M5_REVIEW_REPORT.md)。

- 引导脚本先验证同一份受签清单的原始字节，再按当前架构核对并下载面板、安装程序、`xray-<tag>-linux-<arch>.zip` 与 `caddy-<tag>-linux-<arch>.tar.gz`；文件名/大小/SHA-256 全部来自清单，不写死版本。主源仍是 Alwaysdata；网络失败只有明确同意才试 GitHub，任何验签/大小/哈希不符立即中止且不切源。
- 安装程序独立复核两个归档的实际文件名、字节数和 SHA-256，再由 Go 标准库在私有暂存目录安全解包。Xray 只接受 `xray`、`geoip.dat`、`geosite.dat`、`LICENSE`（可忽略 `README.md`），Caddy 只接受 `caddy`、`LICENSE`（可忽略 `README.md`）；拒绝路径穿越、绝对路径、链接、设备/特殊文件、重复项、越界大小、压缩炸弹、意外可执行文件和脚本。随后核对官方二进制的版本，通过后才原子落位；不执行归档内脚本，不改写官方二进制。

| 项 | 固定布局 |
| --- | --- |
| Xray | `/opt/vpshub/xray/{xray,geoip.dat,geosite.dat,LICENSE}`，目录 `0755 root:root`，二进制 `0755 root:root`，数据/许可证 `0644 root:root`；配置 `/etc/vpshub/xray/placeholder.json` `0640 root:xray`，目录 `0750 root:xray` |
| Caddy | `/opt/vpshub/caddy/{caddy,LICENSE}`，目录 `0755 root:root`，二进制 `0755 root:root`，许可证 `0644 root:root`；配置 `/etc/vpshub/caddy/placeholder.json` `0640 root:caddy`，目录 `0750 root:caddy` |
| 服务 | 专用无登录用户/组 `xray`、`caddy`，独立 `/etc/systemd/system/xray.service`、`caddy.service`；失败时回滚本次新增文件、目录、用户/组、单元、启用和服务状态，清理异常如实报告 |

Xray 使用官方 v26.11.9 支持的 `tunnel`（旧称 dokodemo-door）最小占位入站：只绑定 `0.0.0.0:443` 的固定 TCP 接收端，唯一出口是 `blackhole`，无客户端认证字段、无路由/API/DNS、不能把连接转发到任意目标；探测 HTTP/SOCKS 代理均失败。Caddy 使用空路由的本机回环 HTTP 服务，仅 `127.0.0.1:8443`，显式设置 `automatic_https.disable=true` 并关闭 admin API，不定义站点、反代、证书或 TLS app，不产生 ACME/证书申请。**两者都不生成、不写入、不显示任何代理节点凭证、分享链接或二维码，也不宣称节点可用。**

服务均为 `active`、`enabled`、开机自启、`Restart=on-failure` 且有启动频率上限、只读根文件系统、空可写路径、最小能力集、OOM/内存/任务数/日志限制。Xray 仅额外拥有绑定 1024 以下端口所需的 `CAP_NET_BIND_SERVICE`；Caddy 绑定的 8443 无需任何 capability。安装器实际验收面板高位端口、Xray TCP 443 与 Caddy `127.0.0.1:8443` 由各自真实进程持有；安装器不监听 80、不改防火墙，只提示放行面板端口和 TCP 443。成功卡片保留 M3 面板访问信息，并如实显示软件已运行、占端口和“尚未配置任何代理节点”。

按老板最新“省时不返工”口径，已验收的 M1–M4 与旧测试结论直接沿用，不重做旧验收；只集中验证新增的 Xray/Caddy 安装运行及直接受影响的共享路径，未重复运行无关前端、2FA 或多环境验收。候选的本地定向测试、官方二进制实测/清理结果记录在 M5 评审报告与进度卡中。

## M3 一键安装（已上线，M3 版本 `0.3.0-m3.4`）

目标：在一台干净的 Debian 12+ 或 Ubuntu 24.04+（amd64/arm64）VPS 上，只安装 VPS Hub 面板本体、自签 HTTPS 证书与 systemd 服务。Xray、Caddy、acme.sh、系统防火墙管理、升级/重装/卸载向导均**不在 M3 范围**；不会监听 80/443/8443。

需要：`sudo` 权限、正在运行的 systemd，以及系统自带的 `curl`、`openssl`、`base64`、`sha256sum` 等基础工具。安装器不要求目标机有 Go、Node 或 Python。

在目标 VPS 的终端复制**整条命令**执行即可（无需克隆仓库；需要 `sudo` 权限）：

```bash
bash -c 'set -u; p=https://guitu.alwaysdata.net/install.sh; g=https://github.com/meijia115/2027vpshub/releases/download/registry-v1/install.sh; f=$(mktemp) || exit 1; t=0; trap "rm -f -- \"$f\"" EXIT; if ! curl -fsSL --connect-timeout 15 --max-time 180 --proto "=https" --proto-redir "=https" "$p" -o "$f"; then printf "%s\n" "Alwaysdata 主源引导脚本下载失败（网络超时、DNS、证书或站点不可用）。是否明确同意改用 GitHub 兜底源？[y/N]（只有 y/yes 才同意）：" >&2; IFS= read -r a || a=; case "${a,,}" in y|yes|是) t=1;; *) printf "你未同意切换，已安全退出。\n" >&2; exit 1;; esac; curl -fsSL --connect-timeout 15 --max-time 180 --proto "=https" --proto-redir "=https" "$g" -o "$f" || { printf "GitHub 兜底源也下载失败，已安全退出。\n" >&2; exit 1; }; fi; if [ "$t" = 1 ]; then sudo bash "$f" --fallback-consented; else sudo bash "$f"; fi'
```

> 上述 Alwaysdata 主源与 GitHub Release 兜底提供当前正式的已验签引导（现为 M4 版本 `0.4.0-m4.5`；M4 只扩充清单，未改变 M3 安装器的安装行为，仍只安装面板本体，不安装 Xray/Caddy）。此命令也是 M3 Debian 13 正式主源验收实际执行的命令。请勿直接用 `curl ... | sudo bash`：安装器需要终端读取中文交互问题和隐藏密码，本命令先把引导脚本存入私有临时文件，再以 `sudo bash` 运行。

安装过程中：

- 全程中文。HTTPS 端口默认给出一个随机高位空闲端口（可自填 **10000–65535**，80/443/8443 禁用）；入口路径默认随机 24 位；用户名默认 `admin`；密码输入不回显，**直接回车则自动生成 24 位高强度随机密码**，也可自行输入并二次确认。
- 安装程序先验签并核对已下载的安装程序/面板程序的大小与 SHA-256，再启动。**默认只访问 Alwaysdata 主源**；主源网络下载失败时说明原因并询问是否同意改试本项目 GitHub Release，拒绝就退出，绝不静默切源。**签名、哈希或大小校验失败立即中止，且不会改用兜底源**；同意兜底后仍先验签再校验文件。
- 引导脚本自身通过 HTTPS 获取，是信任边界：它内置本项目 Ed25519 公钥，后续清单必须用该公钥验签后才会被解析；被篡改的引导脚本本身或已失陷的 HTTPS 域名不在签名能防护的范围内。
- 自签 HTTPS 证书在本机生成：ECDSA P-256、SHA-256、有效期 365 天，SAN 含 `127.0.0.1`、检测到的本机 IP 与（若探测成功的）公网 IP、`localhost`。私钥文件 `0640 root:vpshub`、证书目录 `0750 root:vpshub`。
- 静态二进制位于 `/opt/vpshub/vpshub`（`0755 root:root`，目录只读），运行数据位于 `/var/lib/vpshub`（`0700 vpshub:vpshub`，`panel.db`/`master.key` 仍为 `0600`），证书与配置位于 `/etc/vpshub/tls/`，systemd 单元为 `/etc/systemd/system/vpshub.service`，专用无登录用户为 `vpshub`。服务使用 systemd 沙箱、限内存/任务数/日志速率，只允许写数据目录。
- 安装完成前会用**本次生成的自签证书**严格校验本机 `https://127.0.0.1:<端口>/healthz`（不关闭 TLS 校验）；成功后终端黄色高亮显示登录卡片一次，包含访问地址、管理员用户名、密码、自签证书“高级 → 继续前往”说明与 `sudo systemctl` 管理命令。密码只显示一次，不写入程序、配置、数据库明文或日志。
- 自动探测公网 IP 失败**不会**判安装失败：卡片会提示用本机网卡地址或把主机部分替换为云控制台公网 IP。安装器**不修改任何系统防火墙或云安全组**；若检测到可能启用本机防火墙会明确警告。仅在云安全组/防火墙放行所选 TCP 端口并从外网执行 `curl -k https://<公网IP>:<端口>/healthz` 返回 `status ok` 后，才能确认公网可达；本机安装器不会替你宣称已验证公网。
- 发现 `/opt/vpshub`、`/var/lib/vpshub`、`/etc/vpshub`、`vpshub.service` 或系统用户/用户组已存在时，拒绝覆盖并保留原数据，提示升级/重装向导属于后续版本。安装自身失败会自动回滚本次创建的内容（用户、程序、证书、数据、单元、启用状态）。
- 本版**没有**升级、覆盖重装、卸载、`vps_openip`、`vps_reset`、`vps_update` 或完整防火墙管理。证书 365 天后到期；续期/升级流程留待后续版本。

### M3 发布与测试入口

- 发布清单新增 `vpshub` 包的 `noarch` 资产 `install.sh`（签名引导）以及 `vpshub-installer` 包（`amd64`/`arm64` 安装程序）；面板包仍有 `amd64`/`arm64` 静态二进制。它们在 `dist` 中由流水线按实际字节计算 SHA-256 和大小、写入同一份 `deps-manifest.json` 并 Ed25519 签名；版本前缀为 `0.3.0-m3.<run_number>`，Alwaysdata 强制上传/回读和独立验签保持必需。
- 只读审查 CI：`.github/workflows/m2-checks.yml`（名称 M3 review checks，触发分支含 `m3-installer`），无生产 Secrets，不发布。Ubuntu 作业会真实执行引导脚本、验签下载、安装布局、systemd 服务、HTTPS 健康、登录/2FA 及已有安装拒绝保护。正式发布由合并到 `main` 触发，不走只读审查 CI。
- 本地离线测试：`go test ./internal/installer ./cmd/vpshub-installer`、`python3 -m unittest scripts.tests.test_install_bootstrap`；全部测试命令见下文“本地开发与测试”。

## M4 底座软件签名源（已上线，当前版本 `0.4.0-m4.5`）

M4 只补软件供应链：把 **Xray-core（官方 `XTLS/Xray-core`）** 与 **Caddy（官方 `caddyserver/caddy`）** 的官方正式“发布时最新”版本纳入新项目自己的同一份受签清单，供下一里程碑安装器消费。**本轮不安装/启动 Xray 或 Caddy，不写 systemd 单元或服务配置，不改面板 Go/前端/认证，也不改 `install.sh`/`vpshub-installer` 的部署逻辑。**

M4 已于 2026-12-17 通过负责人评审，以非快进合并提交 `e77b9fbbb8ab0ac509febfa7f02398714b0e1f18` 合并到 `main` 并正式发布 `0.4.0-m4.5`（运行 [50017336238](https://github.com/meijia115/2027vpshub/actions/runs/50017336238) 全部作业 success）；从 Alwaysdata 独立验签 12 个文件通过。发布时实际采集 Xray-core `v26.11.9`、Caddy `v2.11.9`（以主源签名清单为准），完整资产 SHA-256 与独立验收见 [M4 上线验收报告](docs/M4_REVIEW_REPORT.md)。

| 包 | 官方仓库 | 版本策略 | 允许升级 | amd64 / arm64 官方资产与上游摘要 |
| --- | --- | --- | --- | --- |
| `xray` | `XTLS/Xray-core` | 发布时最新（`policy: "latest"`） | 是（`upgrade: true`） | `Xray-linux-64.zip` / `Xray-linux-arm64-v8a.zip`；核对每个归档官方 `.dgst` 的 SHA2-256（存在 SHA2-512 时同时核对） |
| `caddy` | `caddyserver/caddy` | 发布时最新（`policy: "latest"`） | 否（`upgrade: false`） | `caddy_<ver>_linux_amd64.tar.gz` / `caddy_<ver>_linux_arm64.tar.gz`；核对官方 `checksums.txt` 的 SHA-512 |

- `scripts/collect_upstream.py` 每次现查官方 release 的 `releases/latest`，精确匹配资产名（Xray arm64 只接受 `-arm64-v8a`；Caddy 只接受版本段去掉前缀 `v` 的 `_linux_amd64.tar.gz` / `_linux_arm64.tar.gz`），拒绝预发布/草稿、错误命名、缺架构、非官方下载地址与摘要不符；GitHub API `digest` 若存在也必须匹配。下载只写私有暂存目录，两个包全部校验通过后才原子落盘版本化归档（`xray-<tag>-linux-<arch>.zip`、`caddy-<tag>-linux-<arch>.tar.gz`）与计划；任何失败都会清理本次暂存/已移动文件，不生成半套清单。下载内容从不执行。
- `registry.yml` 在原有面板/安装器计划之后采集并合并为一份清单：**4 个包（`vpshub`、`vpshub-installer`、`xray`、`caddy`）、9 个资产**；仍按磁盘实际字节计算哈希与大小、同一个 Ed25519 签名、`SHA256SUMS`、GitHub Release 兜底、Alwaysdata 强制上传/回读与独立 `verify-primary`。版本前缀改为 `0.4.0-m4.<run_number>`，面板/安装器同步，M3 `install.sh` 的清单声明约定不变。Alwaysdata 缺凭据或失败仍必败；不新增 Secrets，采集只使用 GitHub 自动提供、短暂的只读 `GITHUB_TOKEN` 调 `api.github.com`。
- `verify_release.mjs` 先验签再逐个核对所有包、所有资产的大小与 SHA-256，并明确检查 Xray/Caddy 的官方仓库、`latest` 策略、`upgrade`（true/false）、稳定版本标签、恰好 `amd64`/`arm64` 与固定文件名规则；Xray 改字节、Caddy 改大小、清单改任意字节均拒绝。
- 只读审查 CI `m2-checks.yml`（名称 M4 review checks）新增 `m4-base-packages` 触发分支，并在该分支运行真实上游 dry-run（只采集，输出/上传版本、官方文件名与 SHA-256 元数据报告；不签名发布）；完整测试与真实 dry-run 结果见 [M4 上线验收报告](docs/M4_REVIEW_REPORT.md)。
- 归档本轮保持上游原样：实测 Xray zip 根成员为 `xray`、`geosite.dat`、`geoip.dat`、`README.md`、`LICENSE`；Caddy tar.gz 根成员为 `caddy`、`README.md`、`LICENSE`。安全解包、落位、许可证保留、服务配置与升级回滚全部留给下一里程碑，详见 [ADR-0005](docs/adr/0005-m4-base-package-supply-chain.md)。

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

## 本地开发与测试（M4 沿用 M3 命令并新增底座采集用例）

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
bash -n scripts/install_bootstrap.sh.in scripts/ci_linux_install_e2e.sh
```

`go test ./...` 自动包含 `internal/installer`（交互、布局、回滚、真实 TLS 健康等）和 `cmd/vpshub-installer`。Python 测试包含 M3 引导测试（用临时测试密钥与假 `curl` 验证主源/同意切源/兜底仍验签/篡改拒绝）以及 M4 的 `scripts/tests/test_collect_upstream.py`、`scripts/tests/test_m4_pipeline.py`：用固定假上游响应与临时 Ed25519 测试密钥验证 Xray/Caddy 版本解析、精确资产选择、上游摘要校验、限流/错误重试、失败清理、4 包 9 资产清单、签名验签、11 条 `SHA256SUMS`、Alwaysdata 发布器库存装载与 `verify_release` 篡改拒绝；其中跨语言流水线用例要求本机 `node` 在 `PATH` 上。Node 测试 `scripts/tests/test_release.mjs` 覆盖四包契约与逐资产篡改拒绝。真实 Ubuntu 安装链（sudo、systemd、systemd-analyze、HTTPS、登录与 2FA）仍由 `.github/workflows/m2-checks.yml` 的 `installer-linux-e2e` 作业在临时 GitHub 托管机上执行，M3 证据见 [M3 验证与上线验收报告](docs/M3_TEST_REPORT.md)；`-race`、RSS 门禁和完整回归仍由只读 CI 运行。测试只用临时目录、临时密码/测试密钥与本机回环服务，不读取任何真实签名私钥、FTP 账密或生产数据。

M4 需要真实上游采集验证时（不发布；GitHub API 匿名限流时可在本机设置自己的只读 `GITHUB_TOKEN` 环境变量，勿写入文件或终端历史）：

```bash
python3 scripts/collect_upstream.py --out .work/upstream-dist \
  --plan .work/upstream-plan.json --report .work/upstream-report.json
```

## 目录说明

| 路径 | 用途 |
| --- | --- |
| `cmd/vpshub/` | 面板入口：`init` 本机初始化、`serve` 监听/优雅退出、`version` |
| `cmd/vpshub-installer/`、`internal/installer/` | M3 首次安装程序：中文交互、环境检查、自签证书、systemd 单元、严格 HTTPS 健康、回滚（仅安装时运行） |
| `internal/store/` | SQLite 打开/PRAGMA、私有限制、版本化迁移与迁移前一致性备份 |
| `internal/vault/` | 0600 主密钥创建/读取、AES-256-GCM、域分离 HMAC |
| `internal/auth/` | 口令/策略、会话、CSRF 预认证、限速审计、TOTP/恢复码与本机应急接口 |
| `internal/app/` | HTTP 路由、同源/CSRF 中间件、Cookie、静态资源、安全响应头、脱敏日志 |
| `internal/registry/`、`keys/` | M1 签名公钥内嵌与验签原语（未改） |
| `web/` | Vue 3 + TypeScript 严格模式 + Vite + Element Plus 源码与 `embed` 入口 |
| `docs/adr/0001…0002`、`docs/M1_TEST_REPORT.md` | M1 发布底座/骨架/线上验收历史记录（M1 报告的当时证据不变，顶部仅加 M2 后续状态注记） |
| `docs/adr/0003-m2-auth-security-foundation.md`、`docs/M2_TEST_REPORT.md` | M2 设计决定、依赖与资源/测试/验收报告 |
| `docs/adr/0004-m3-signed-installer.md`、`docs/M3_TEST_REPORT.md` | M3 自签安装、信任边界、权限/回滚设计与真机/正式上线验收证据 |
| `docs/adr/0005-m4-base-package-supply-chain.md`、`docs/M4_REVIEW_REPORT.md` | M4 Xray/Caddy 官方源采集、摘要/升级策略、4 包签名清单设计与上线验收证据 |
| `docs/adr/0007-m5-installer-runtime.md`、`docs/M5_REVIEW_REPORT.md` | M5 候选：Xray/Caddy 受签安装、安全解包、最小惰性运行、权限/回滚与真机验证证据（待评审，未合并、未发布） |
| `.github/workflows/registry.yml` | 唯一发布工作流（只在 `main` 触发）：M4 构建面板/安装程序、渲染 `install.sh`、采集 Xray/Caddy 官方最新正式版并合并为统一 4 包签名清单，强制上传 Alwaysdata/回读/独立验签；审查分支与纯文档推送不会运行它 |
| `.github/workflows/m2-checks.yml` | 只读审查 CI（文件名沿用）：前端类型检查/构建、gofmt/vet/测试/race、Python/Node 离线回归、Linux 静态二进制与 80 MiB RSS 门禁、临时 Ubuntu 真实安装/systemd/HTTPS/登录 2FA 作业，以及在 M4 审查分支/手动审查时运行的真实上游 dry-run（只读、无发布）；不读取仓库 Secrets |
| `scripts/` | M1/M2 签名、清单、校验和、发布与独立验签；M3 引导模板/渲染；M4 `collect_upstream.py` 官方源采集与 `combine_plans.py` 计划合并、离线测试和只读 CI 辅助脚本。目标机运行时不依赖 Go/Node/Python |

## 发布契约（M1/M2 红线，M3 追加安装资产，M4 追加底座包）

`main` 的签名发布链仍以 Alwaysdata 为主源、GitHub 为兜底；M4 保留这条链的验签、哈希、强制上传与回读逻辑，已通过评审并以 `--no-ff` 合并到 `main` 后由 `registry.yml` 正式发布 `0.4.0-m4.5`（当前线上版本）。本次发布未改签名密钥、Alwaysdata 强制步骤或 80 MiB 门禁。

### 清单与签名

- `dist/deps-manifest.json` 是 UTF-8 JSON，`schema_version: 1`，字段遵循 v2.0 §6.2：顶层 `schema_version`、`snapshot_tag`、`sequence`、`issued_at`、`synced_at`、`packages`；每包 `slug`、`display_name`、`repo`、`version`、`policy`、`upgrade`、`synced_at`、`assets`。面板包 `slug: "vpshub"`、`policy: "semver"`、`upgrade: true`，资产为 `amd64`/`arm64` 静态 Linux 二进制及 `noarch` 的 `install.sh`；M3 包含 `vpshub-installer` 包（`policy: "pinned"`、`upgrade: false`）的 `amd64`/`arm64` 安装程序；M4 再要求 `xray`（`policy: "latest"`、`upgrade: true`、官方仓库 `XTLS/Xray-core`）与 `caddy`（`policy: "latest"`、`upgrade: false`、官方仓库 `caddyserver/caddy`）各含且仅含 `amd64`/`arm64` 两个版本化归档资产（`xray-<version>-linux-<arch>.zip`、`caddy-<version>-linux-<arch>.tar.gz`）。`verify_release.mjs` 先验签，再逐个核对全部 4 个包、9 个资产的大小与 SHA-256，并强制检查上述版本、架构、仓库、策略与升级标志。
- M4 上游采集只访问两个官方 GitHub 仓库的 `releases/latest` 与对应 release 资产：拒绝预发布/草稿、错误命名、缺架构、非官方地址或上游摘要不符；版本不写死。上游摘要（Xray `.dgst`、Caddy `checksums.txt`、GitHub API `digest` 若存在）全部核对后，由本项目 Ed25519 清单最终约束。真实上游 dry-run 只输出/上传元数据报告，不发布；详见 [ADR-0005](docs/adr/0005-m4-base-package-supply-chain.md)。
- `deps-manifest.sig` 是 64 字节 Ed25519 签名值的标准 Base64 单行 + LF，签名对象是清单**原始字节**。签名前确认私钥与仓库公钥为同一对；签名后先用仓库公钥验签，再生成 `SHA256SUMS`。
- `SHA256SUMS` 只覆盖清单实际声明的资产、`deps-manifest.json`、`deps-manifest.sig`，按文件名排序；上传器再次核对清单/签名/校验和/资产并拒绝多余或缺失文件。
- **Alwaysdata 上传顺序**：全部资产 → `deps-manifest.sig` → `deps-manifest.json` → `SHA256SUMS`；每个文件先写隐藏临时名再改名，先 FTPS 回读、全部结束后再公开 HTTPS 回读。缺 `ALWAYSDATA_FTP_USER`/`ALWAYSDATA_FTP_PASSWORD`、上传/改名/回读失败、公开 HTTPS 内容不一致都会使工作流失败；没有跳过开关。最后独立 `verify-primary` 作业重新从 Alwaysdata 下载、验签并核对每个资产 SHA-256 与大小。
- 版本/标签：当前线上为 M4 **`0.4.0-m4.5`**（`0.4.0-m4.<GITHUB_RUN_NUMBER>`，面板与安装器同步；发布时实际采集 Xray-core `v26.11.9`、Caddy `v2.11.9`），滚动 Release 标签仍 `registry-v1`。历史 M1/M2/M3 发布与报告保留。
- 切源红线：安装器默认只访问 Alwaysdata 主源；主源网络下载失败时必须用中文说明原因并取得用户明确同意后才可访问 GitHub 兜底，拒绝即退出；签名/哈希/大小失败立即终止且不切源。M3 首次实现了这个下载器/引导流程，并保留“同意后仍先验签”的规则。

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

M4 没有新增 Secrets，也没有向代码、日志、测试夹具、文档或对话输出任何真实 Secret 值；测试只临时生成测试密钥并用假上游响应。发布时仍只由既有 GitHub Actions 运行器读取已配置的 Secrets；M4 采集与只读审查 dry-run 仅使用 GitHub 自动提供、短暂的只读 `GITHUB_TOKEN` 调 `api.github.com`，且只向该固定主机发送。只读 `m2-checks.yml` 只有 `contents: read`，不引用 `secrets.*`，无法发布。

## 发布记录与后续步骤

- M1 历史线上版本为 `0.1.0-m1.2`，两次真实发布/独立验签记录在 [M1 报告](docs/M1_TEST_REPORT.md)。
- **M2 发布（2026-12-17）**：负责人评审通过审查分支 `m2-auth-foundation @ 116a776` 后，用非快进合并提交 `7a718138ea56366f0c9afff8d655537a1a02140c` 合并到 `main` 并推送。该次 push 触发唯一一次发布运行 [49999424073](https://github.com/meijia115/2027vpshub/actions/runs/49999424073)，六个作业全部 success；工作流发布 `vpshub 0.2.0-m2.3`，Alwaysdata 强制上传/回读与 `verify-primary` 成功，GitHub Release 兜底步骤成功。
- **独立主源验收（最终复核）**：本轮新建目录并重新从 `https://guitu.alwaysdata.net/` 实际下载 `deps-manifest.json`、`deps-manifest.sig`、`SHA256SUMS`、`vpshub-0.2.0-m2.3-linux-amd64`、`vpshub-0.2.0-m2.3-linux-arm64`；仓库验签脚本与仅用 Node 内置 `crypto` 的独立验签均通过，两个资产 SHA-256 与大小均与已签名清单一致，GNU `sha256sum --strict -c SHA256SUMS` 四条全部 `OK`，`SHA256SUMS` 条目集合精确无多余。详细哈希/大小见 [M2 报告第 8 节](docs/M2_TEST_REPORT.md)。
- 发布收尾只更新 `README.md` 与 `docs/` 证据，不修改 `registry.yml` 的触发路径（不匹配 `registry.yml` 的 `paths`），因此不会触发无意义的再次发版；本次 M2 发布没有改签名密钥、强制 Alwaysdata 步骤或 80 MiB RSS 门禁。
- **M3 发布（2026-12-17）**：负责人评审通过审查分支 `m3-installer @ 20d2c6e` 后，以保留历史的非快进合并提交 `37a191ea50fc502e6714c9edfd570dd95bd7a1c9` 合并到 `main` 并推送。发布运行 [50011063139](https://github.com/meijia115/2027vpshub/actions/runs/50011063139)（`run_number=4`）六个作业全部 success：preflight、verify（含 race）、amd64/arm64 静态面板与安装程序构建、签名/GitHub 兜底/Alwaysdata 强制上传回读、独立 `verify-primary`。工作流发布 `0.3.0-m3.4`。
- **M3 独立主源验收**：从 `https://guitu.alwaysdata.net/` 实际下载正式 `deps-manifest.json`、`deps-manifest.sig`、`SHA256SUMS`、`install.sh`、两个 `vpshub-installer` 与两个 `vpshub` 面板二进制；仅用 Node 内置 `crypto` 的独立验签与仓库 `verify_release.mjs` 均通过，5 个资产 SHA-256 与大小全部匹配，`SHA256SUMS` 7 条精确无多余且 GNU `sha256sum --strict -c` 全 OK；`install.sh` 内的版本、资产名、4 组大小/摘要、内置公钥和来源 URL 与签名清单/仓库公钥一致。完整哈希见 [M3 报告](docs/M3_TEST_REPORT.md)。
- **M3 真机复验**：在清理后的 Debian 13 测试机运行本 README 的官方一条命令，确认默认只走 Alwaysdata 主源且未出现兜底询问；成功安装正式签名资产（`/opt/vpshub/vpshub` 的 SHA-256 与线上 amd64 资产一致），登录卡片正常、密码仅显示一次、systemd active/enabled、严格 `curl --cacert` 的 `/healthz` 返回版本 `0.3.0-m3.4`、管理员密码登录与 TOTP 绑定/二次验证成功；测后清理并确认 Apache2/SSH 仍 active、仅 22/80 端口监听。随机测试密码未写入报告。
- **M3 上线验收结论：通过，可按已评审范围交付。** 本次发布未改签名密钥、Alwaysdata 强制步骤或 80 MiB 门禁；README/报告/ADR 等纯文档收尾提交不匹配 `registry.yml` 触发路径，不会再次发版。
- **M4 发布（2026-12-17）**：负责人评审通过审查分支 `m4-base-packages @ b748d3e` 后，以保留历史的非快进合并提交 `e77b9fbbb8ab0ac509febfa7f02398714b0e1f18` 合并到 `main` 并推送。正式发布运行 [50017336238](https://github.com/meijia115/2027vpshub/actions/runs/50017336238)（`run_number=5`，4m35s）的六个作业全部 success：`preflight`、`verify`（含 Go race、Python 53 项、Node 31 项）、amd64/arm64 `binaries`（含 80 MiB RSS 门禁）、`publish`（采集 Xray/Caddy 官方最新、统一清单签名、GitHub 兜底、Alwaysdata 强制上传回读）、独立 `verify-primary`。发布版本 **`0.4.0-m4.5`**，实际采集 Xray-core **`v26.11.9`**、Caddy **`v2.11.9`**。
- **M4 独立主源验收**：从 `https://guitu.alwaysdata.net/` 独立重新下载清单、签名、`SHA256SUMS` 与全部 9 个资产（12 个文件），仅用 Node 内置 `crypto` 的独立脚本配合仓库固定公钥验签通过；9 资产 SHA-256/大小、11 条 `SHA256SUMS`、Xray/Caddy 的升级/仓库/策略/版本/文件名、`install.sh` 版本与 12 项内嵌值、M3 声明兼容性全部通过。完整摘要与证据见 [M4 上线验收报告](docs/M4_REVIEW_REPORT.md)。
- **M4 审查阶段记录（历史）**：审查分支推送触发只读 `m2-checks.yml` 运行 [50014581187](https://github.com/meijia115/2027vpshub/actions/runs/50014581187)，`verify`、`installer-linux-e2e`（M3 真实 Ubuntu 安装 E2E）与 `upstream-dry-run` 三个作业全部 success；详情见 [M4 上线验收报告](docs/M4_REVIEW_REPORT.md) 第 5 节。

## 工程决定与延伸阅读

- [ADR-0001：M1 签名发布底座](docs/adr/0001-m1-signed-release-foundation.md)
- [ADR-0002：M1 最小 Go 面板与低资源基线](docs/adr/0002-m1-panel-skeleton.md)
- [ADR-0003：M2 持久化配置、管理员认证与安全基座](docs/adr/0003-m2-auth-security-foundation.md)
- [ADR-0004：M3 一键安装器 v1 与自签 HTTPS/systemd 落位](docs/adr/0004-m3-signed-installer.md)
- [ADR-0005：M4 底座软件签名源（Xray-core 与 Caddy）](docs/adr/0005-m4-base-package-supply-chain.md)
- [M1 验证与上线验收报告](docs/M1_TEST_REPORT.md)
- [M2 验证与交付报告](docs/M2_TEST_REPORT.md)
- [M3 验证与上线验收报告](docs/M3_TEST_REPORT.md)
- [M4 上线验收报告](docs/M4_REVIEW_REPORT.md)
- 需求基线：工作目录上一级的 `vps_hub_v2.md`，不在本仓库内修改。

## 许可证

本项目代码采用 [MIT License](LICENSE)。第三方 Go 模块与前端构建依赖沿用各自许可证（详见 ADR-0003），不把第三方源码复制进本项目。
