# VPS Hub M3 验证与上线验收报告

> 状态：**已上线并通过项目负责人验收（2026-12-17）**。审查分支 `m3-installer @ 20d2c6e` 已合并到 `main`（合并提交 `37a191ea50fc502e6714c9edfd570dd95bd7a1c9`）；正式发布运行 [50011063139](https://github.com/meijia115/2027vpshub/actions/runs/50011063139) 全部作业 success，版本 **`0.3.0-m3.4`**。已从 Alwaysdata 主源独立下载并验签全部 5 个正式资产、清单、签名和校验和，并在清理后的 Debian 13 测试机用 README 正式官方命令完成主源安装、登录与 TOTP 复验后清理。

## 1. 结论

M3 安装器 v1（仅全新安装面板本体 + 自签 HTTPS + systemd）已完成开发、本地/真机/只读 CI 审查，并已由项目负责人批准合并、正式发布和上线验收。审查阶段用一次性测试密钥与回环 HTTPS 镜像验证了安装、登录卡片、严格 HTTPS 健康、密码登录、TOTP 绑定/二次登录、已有安装拒绝、重启持久性与回滚；上线后从 Alwaysdata 独立下载正式 `0.3.0-m3.4` 产物验签，并在清理后的 Debian 13 上用 README 官方一条命令从主源完成真机安装与登录/TOTP 复验。

- 基线：`main @ 805e5e0227f329b2896843e65af60356f3fb6158`
- 审查分支：`m3-installer`；代码候选提交：`3833a17f0e6877e496161b642e1e7ef69d7d4003`
- 相关提交：`ea40860`（安装器/引导/清单/CI/文档初稿）、`17ffb52`（CI 失败定位注记）、`d99e95b`（真机发现并修复：关闭回显竞态、`[Install]` 开机自启）、`87e693a`（自签证书改为受限根以兼容严格 `curl --cacert`）、`b69893a`（修复 M2 既有测试的 base64 尾字符随机误报）、`3833a17`（CI 非特权用户复制公开证书到私有测试文件后再做客户端校验，不改 `/etc/vpshub/tls` 的 0750 权限）、`20d2c6e`（文档收尾 `[skip ci]`）
- 最终 `main`：合并提交 `37a191ea50fc502e6714c9edfd570dd95bd7a1c9`，完整包含 `20d2c6e` 及全部代码历史；正式发布 [50011063139](https://github.com/meijia115/2027vpshub/actions/runs/50011063139)（`run_number=4`，completed/success）
- 设计说明：[ADR-0004](adr/0004-m3-signed-installer.md)；安装用法：[README](../README.md)

## 2. 交付内容与安装器实际行为

- 两段式：已签名 `install.sh`（`vpshub` 包 `noarch` 资产，静态引导）→ 先用内置 Ed25519 公钥验签清单原始字节，再核对清单声明的资产大小/SHA-256，才下载并执行 `vpshub-installer`（独立静态二进制，`vpshub-installer` 包 `amd64`/`arm64`）。面板本体仍是独立静态 `vpshub` 二进制。
- 发布计划版本前缀 `0.3.0-m3.<GITHUB_RUN_NUMBER>`；`registry.yml` 构建安装程序、渲染 `install.sh`、生成统一签名清单，保留 Alwaysdata 强制上传/回读/独立主源验签。`verify_release.mjs` 扩展强制核对 `install.sh`、`vpshub-installer` 两个架构及版本一致。本分支未运行发布工作流。
- 主源/同意切源：默认只请求 `https://guitu.alwaysdata.net/`。网络下载失败时中文说明原因并询问，只有明确输入 `y`/`yes`/`是` 才试 GitHub Release；拒绝/空输入退出且未请求兜底；签名、大小、SHA-256 或清单声明不一致立即中止，不询问、不切源；同意后同样完整验签再核对文件。README 的初始加载命令对引导脚本自身下载采用相同同意规则。
- 交互与安全：中文 4 项输入，HTTPS 端口随机高位空闲默认（可填 10000–65535；禁用 80/443/8443）；入口随机 24 位；用户名默认 `admin`；密码留空自动生成 24 位并符合 M2 策略，手动密码二次隐藏确认。Linux 终端在打印提示前先关闭 ECHO，读完恢复，避免粘贴/自动输入被回显；密码只经标准输入传给现有 `vpshub init --password-stdin`，不进入参数、配置、持久化明文或日志，只在成功卡片显示一次。
- 落位：`/opt/vpshub/vpshub`（`0755 root:root`）、`/var/lib/vpshub`（`0700 vpshub:vpshub`；`panel.db`/`master.key` `0600`）、`/etc/vpshub/tls`（`0750 root:vpshub`；`server.crt 0644 root:root`，`server.key 0640 root:vpshub`）、`/etc/systemd/system/vpshub.service`（`0644`）。专用无登录用户/组 `vpshub`。systemd 开机自启、失败重启与 300 秒 5 次频率保护、空 capability、`ProtectSystem=strict`、只读程序/配置、唯一可写 `/var/lib/vpshub`、内存/任务/日志速率限制。
- 自签证书：本机 OpenSSL 生成 ECDSA P-256/SHA-256、365 天、SAN 含 `127.0.0.1`、`localhost`、探测到的公网 IPv4 与本机接口地址；自签根 `CA:TRUE, pathlen:0`，仅 digitalSignature/keyCertSign + serverAuth EKU。安装程序解析并核对有效期、用途、SAN、路径长度后才落位。
- 健康与卡片：用本次生成证书作为 trust anchor 严格访问 `https://127.0.0.1:<端口>/healthz`（不关闭 TLS 校验），并确认为 active；成功后才高亮打印完整登录卡片和 `sudo systemctl` 管理命令。公网 IP 探测失败不导致安装失败，改用本机 IP 或占位符并提示。安装器不修改系统/云防火墙；检测到可能启用的本机防火墙时警告，始终说明仅验证本机 HTTPS、公网可达性未验证。
- 防覆盖/回滚：发现任一受管路径或 `vpshub` 用户/组已存在即拒绝，不写任何东西；安装自身失败时按本次创建清单停止/禁用服务、删除单元并重载、删除新建数据/证书/配置/程序/用户组，只清理自己创建的内容，共享目录/无关文件不动；清理失败会明确报告。
- M2 语义及安全默认值未改；仅修正一条 M2 测试的随机误报（篡改 base64 末位可能只改填充位、解码字节不变；改为篡改首位），不改业务逻辑。

## 3. 本地验证（Windows 开发机，2026-12-17）

| 检查 | 结果 |
| --- | --- |
| `gofmt -l cmd internal keys web/embed.go` | 无输出 |
| `go vet ./...` | 通过 |
| `go test -count=1 ./...` | 全部包通过；新增 `internal/installer`/`cmd/vpshub-installer` 用例通过。`go test -count=100 ./internal/auth -run '^TestPreauthTokenExpiryAndTamper$'` 通过 |
| Python `unittest discover -s scripts/tests -p 'test_*.py'` | **35 项通过**，含清单/校验和/发布器/引导（11 项 bootstrap 用例）与 README 加载命令同意规则 |
| Node `--test test_signing.mjs test_release.mjs` | **9 项通过**（含 M3 noarch/installer 清单契约与篡改拒绝） |
| `bash -n` 模板、CI 脚本、README 加载命令、渲染后引导 | 通过 |
| `actionlint` 两个工作流 | 通过 |
| `compileall scripts` | 通过 |

新增 Go 测试覆盖：环境/权限/架构/systemd/工具/版本前缀解析，端口与用户名/入口/密码默认和非法输入回显，成功落位/权限/归属/卡片/sudo 命令/服务启动，密码未进参数/文件/journal，真实本机 TLS 健康只信任安装证书且拒绝其他自签证书，临时故障重试，公网 IP 探测失败仍成功，已有数据拒绝覆盖，多处失败与初始化遗留半状态的清理、回滚异常上报，二进制 SHA/版本不符在改动前拒绝，随机密码策略，旧安装数据完整性等。引导测试覆盖：主源成功顺序、主源失败拒绝/空输入不请求兜底、同意 y/YES/是 后回退且仍验签、签名坏/非 Base64/错误签名、哈希/大小/清单声明篡改、兜底仍验签、`--fallback-consented` 仍验签、不支持参数不下载等。

## 4. 真实 Debian 13 测试机验收（所有者提供）

环境：仅连接 `127.0.0.1:2222` 的 Debian GNU/Linux 13 (trixie) amd64，1 vCPU / 约 2 GiB 内存（另有 swap），systemd 257，OpenSSL 3.5.10，curl 8.14.1，Python 3；已有 Apache2 在 80 端口、sshd 在 22，均未改动。

测试方式：用临时生成的测试 Ed25519 密钥和本地回环 HTTPS 测试镜像（端口 28443）提供 `0.3.0-m3.review` 资产（面板/安装器为真实 Linux amd64 构建；清单/签名/引导由本分支代码生成），通过真实 SSH 在 VM 上以 root 运行同一引导/安装程序。**这不是 Alwaysdata 生产发布版本的验证**；未使用、未写入任何生产密钥。

实际结果：

| 项目 | 结果 |
| --- | --- |
| 中文交互安装（真实 PTY） | 退出码 0；自选高位端口 28643、自定义入口、admin、随机 24 位密码；卡片包含访问 URL、用户名、密码、自签证书说明、管理命令、防火墙/公网未验证提示 |
| 密码不回显 | 修复后在真实 PTY 终端输出中测试密码出现 **恰好 1 次**（仅登录卡片）；非终端/错误信息不打印密码 |
| 不自留明文 | 在 `/opt/vpshub`、`/etc/vpshub`、`/var/lib/vpshub` 与 `journalctl -u vpshub` 中未找到测试密码明文 |
| 目录/权限/归属 | `stat` 逐项核对：`/opt/vpshub`、二进制 `755 root:root`；数据目录 `700 vpshub:vpshub`，`panel.db`/`master.key` `600 vpshub:vpshub`；`/etc/vpshub` `755 root:root`；`tls` `750 root:vpshub`；证书 `644 root:root`；私钥 `640 root:vpshub`；unit `644 root:root` |
| systemd | `systemctl is-active` = active，`systemctl is-enabled` = enabled；`systemd-analyze verify /etc/systemd/system/vpshub.service` 通过；`Restart=on-failure`、`RestartUSec=5s`、`ProtectSystem=strict`、`NoNewPrivileges=yes` 等已生效 |
| 自签 HTTPS/入口 | `curl --cacert /etc/vpshub/tls/server.crt https://127.0.0.1:28643/healthz` 返回 `{"status":"ok","service":"vpshub","version":"0.3.0-m3.review"}`；登录入口页可访问并引用前端资产；证书解析为 ecdsa-with-SHA256、prime256v1、CA:TRUE pathlen:0、Digital Signature/Certificate Sign、TLS Web Server Authentication、到期 2027-12-17 |
| 登录与 2FA | 通过真实 HTTPS 脚本（证书校验）完成：密码首次登录 → 会话 → TOTP setup → 确认并得到 10 个恢复码 → 退出 → 再登录要求 TOTP → 新步长动态码二次验证成功 → 会话显示 `totp_enabled=true`；输出 `E2E_LOGIN_PASSWORD_AND_TOTP_OK` |
| 资源门禁 | 两次最终安装后进程 `VmRSS` 分别为 34,460 KiB、32,884 KiB（约 33.65 / 32.11 MiB），均低于 80 MiB 门禁；M3 不新增常驻进程 |
| 已有安装拒绝 | 对已安装 VM 再次运行引导：退出码 1，提示“检测到已有 VPS Hub 安装或遗留路径”；`panel.db`/`master.key` 的 SHA-256 均不变，服务仍 active，未改原数据/归属 |
| 重启持久性 | `systemctl reboot` 后重新连接：`active`/`enabled`，HTTPS `/healthz` 正常，`panel.db`/`master.key` 权限保留；SQLite 只读查询确认 `admins=1`、`confirmed_totp=1`、未用恢复码 `10` |
| 无关服务与清理 | 测试前后 Apache2 均 active 且 80 端口未动；测试结束已移除本次安装的 `vpshub` 服务/用户/目录并停止回环测试镜像，核验受管路径与 `vpshub` 用户/组不存在，Apache2 仍 active。测试机 `/tmp` 已被重启清空 |

**排错归类（产品缺陷 / 测试夹具或 CI 环境 / 未验证）：**

- **产品缺陷，已修并真机复验：**
  1. 初版 unit 缺少 `[Install] WantedBy=multi-user.target`，`systemctl is-enabled` 为 `static`，重启后不会自启；补充 `[Install]` 后真机变为 `enabled` 并通过重启验证。
  2. 初版“先打印提示、再调用 `term.ReadPassword`”在 PTY 自动发送输入时存在回显竞态，终端记录中测试密码出现 3 次；改为打印提示前用 Linux termios 关闭 ECHO（保留 ICANON/ISIG，读完立即恢复）后真机降至恰好 1 次，CI 也加普通终端输出断言。
- **兼容性加固（不是已证实的必现产品缺陷）：** 自签证书从 `CA:FALSE` 叶改为受限自签根 `CA:TRUE, pathlen:0` 并加 keyCertSign。真机在改前/改后严格 `curl --cacert` 均可通过；此调整是为兼容可能更严格的 OpenSSL/curl 客户端，且已用受限根参数验证。不能把 Ubuntu CI 曾出现的健康检查失败归因于它。
- **测试夹具/CI 环境问题，已修：**
  1. CI 用未剥离 ANSI 颜色的日志 grep “管理员用户名： admin” 误报缺失；改为剥离终端颜色码后断言登录卡片，未删除任何卡片断言。
  2. CI 用 GitHub runner 非特权用户直接以 `/etc/vpshub/tls/server.crt` 做 `--cacert`，无法穿过刻意保持 `0750 root:vpshub` 的 TLS 目录；改为用 `sudo cp` 将公开证书复制到测试私有文件供客户端校验，产品权限未放宽。此前把该失败误归到证书后，最终通过日志/权限核对定位为测试夹具问题。
  3. M2 既有单测 `TestPreauthTokenExpiryAndTamper` 偶然失败：它只改 base64 末尾字符，可能只改变未使用填充位而解码到相同字节；改为篡改首位，业务校验逻辑未改。修复后该测试连续运行 100 次通过。
- **未验证项**：见第 6 节；不会用删断言、跳过步骤或假通过替代真实验证。

## 5. 上线前只读审查 CI 结果

最终代码提交 `3833a17` 的 GitHub Actions 只读运行 **[50009802532](https://github.com/meijia115/2027vpshub/actions/runs/50009802532)** 整体 **success**（`head_sha=3833a17f0e6877e496161b642e1e7ef69d7d4003`，2026-12-17）：

- **Frontend, Go, offline tests and Linux RSS：success。** 前端类型检查/构建、Go 格式/vet/全部测试/race、Python 离线测试（含 11 项引导用例）、Node 离线测试（含 M3 清单契约）、引导语法/渲染与 M3 发布计划断言、Linux amd64 静态二进制构建、初始化/HTTP 冒烟与 80 MiB RSS 门禁、上传非发布审查二进制全部通过。
- **Ubuntu 24.04 real install, systemd, HTTPS and login/2FA：success。** 在临时 GitHub 托管 Ubuntu 24.04 runner 上构建真实静态面板/安装程序，用临时测试 Ed25519 密钥和回环 HTTPS 镜像执行真实 `install.sh` 引导与安装：中文 PTY 交互、自签 HTTPS/严格 `curl --cacert` 健康检查、`systemd-analyze verify`、active/enabled（开机自启）、权限/归属断言、实际服务 RSS 门禁、真实 HTTPS 密码登录 + TOTP 绑定/二次验证、二次安装拒绝覆盖并保持数据/服务、未把测试密码写入安装文件或 journal。测试以 runner 用户经 `sudo` 安装；只读工作流结束即销毁，不触碰 Alwaysdata/GitHub Release 或生产 Secrets。
- 工作流 `.github/workflows/m2-checks.yml`（名称 M3 review checks）只有 `contents: read`，不引用 Secrets，不发布；发布工作流 `registry.yml` 只匹配 `main`，本次分支推送未触发。
- 本轮共出现 6 次 push CI 运行（含被新提交取消的一次）；前几次失败源于上述产品缺陷与测试夹具问题。最终绿色运行保留全部真实安装/systemd/HTTPS/登录断言，没有删减或跳过。后续文档提交使用 `[skip ci]`，不再重复触发昂贵全量流程。

## 6. 正式发布与独立主源验收

### 6.1 正式发布运行

2026-12-17 项目负责人批准合并和正式发布。审查分支 `m3-installer @ 20d2c6e`（包含 `[skip ci]` 文档提交和全部代码）以保留历史的非快进合并提交 `37a191ea50fc502e6714c9edfd570dd95bd7a1c9` 合并到 `main`；合并后、推送前 `git diff m3-installer main` 为空。推送 `main` 触发的 **Build signed registry snapshot** 运行 [50011063139](https://github.com/meijia115/2027vpshub/actions/runs/50011063139)（`run_number=4`、`head_sha=37a191e`）状态 **completed / conclusion=success**。

| 发布作业 | 结果 |
| --- | --- |
| Preflight secrets and publisher configuration | success |
| Frontend, Go, Node and Python checks | success（含 race 与全部离线回归） |
| Static Linux binary (amd64) | success（面板与安装程序静态构建，冒烟与 80 MiB RSS 门禁通过） |
| Static Linux binary (arm64) | success（面板与安装程序静态交叉构建） |
| Sign, mirror to GitHub, publish to Alwaysdata | success（统一清单/Ed25519 签名/校验和、GitHub Release 兜底镜像、Alwaysdata 强制 FTPS 上传与回读） |
| Independently verify published Alwaysdata release | success（从 Alwaysdata 公开主源重新下载、验签并核对每个资产） |

本次正式发布版本为 **`0.3.0-m3.4`**。未改签名密钥、Alwaysdata 强制步骤或 80 MiB 门禁；未进入下一里程碑。

### 6.2 独立主源验签、哈希与大小

新建空目录，通过 HTTPS 从 `https://guitu.alwaysdata.net/` 实际下载正式清单、签名、`SHA256SUMS` 与全部 5 个资产（不读取流水线工作区）。验签使用仅依赖 Node 内置 `crypto` 的独立脚本，直接对清单原始字节执行 Ed25519 验证（未调用仓库验签脚本），之后才解析清单与检查文件。

- 清单：`schema_version=1`、`snapshot_tag=registry-v1`、`sequence=1797496533`、`issued_at=2026-12-17T08:35:33Z`；包为 `vpshub`（`semver`/`upgrade=true`，资产键 `amd64`,`arm64`,`noarch`）与 `vpshub-installer`（`pinned`/`upgrade=false`，资产键 `amd64`,`arm64`），两包版本均为 `0.3.0-m3.4`。
- 清单原始字节 SHA-256：`a88e9abe052d294464a1becae54f4661d7b9785628bea7dcd0152a7dde851c0d`
- 签名文件 SHA-256：`eb8fd507d046c02304ede91b3684deecaf9d7e7c5c7e4129827d950eaf46445d`；签名为 64 字节 Ed25519 的标准 Base64 单行 + LF，独立验证通过。

| 包 / 资产键 | 正式文件名 | 大小（字节） | SHA-256 |
| --- | --- | ---: | --- |
| `vpshub` / `amd64` | `vpshub-0.3.0-m3.4-linux-amd64` | 12,648,608 | `d920b330d9d5bfe48910af6d9288a1deddbeb7ce30fdd3bb931c27620eb4044c` |
| `vpshub` / `arm64` | `vpshub-0.3.0-m3.4-linux-arm64` | 11,862,176 | `354220e78fe0feaf425911d0d608c9966613d3ff9d3d519a7c6f38de048ae077` |
| `vpshub` / `noarch` | `install.sh` | 11,544 | `b1e03a35dc2086983f7ad016b7ae1a606eb540eb0b2fe3d4047b9ae80d9ff280` |
| `vpshub-installer` / `amd64` | `vpshub-installer-0.3.0-m3.4-linux-amd64` | 11,145,376 | `c50df0a5e0490a476dac1e9e9087c2f5acd66913b5c022e2d485134f936f1fd8` |
| `vpshub-installer` / `arm64` | `vpshub-installer-0.3.0-m3.4-linux-arm64` | 10,485,920 | `4446d80542e985423d8749429e6fe978a0e480158030dbac769f61508bcf2b9b` |

- `SHA256SUMS` 实际 7 条 = 上述 5 个资产 + `deps-manifest.json` + `deps-manifest.sig`；逐条严格解析，无重复、无缺失、无多余；5 个资产大小与 SHA-256 全部与签名清单一致；独立脚本和 GNU `sha256sum --strict -c SHA256SUMS` 对 7 个文件全部 `OK`。
- 仓库 `node scripts/verify_release.mjs --dir <新下载目录>` 结果为 `Ed25519 signature OK`、`vpshub 0.3.0-m3.4: 2 package(s), 5 asset(s) match SHA-256 and size`。
- 下载的 `install.sh`（11,544 字节、上述 SHA-256）内嵌 `VPSHUB_VERSION='0.3.0-m3.4'`，面板/安装程序两组 `amd64`/`arm64` 的 4 个文件名、SHA-256、大小与签名清单逐项一致；嵌入公钥与仓库 `keys/registry_ed25519_public.pem` 一致，主源与 GitHub 兜底 URL 正确。

### 6.3 正式线上命令 Debian 13 真机复验

VM 已恢复为清理后的 Debian GNU/Linux 13 (trixie) amd64、systemd running：`/opt/vpshub`、`/var/lib/vpshub`、`/etc/vpshub`、`vpshub.service` 和 `vpshub` 用户均不存在；Apache2 在 80 端口、SSH 在 22 端口运行。

- 使用当前 `main` 的 README 官方一条命令（从 `https://guitu.alwaysdata.net/install.sh` 获取，**不使用测试镜像/测试密钥**），在真实 PTY 下安装。引导输出表明默认只走 Alwaysdata 主源，**没有出现 GitHub 兜底询问**；真实下载、验签并执行了正式 `0.3.0-m3.4` 资产。
- 安装退出码 0，登录卡片含访问地址、管理员用户名、自签证书放行说明、`sudo systemctl` 命令与防火墙提示；随机测试密码在终端日志中只出现 **1 次**（仅在登录卡片），未写入报告、代码、安装文件或 journal，验证后删除。
- `/opt/vpshub/vpshub` 实际 JSON/二进制 SHA-256 = `d920b330d9d5bfe48910af6d9288a1deddbeb7ce30fdd3bb931c27620eb4044c`，与主源正式 `amd64` 面板资产一致。
- `systemctl is-active` = **active**，`systemctl is-enabled` = **enabled**；`systemd-analyze verify /etc/systemd/system/vpshub.service` 通过。严格 `curl --cacert /etc/vpshub/tls/server.crt https://127.0.0.1:<端口>/healthz` 返回 `{"status":"ok","service":"vpshub","version":"0.3.0-m3.4"}`，登录入口页可访问并引用前端资产。
- 通过 HTTPS + 证书校验完成：管理员密码首次登录 → 会话 → TOTP setup → 确认并返回 10 个恢复码 → 退出 → 再次密码登录要求 TOTP → 动态码二次验证成功 → 会话显示 TOTP 已启用；输出 `E2E_LOGIN_PASSWORD_AND_TOTP_OK`。验证后进程 `VmRSS=58,376 KiB`、`VmHWM=65,360 KiB`（登录/2FA 操作后、非严格空载），仍低于 80 MiB 门禁。
- 权限核对通过：`panel.db`/`master.key` `600 vpshub:vpshub`，`server.key` `640 root:vpshub`，TLS 目录 `750 root:vpshub`，unit `644 root:root`，程序 `755 root:root`。
- 测后停止并禁用、删除本次安装的服务/unit、数据/证书/配置/程序目录与专用用户/组，删除临时测试辅助目录；复核 Apache2 与 SSH 仍 active、仅 22/80 监听、`vpshub` 相关路径/用户与面板端口均不存在。测试机未使用外部快照，以清理并核验干净恢复；**本次正式复验未再次重启**，上线前同 unit 的重启持久性已在本报告第 4 节验证。

## 7. 剩余限制与未验证项

- 正式 `0.3.0-m3.4` 的主源下载/验签/安装已验证；**未验证公网入站可达性**（测试机为本地 NAT 且未做端口转发），也未验证云安全组/云防火墙或真实外网浏览器访问。安装器只宣称已验证本机回环 HTTPS，卡片也如此说明。
- 未在真实 GitHub 网络故障时做人工兜底切换实测；同意/拒绝/兜底仍验签由离线测试覆盖，正式发布中 GitHub Release 镜像步骤成功。未原生运行 **arm64**（已构建/签名/下载并核对哈希，Linux CI 与 Debian VM 真机执行为 amd64）；Ubuntu 24.04 真机安装由临时 CI runner 验证，未在 Ubuntu VM 手工复验。
- 证书 365 天到期后无自动续期；升级、覆盖重装、卸载、`vps_update`、`vps_openip`、`vps_reset`、Xray/Caddy/acme.sh、网站/代理/网盘/备份/商城/完整 UI 均未实现，不进入下一里程碑。

## 8. 项目负责人评审结论

2026-12-17 项目负责人评审通过并明确接受三项决定：两段式引导信任边界；审查阶段用测试密钥/本地镜像做真机验证、合并后再做生产发布验收；目前只支持全新安装。正式发布 [50011063139](https://github.com/meijia115/2027vpshub/actions/runs/50011063139) 全部作业 success，主源独立验签与 Debian 13 正式命令真机复验均通过。**M3 上线验收结论：通过。** 未改签名密钥、Alwaysdata 强制步骤或 80 MiB 门禁；后续文档提交不触发发布，下一里程碑待另行下达任务书。
