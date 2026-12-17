# ADR-0004：M3 一键安装器 v1、自签 HTTPS 与 systemd 落位

- 状态：已接受并正式上线（2026-12-17 项目负责人评审通过并验收；合并到 `main`，发布 `0.3.0-m3.4`）
- 日期：2026-12-17
- 依据：`vps_hub_v2.md` §1.2、§2.1–2.2、§3.1、§6、§7；M3 任务书
- 关联：[ADR-0003（M2 认证基座）](0003-m2-auth-security-foundation.md)、[M3 验证与上线验收报告](../M3_TEST_REPORT.md)

## 1. 范围与拆分

M3 只解决“干净 Linux VPS 一条命令安装面板本体，生成自签 HTTPS 并由 systemd 常驻”。不包含 Xray、Caddy、acme.sh、端口 80/443/8443 的监听、防火墙管理、系统防火墙放行、云安全组操作、升级/覆盖重装/卸载向导或 `vps_openip`/`vps_reset`/`vps_update`。M2 的认证、会话、CSRF、限速、TOTP、迁移与 `vpshub init`/`serve` 语义不变。

## 2. 两段式分发与信任边界

新增静态 Go 安装程序 `cmd/vpshub-installer`（`internal/installer` 为可测试核心）。发布资产：

| 包 | 资产键 | 文件 | 用途 |
| --- | --- | --- | --- |
| `vpshub` | `amd64`、`arm64` | `vpshub-<version>-linux-<arch>` | M2 面板本体，嵌入已构建前端 |
| `vpshub` | `noarch` | `install.sh` | 已签名的小型 Bash 引导，也是 Alwaysdata 根入口 |
| `vpshub-installer` | `amd64`、`arm64` | `vpshub-installer-<version>-linux-<arch>` | 仅安装时运行的特权安装程序 |

`scripts/install_bootstrap.sh.in` 由 `scripts/render_install_bootstrap.py` 在发布时渲染：写入版本、本项目 Ed25519 公钥和已构建的安装程序/面板程序文件名、大小、SHA-256。流水线按实际字节生成统一清单、Ed25519 签名、`SHA256SUMS`；沿用 Alwaysdata 强制 FTPS 上传/回读、GitHub Release 兜底镜像和独立 `verify-primary`。版本前缀更新为 `0.3.0-m3.<run_number>`。`verify_release.mjs` 增加 M3 清单契约：必须有 `install.sh` noarch 资产、`vpshub-installer` 包及同版本的两个架构安装程序。

引导流程：

1. 只从 `https://guitu.alwaysdata.net/` 下载清单、签名、安装程序、面板程序。先下载清单/签名，用内置公钥对该清单**原始字节**做 Ed25519 验签（`base64 -d` 后必须恰好 64 字节）；验签通过前不解析清单。
2. 将已验签清单的空白规范化后，核对其中确实声明了引导脚本内置的当前版本资产的文件名、大小、SHA-256。然后才下载两个程序，核对实际大小与 SHA-256，最后 `chmod 0700` 并执行安装程序。
3. 主源网络下载失败（curl 非零）时用中文给出原因并读取明确同意（只接受 `y`/`yes`/`是`），拒绝或 EOF 即退出。同意后才从 `https://github.com/meijia115/2027vpshub/releases/download/registry-v1/` 重试，且仍完整验签与校验。签名/哈希/大小/清单声明失败属于安全失败，立即退出，不询问也不切源。
4. README 的初始加载命令把同样规则用于引导脚本自身的下载：Alwaysdata 根 `install.sh` 失败时先询问，同意才从 GitHub Release 取 `install.sh` 并以 `--fallback-consented` 运行（引导脚本因此跳过已失败的主源尝试，但仍逐项验签/校验）。

**信任边界**：引导脚本本身尚未被签名链验证；它通过 HTTPS/PKI 从固定项目域名（或明确同意后的 GitHub HTTPS）取得，内置公钥是之后所有发布内容的信任锚。能替换初始引导脚本或其 TLS 通道的攻击者可改写内置公钥，这不是签名清单能防护的范围；没有额外预置离线信任根。引导脚本不执行任何清单内容，只做固定字符串比较和受控变量赋值，不将清单文本当 shell 代码求值。它只写自己的私有临时目录，退出时清理；安装程序必须由它验签并传 `--binary-sha256`，安装前再次核对二进制 SHA-256 与 `vpshub version`。

## 3. 安装流程与布局

环境检查先于任何修改：Linux、root、`amd64`/`arm64`、`/run/systemd/system`、`openssl`/`useradd`/`userdel`/`groupdel`/`systemctl`、`/etc/os-release` 为 Debian 12+ 或 Ubuntu 24.04+。随后检查受管路径（`/opt/vpshub`、`/var/lib/vpshub`、`/etc/vpshub`、`/etc/systemd/system/vpshub.service`）与 `vpshub` 用户/组是否已存在；存在即拒绝并保留原状，不提供升级/重装/卸载。提示使用 `bufio` 逐字节读取，避免预读隐藏密码；密码用 `term.ReadPassword` 不回显，非终端默认拒绝密码输入，测试可显式注入。

| 项 | 值 |
| --- | --- |
| 专用用户/组 | `vpshub`（`useradd --system --user-group --no-create-home`，禁止登录），安装终止后失败回滚会删除本次创建者 |
| 程序 | `/opt/vpshub` `0755 root:root`；`/opt/vpshub/vpshub` `0755 root:root`；`ProtectSystem=strict` 下只读 |
| 数据 | `/var/lib/vpshub` `0700 vpshub:vpshub`；由 M2 `vpshub init --password-stdin` 创建，`panel.db`/`master.key` 保持 `0600` 并校验；随后递归归属 `vpshub:vpshub`，不改变模式 |
| TLS | `/etc/vpshub` `0755 root:root`；`/etc/vpshub/tls` `0750 root:vpshub`；`server.crt` `0644 root:root`；`server.key` `0640 root:vpshub` |
| systemd | `/etc/systemd/system/vpshub.service` `0644 root:root`，`vpshub.service` 开机自启、失败重启（`Restart=on-failure`、`RestartSec=5s`、300 秒最多 5 次） |

交互：端口默认在 `20000–60999` 随机挑空闲，自填仅允许 `10000–65535` 且校验绑定；入口默认 24 位随机并复用 `auth.NormalizeEntryPath`；用户名默认 `admin` 并匹配 M2 规则；密码由 `crypto/rand` 生成 24 位并校验 M2 密码策略，手动密码不回显、二次确认。Linux 终端在**打印密码提示之前**先关闭输入回显（保持 ICANON/ISIG，读完立即恢复），避免“先打印提示、后关回显”时粘贴或自动输入被终端驱动回显的竞态；非 Linux 开发平台才退回 `term.ReadPassword`。密码通过标准输入传给现有 `vpshub init --password-stdin`，绝不出现在命令行参数、环境变量、systemd 配置、持久化文件或日志中；只在成功后的终端登录卡片显示一次。安装程序本身不写入日志文件，失败错误只显示命令名称/退出码与脱敏 stderr。

证书：安装时运行 `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 365`，SAN 覆盖 `127.0.0.1`、`localhost`、探测到的公网 IPv4 与本机非回环接口地址；参数为 ECDSA P-256、SHA-256、自签根 `CA:TRUE, pathlen:0`、仅 digitalSignature/keyCertSign + serverAuth EKU。自签服务器证书本身就是信任锚；受限根参数既阻止它签发下级 CA，也兼容 `curl --cacert server.crt`（OpenSSL 3.0 等对 CA:FALSE 叶证书直接作为 `--cacert` 会更严格）。安装程序解析并核对证书有效期、路径长度、用途、SAN 后才落位。不生成或监听 80/443/8443。

systemd 沙箱：专用非特权用户，空 capability，`NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome`、`ProtectKernel*`、`ProtectClock/Hostname/ControlGroups`、`PrivateTmp/PrivateDevices`、`ProtectProc=invisible`、`ProcSubset=pid`、`RestrictNamespaces/Realtime/SUIDSGID`、`LockPersonality`、`MemoryDenyWriteExecute`、`@system-service` 系统调用过滤、`UMask=0077`；唯一写路径 `ReadWritePaths=/var/lib/vpshub`，程序/配置只读。资源上限 `MemoryHigh=128M`、`MemoryMax=192M`、`TasksMax=64`、`LimitNOFILE=1024`；日志进 journald，`LogRateLimitIntervalSec=30s`、`LogRateLimitBurst=100`，避免日志无限增长。

启动与健康：`systemctl daemon-reload`、`enable`、`start` 后，用安装的证书作为 trust anchor 访问 `https://127.0.0.1:<port>/healthz`，要求 HTTP 200 且 JSON `status=ok, service=vpshub`，并确认 `systemctl is-active`。不设置 `InsecureSkipVerify`。30 秒内不健康即认为失败并回滚。成功后打印高亮登录卡片；公网 IP 探测失败只影响卡片主机名提示（退回本机网卡地址或占位符），不影响安装判定。安装器不修改系统/云防火墙，若只读探测发现可能活动的 `ufw`/`firewalld`/`iptables` 规则则提示用户自行放行，并始终说明只验证了本机回环 HTTPS，公网可达性未验证。

失败回滚：安装前记录无既有受管状态；仅跟踪本次创建成功的资源。成功提交前任何一步失败，均尝试停止/禁用刚装服务、删本次单元并重载 systemd、删本次创建的数据/证书/配置/程序目录与文件、删本次创建的系统用户/用户组；只删除自己创建的对象或目录，不删除预存无关文件或共享的 `/etc/systemd/system`。清理失败会在错误中明确报告“回滚也有问题”，不伪装成功。进程启动时设置 umask 0077，所有落位文件仍显式设定权限。

## 4. 验证边界与未做

- 离线测试使用临时根目录/伪造命令覆盖环境拒绝、版本解析、交互默认/校验/无回显（非 TTY 注入）、主源失败/拒绝/同意/兜底仍验签、签名/哈希/大小/清单声明篡改拒绝、已有安装拒绝、失败回滚、TLS 只信任指定证书、密码不在参数/落盘/输出重复等。Bash 引导测试只使用临时生成的测试密钥与假下载命令，不接触生产密钥、FTP 或真实发布。
- Ubuntu runner 的只读 CI 在临时 GitHub 托管机器上用临时密钥/本地 HTTPS 镜像跑真实安装链、systemd、HTTPS 登录和 TOTP，并运行 `systemd-analyze verify`；该 CI 本身不发布。正式上线由合并到 `main` 的发布运行完成，随后独立主源验签与 Debian 13 官方命令真机复验见第 5 节和 [M3 报告](../M3_TEST_REPORT.md)。仍未验证真实公网可达、云安全组/公网防火墙或 arm64 原生执行。
- 未做：Xray/Caddy/acme.sh/网站/代理/网盘/备份/商城/完整 UI、证书自动续期、升级/重装/卸载、系统防火墙修改或云安全组 API。目标机不新增 Node/Python/Go 运行时依赖；引导脚本只用系统已有工具，安装程序为静态二进制且安装后不常驻。

## 5. 上线验收结果

- 2026-12-17 项目负责人评审通过两段式信任边界、测试密钥/本地镜像真机验证后再生产发布验收、仅全新安装三项决定；审查分支 `m3-installer @ 20d2c6e` 以保留历史的非快进合并提交 `37a191ea50fc502e6714c9edfd570dd95bd7a1c9` 合并到 `main`。
- 正式发布运行 [50011063139](https://github.com/meijia115/2027vpshub/actions/runs/50011063139)（`run_number=4`）六个作业全部 success，发布版本 `0.3.0-m3.4`；Alwaysdata 强制上传/回读与独立 `verify-primary` 均成功，GitHub Release 兜底同步成功。未改签名密钥、Alwaysdata 强制步骤或 80 MiB 门禁。
- 从 `https://guitu.alwaysdata.net/` 独立重新下载并验签 `0.3.0-m3.4` 的清单、签名、`SHA256SUMS`、`install.sh`、两个安装器与两个面板二进制：Ed25519、5 个资产 SHA-256/大小、7 条精确校验和、引导脚本内置版本/资产名/大小/摘要/公钥全部一致（摘要见 M3 报告）。
- 在清理后的 Debian 13 测试机上用 README 正式一条命令从 Alwaysdata 主源安装成功：仅主源、无兜底询问；正式安装的 `/opt/vpshub/vpshub` 与线上 amd64 资产 SHA-256 一致，登录卡片正常、systemd active/enabled、严格 HTTPS `/healthz` 返回 `0.3.0-m3.4`、密码登录与 TOTP 绑定/二次验证通过；测后已清理并确认 Apache2/SSH 未受影响。随机测试凭据未写入文档。剩余未验证项为公网入站可达性、云安全组和 arm64 原生运行。
