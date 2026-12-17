# ADR-0007：M5 一键安装器 v2，受签安装并惰性运行 Xray/Caddy

- 状态：候选，待负责人评审（未合并 `main`、未发布）
- 日期：2026-12-17
- 依据：交接中心唯一有效任务书 `M5-01_一键安装器v2.md`（含 19:21“省时不返工”更新）与总控 `PROJECT_STATE.md`
- 关联：[ADR-0004（M3 安装器）](0004-m3-signed-installer.md)、[ADR-0005（M4 受签底座源）](0005-m4-base-package-supply-chain.md)、[M5 评审报告](../M5_REVIEW_REPORT.md)

## 1. 范围与沿用边界

M5 只扩展全新安装链：验签安装面板之后，从**同一份已验签清单**安装并启动官方 Xray 与 Caddy。**安装阶段绝不配置代理节点**，不生成/显示 UUID、REALITY/X25519 密钥、ShortID、SNI、flow、客户端凭证、分享链接、二维码或可用提示。

已验收的 M1–M4 不重做、不重构：签名信任根 `keys/**`、清单/校验和、Alwaysdata 强制上传回读、GitHub 同意兜底、面板认证/2FA/业务 API、前端与依赖均未改；仅更新 M3 安装器/引导中受新归档与运行服务直接影响的接口、测试和工作流。发布版本前缀改为 `0.5.0-m5.<run_number>`，本轮不发布。

## 2. 两段式受签链扩展

`scripts/install_bootstrap.sh.in` 继续在解析清单前用内置公钥验证清单原始字节的 Ed25519 签名，随后核对已验签清单声明的当前架构资产：面板、安装器、`xray-<tag>-linux-<arch>.zip`、`caddy-<tag>-linux-<arch>.tar.gz` 的文件名、大小与 SHA-256。四个归档都来自同一签名清单，版本标签与文件名由清单决定，不写死。默认只访问 Alwaysdata；只有网络下载失败且用户明确同意才试 GitHub，并完整重验；签名/大小/哈希不符立即退出、不切源。渲染器显式带入 Xray/Caddy 版本与 8 个运行期文件/摘要/大小，模板不接受未声明输入。

引导把已验签的归档与元数据通过 `--xray-*`、`--caddy-*` 参数交给安装程序。`vpshub-installer` 再核对每个归档的实际 basename、准确字节数、SHA-256 与受签版本/架构命名规则，复制到本次私有 root-only 暂存目录，并对该副本解包。任何失败都不进入最终运行路径，也不跳过失败去切源。`registry.yml` 只做必要调整：先采集官方归档并读取版本，再以四个资产的真实摘要渲染引导，仍由原流水线生成同一份清单、签名并强制上传回读。

## 3. 安全解包与落位

Go 标准库（`archive/zip`、`archive/tar`、`compress/gzip`）只在 `0700` 私有暂存目录提取，全部检查通过后才发布：

| 官方归档 | 必需固定成员 | 允许但忽略 | 解包安全上限 |
| --- | --- | --- | --- |
| Xray zip | `xray`（可执行）、`geoip.dat`、`geosite.dat`、`LICENSE` | `README.md` | 归档 ≤128 MiB；二进制≤96 MiB、geoip≤32 MiB、geosite≤64 MiB、许可证/README≤1 MiB、解压总量≤128 MiB；单项压缩比≤200 |
| Caddy tar.gz | `caddy`（可执行）、`LICENSE` | `README.md` | 归档 ≤128 MiB；二进制≤112 MiB、许可证/README≤1 MiB、解压总量≤128 MiB；单项压缩比≤200 |

白名单按完整顶层名称精确匹配，拒绝 `..`、绝对路径、目录项、符号/硬链接、设备、FIFO、PAX/GNU 扩展头、重复项、缺失必需项、空成员、越界/异常大小、高压缩比炸弹、加密/不支持压缩方式、特殊权限、非二进制可执行位、缺少官方二进制执行位。tar.gz 先按 512 字节头在受限解压字节流上预检，再交给 `archive/tar` 提取，避免扩展头/填充区隐藏炸弹。ZIP 逐项校验真实长度与 CRC；所有读取都有硬上限。

不执行归档脚本或任意成员，不采用归档自带权限。仅在哈希、白名单解包与版本核对全部通过后才落位；版本核对只调用私有暂存中已验签官方二进制的固定 `version` 子命令（Xray `v26.11.9`、Caddy `v2.11.9` 实际输出与清单标签不符即拒绝）。

固定布局（均 root 所有、低权限用户不可写）：

| 路径 | 模式与归属 |
| --- | --- |
| `/opt/vpshub/xray` / `/opt/vpshub/caddy` | `0755 root:root` |
| `/opt/vpshub/xray/xray`、`/opt/vpshub/caddy/caddy` | `0755 root:root`，原字节复制，不改写 |
| `/opt/vpshub/xray/{geoip.dat,geosite.dat,LICENSE}`、`/opt/vpshub/caddy/LICENSE` | `0644 root:root`，许可证原文可读（MPL-2.0 / Apache-2.0） |
| `/etc/vpshub/xray`、`/etc/vpshub/caddy` | `0750 root:xray` / `0750 root:caddy` |
| `/etc/vpshub/{xray,caddy}/placeholder.json` | `0640 root:xray` / `0640 root:caddy` |
| `/etc/systemd/system/{xray,caddy}.service` | `0644 root:root` |

`README.md` 被允许但有意不落盘。测试用测试归档验证原字节、许可证完整与落位后才可读；真实官方二进制由 Debian 13 测试机实际运行验证。

## 4. Xray：真实占 TCP 443，但没有任何可用代理入站

独立无登录系统用户/组 `xray`（nologin、无家目录），`xray.service` 启动真实官方 Xray：

```text
/opt/vpshub/xray/xray run -config /etc/vpshub/xray/placeholder.json
```

占位 JSON 只有 `log.loglevel=none`、一个 `protocol=tunnel`（Xray 官方文档中旧称 `dokodemo-door`）的固定接收端，以及唯一 `blackhole` 出口：

- 入站 `listen=0.0.0.0`, `port=443`, `allowedNetwork=tcp`, `rewriteAddress=127.0.0.1`, `rewritePort=1`, `followRedirect=false`。
- **唯一出口为 `blackhole`**：连接请求在路由层被丢弃，不向固定目标或任意目标拨号/转发。
- 没有 `vless/vmess/trojan/shadowsocks/http/socks` 等可代理协议，没有客户端/用户/认证、UUID、REALITY/X25519、ShortID、SNI/serverNames、flow、路由、DNS、stats 或远程 API。即使连接 443，也只会被关闭，不可能成为节点。

官方依据：Xray 文档 [Tunnel](https://xtls.github.io/config/inbounds/tunnel.html)（`protocol: "tunnel"`、`allowedNetwork`、`rewriteAddress`、`rewritePort`、`followRedirect`；页面注明旧称 dokodemo-door）；官方 `v26.11.9` 二进制 `xray run -test` 返回 `Configuration OK`。在测试机实测该进程实际持有 `TCP 443`（通配/双栈），HTTP 代理探测返回空响应/连接关闭，SOCKS 探测被关闭，未形成代理。

进程非 root；因 Linux 内核对 `<1024` 端口的要求，仅赋予 `CAP_NET_BIND_SERVICE`（`CapabilityBoundingSet` 与 `AmbientCapabilities` 均仅此一项），不是 root、没有其他 capability。不依赖面板或 Caddy 存活。

## 5. Caddy：仅回环 8443 的惰性 HTTP 待命，不碰证书

独立无登录用户/组 `caddy`，`caddy.service`：

```text
/opt/vpshub/caddy/caddy run --config /etc/vpshub/caddy/placeholder.json
```

配置为官方 Caddy v2.11 原生 JSON：`admin.disabled=true`；`apps.http.servers.reserved-loopback-8443.listen=["127.0.0.1:8443"]`；`automatic_https.disable=true`；`routes=[]`；日志级别 `ERROR`。无 `apps.tls`、证书加载/存储、ACME、站点/主机匹配、反向代理或路由。

官方依据：Caddy [Automatic HTTPS](https://caddyserver.com/docs/automatic-https) 说明显式禁用后不获取/续期证书、不插入 HTTP→HTTPS 重定向；用官方 `v2.11.9` 对 Caddyfile `{ admin off; auto_https off }` 执行 `caddy adapt` 得到每服务器 `automatic_https.disable=true` 的结构，因此落位 JSON 使用该真实字段。实测官方二进制只持有 `TCP 127.0.0.1:8443`，回环 HTTP 返回 `200` 空响应（明文，无 TLS）；journald 无 ACME/证书申请记录。

Caddy 的 `HOME/XDG_*` 指向服务私有 `PrivateTmp` 内的临时目录，仅允许它在临时命名空间写启动自动保存/锁簿记，不创建持久可写路径，不触碰证书目录。Caddy 绑定 8443 无需 capability，保持能力集为空，不以 Xray/面板存活为前提。

## 6. systemd、限制与失败回滚

两服务均为 `Type=simple`、`Restart=on-failure`、`RestartSec=3s`、`StartLimitIntervalSec=300`/`StartLimitBurst=5`、`TimeoutStopSec=10s`，`SyslogIdentifier` 与 `LogRateLimitIntervalSec=30s`/`LogRateLimitBurst=100` 控日志。沙箱均含 `NoNewPrivileges=true`、`ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true`、`PrivateDevices=true`、内核/时钟/主机/控制组保护、`ProtectProc=invisible`、`ProcSubset=pid`、`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`、`RestrictNamespaces=true`、`LockPersonality=true`、`MemoryDenyWriteExecute=true`、`SystemCallFilter=@system-service`、`SystemCallErrorNumber=EPERM`、`ReadOnlyPaths`；没有持久 `ReadWritePaths`。资源为 Xray `OOMScoreAdjust=-300, MemoryHigh=48M, MemoryMax=96M, TasksMax=64, LimitNOFILE=1024`，Caddy `OOMScoreAdjust=-300, MemoryHigh=80M, MemoryMax=128M, TasksMax=64, LimitNOFILE=1024`。面板 M3 沙箱/门禁不变。

安装顺序：创建本次面板资源并启用面板单元 → 创建 Xray/Caddy 用户、落位官方文件/占位配置并启用各自单元 → 启动面板并等待严格自签 HTTPS `/healthz` → 启动 Xray、核对 `is-active`/`is-enabled` 与该服务 MainPID 的实际 socket → 同样验收 Caddy → 复核面板仍 active。`Ops.ServiceListeners` 以 `systemctl show MainPID` 读取该 PID 的 `/proc/<pid>/fd`，再与 `/proc/net/{tcp,tcp6,udp,udp6}` 的本地绑定 inode 对照；不是只看进程名或 `ss` 文本。允许集合仅为面板自定义高位通配端口、Xray 通配 TCP 443、Caddy 精确 TCP `127.0.0.1:8443`；任何额外/错误协议/回环或公网错绑均使安装失败。安装器本身不监听 TCP 80，也不修改任何防火墙。

任一阶段失败（包括第二个底座服务启动或端口验收失败、版本/哈希/解包拒绝）都回滚本次运行创建的面板与新增资源：先 `systemctl disable --now` 全部已启用服务，再删本次单元并 `daemon-reload`，删本次新增配置文件、目录、二进制/数据/许可证、面板数据/证书/程序，最后删除本次创建的三个专用用户/组。只删本次追踪的对象或空目录；清理失败的每项错误合并到安装错误并明确标注“回滚也有问题”，不伪装成功。已有 `/opt/vpshub`、数据、任一单元或任一用户/组存在时预检即拒绝覆盖。

成功卡片保留 M3 面板地址/用户名/仅显示一次的密码、自签说明和管理命令，追加事实：“已安装并运行 Xray <版本>（监听 TCP 443，待配置）”“Caddy <版本>（仅本机回环 127.0.0.1:8443，待配置；自动 HTTPS 关闭）”“尚未配置任何代理节点”，不输出任何节点凭证/分享链接/二维码或可用提示。

## 7. 测试、证据与边界

- 新增 Go 测试聚焦：固定白名单正常解包与原字节/许可证/权限；恶意 ZIP/TAR（路径、链接、设备、重复、缺失、异常大小、炸弹、意外可执行等）；归档哈希/大小/名称/版本拒绝且回滚；第二服务启动/端口验收失败回滚；清理异常报告；配置结构与无节点材料扫描；`/proc` 监听解析及服务监听规则。旧 installer 测试仅更新受新流程/卡片/资源影响的断言与夹具，其余复用。
- 只读引导测试只更新受四归档下载/参数绑定影响之处，并新增 Xray/Caddy 篡改与签名声明不符不切源断言；签名、主源/同意兜底、旧失败路径复用原测试。`m2-checks.yml` 的离线渲染步骤与 `ci_linux_install_e2e.sh` 仅最小更新为真实归档/M5 参数与新运行时验收；`registry.yml` 仅改版本前缀、采集/渲染顺序和所需参数。未改 `verify_release.mjs`、签名私钥/公钥、强制上传步骤或 RSS 门禁。
- 按老板 19:21“省时不返工”及后续最新口径，**不重跑**无关前端、2FA、整套旧回归或多环境重复验收。最终只在本地执行新增/直接受影响用例，并在可用 Debian13 测试机做一次候选真机验收（真实官方归档、systemd、真实端口、重启、资源、清理，保留原有 Apache2/80、SSH），详见 [M5 评审报告](../M5_REVIEW_REPORT.md)。
- 未做/后续：真正代理节点配置与 UI、节点重载/升级、Caddy 网站/证书、卸载/升级向导、云/本机防火墙修改、公网可达性验证。占位配置是**安装阶段**状态；未来面板「代理」功能需由用户主动配置并替换占位文件、校验后重启对应服务，不属于 M5。
