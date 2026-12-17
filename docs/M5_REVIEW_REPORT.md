# VPS Hub M5 候选评审报告：一键安装器 v2（Xray + Caddy，零节点配置）

## 结论

**候选完成，待负责人评审；未合并 `main`、未发布。**

- 审查分支：`m5-installer-v2`，从最新 `origin/main` = `54d3486c132406853a9062e9835d53cbda437b8f` 新建。
- 实现/测试/工作流提交：`8917cf3bb723dbca5f8f0125451326f7956429d3`。交付评审的最终分支头（仅后续文档提交）见交接中心 M5 进度卡记录。
- 本轮新增能力：受签安装链扩展为面板 + Xray + Caddy；官方归档二次哈希核对、安全解包/暂存、root 所有布局、许可证保留、最小权限与失败回滚；真实 Xray 仅占 TCP 443、真实 Caddy 仅占 `127.0.0.1:8443`，均 active/enabled；**没有任何代理节点、节点凭证、分享链接、二维码或“节点已可用”输出**。
- 真实官方二进制候选验收在 **Debian GNU/Linux 13 (trixie) amd64、systemd 257** 测试机成功，测后已清理并保留原有 Apache2/80 与 SSH。设计与安全依据见 [ADR-0007](adr/0007-m5-installer-runtime.md)。

## 口径与清理

- 历史误版提交 `8e8ef35` 与 `m5-withdrawn-8e8ef35` 未 checkout、未 cherry-pick、未合并，本分支没有复用“安装即配 REALITY/Vision 节点”的任何代码或配置；旧分支/存档保持原样。
- 已验收的 M1–M4、历史报告、现有生产密钥/签名/强制上传回读/80 MiB 门禁均未改、未重做。未改 `web/src/**`、`internal/app/**`、`go.mod`/`go.sum`、`keys/**` 或 D1 工作树。
- 按老板 19:21“省时不返工”及后续最新口径：旧测试结果直接沿用，未重跑前端、2FA、整套 Go/Node/Python 回归、`-race` 或多环境 CI 验收；只验证新增 Xray/Caddy 安装运行链路及直接受影响的引导/安装/发布共享步骤。旧安装器测试只更新受新流程/卡片/布局/能力影响的夹具和断言，其他复用。

## 实现摘要

### 1. 受签下载与清单绑定

- `scripts/install_bootstrap.sh.in` 仍先用内置 Ed25519 公钥验证清单原始字节，再核对同一已验签清单声明的当前架构面板、安装器、Xray zip、Caddy tar.gz 的文件名/大小/SHA-256；模板新增 Xray/Caddy 版本与两架构文件/摘要/大小占位符，不写死上游版本。
- `scripts/render_install_bootstrap.py` 现在显式接收 `--xray-version`/`--caddy-version`，从实际字节计算两运行归档摘要；`registry.yml` 仅调整版本前缀为 `0.5.0-m5.<run_number>`、先采集官方归档/导出实际标签再渲染，随后仍走原有统一清单、签名、强制上传回读、RSS 门禁。未改独立验签器/签名/发布步骤。
- 引导把四个已验签归档路径和受签元数据传给 `vpshub-installer`；安装器再次检查归档 basename、准确大小、SHA-256、受签版本/架构命名，并对私有副本解包。签名/哈希/大小失败立即停且不切源；网络失败同意兜底规则原样保留。
- 仅更新受影响的引导离线测试：Xray/Caddy 归档篡改、签名清单声明不符均在运行安装器前失败且不询问/不切源；四包清单与额外未知受签包可共存；原签名/兜底/README 加载用例复用通过。

### 2. 安全解包、布局与回滚

- 新增 `internal/installer/archive.go`：标准库 zip/tar.gz 白名单固定成员，解包只写 `0700` 私有暂存；拒绝路径穿越/绝对路径、目录、符号/硬链接、设备、FIFO、PAX/扩展头、重复/缺失成员、空成员、异常大小、高压缩比炸弹、加密/不支持压缩、特殊权限与意外可执行位。tar.gz 先对受限解压流做原始 512 字节头预检，再标准库提取；读取全部有上限。
- README 仅允许固定名 `README.md`，有意不落盘；官方二进制/数据/许可证原字节复制并校验摘要在落位时未变。不变更归档内权限，固定落位权限如下（均 root 所有，许可证可读）：

| 路径 | 模式/归属 |
| --- | --- |
| `/opt/vpshub/xray`、`/opt/vpshub/caddy` | `0755 root:root` |
| 两个官方二进制 | `0755 root:root` |
| Xray `geoip.dat`、`geosite.dat`、`LICENSE`；Caddy `LICENSE` | `0644 root:root` |
| `/etc/vpshub/xray`、`/etc/vpshub/caddy` | `0750 root:xray` / `0750 root:caddy` |
| `placeholder.json` | `0640 root:xray` / `0640 root:caddy` |
| `xray.service`、`caddy.service` | `0644 root:root` |

- 版本核对只对已验签并解包到私有暂存的官方二进制执行固定 `version` 子命令，不执行归档脚本或任意成员；不受签的版本/损坏归档/哈希不符均拒绝并回滚。
- 失败回滚覆盖本次创建的 Xray/Caddy 二进制、数据、许可证、配置、目录、专用用户/组、systemd 单元与启用/运行状态，以及面板底座资源；只删本次追踪对象/空目录，不碰无关文件。清理异常合并到错误并明确写“回滚也有问题”，不伪装成功。已有 `/opt/vpshub`、面板数据、任一单元或任一服务用户/组存在时预检即拒绝覆盖。

### 3. 占位运行配置（不配置节点）

| 服务 | 实际配置/依据 | 为什么不是可用节点 |
| --- | --- | --- |
| Xray | 官方 [Tunnel](https://xtls.github.io/config/inbounds/tunnel.html)（旧称 dokodemo-door）协议，仅一个 `listen=0.0.0.0, port=443, allowedNetwork=tcp, rewriteAddress=127.0.0.1, rewritePort=1, followRedirect=false` 入口；唯一出口 `protocol=blackhole`；`log.loglevel=none` | 固定接收端只用于占住 443；blackhole 丢弃所有连接请求，不转发到任意或固定目标；没有客户端/用户/认证或可代理协议，无 UUID/X25519/REALITY/ShortID/SNI/flow/节点参数/路由/API/DNS。官方 `v26.11.9` `xray run -test` 返回 `Configuration OK`，真实进程 443 正常，HTTP/SOCKS 代理探测均失败。 |
| Caddy | 原生 JSON：`admin.disabled=true`；一个 `http.servers.reserved-loopback-8443`，`listen=["127.0.0.1:8443"]`，`automatic_https.disable=true`，`routes=[]`，日志 ERROR | 没有 `apps.tls`、证书加载/存储、ACME、站点/主机匹配或反代；按 [Caddy Automatic HTTPS](https://caddyserver.com/docs/automatic-https)，显式禁用后不申请/续期证书也不插入重定向。官方 `v2.11.9` 对 `auto_https off` 的 `caddy adapt` 输出即为每服务器 `automatic_https.disable=true`。实测仅回环 8443，HTTP 200 空响应，日志无 ACME/证书活动。 |

两服务使用独立无登录用户/组与服务，不依赖面板或彼此存活。systemd 沙箱含 `ProtectSystem=strict`、空持久 `ReadWritePaths`、`PrivateTmp/PrivateDevices`、内核/时钟/主机/控制组保护、`NoNewPrivileges`、受限地址族/命名空间/系统调用、`MemoryDenyWriteExecute` 等；`Restart=on-failure`、`RestartSec=3s`、300 秒最多 5 次，日志限流，`OOMScoreAdjust=-300`。资源上限：Xray `MemoryHigh=48M/MemoryMax=96M`，Caddy `80M/128M`，`TasksMax=64`。Xray 因 Linux 内核要求仅给 `CAP_NET_BIND_SERVICE`（真实测试机上没有这项时绑定 443 被拒，安装器正确回滚；修正为仅此一项能力后成功），不是 root、无其他 capability；Caddy 能力集为空。

### 4. 端口验收、防火墙提示与安装卡片

- 新增 `Ops.ServiceListeners`：从 `systemctl show --property=MainPID --value` 取实际服务 PID，读取 `/proc/<pid>/fd` socket inode 并关联 `/proc/net/{tcp,tcp6,udp,udp6}`，验证确实由该服务主进程持有端口，而不是只看进程名或端口是否有人监听。
- 安装后断言：面板仅通配 TCP 自定义高位端口；Xray 仅通配 TCP 443（实际为双栈 `::`/`*`）；Caddy 仅 TCP `127.0.0.1:8443`。额外端口、错误协议、回环 Xray、公网 Caddy 均导致安装失败并回滚；安装器本身无 80 监听，不修改本机或云防火墙。
- 回显保留 M3 面板地址/用户名/仅显示一次的密码/证书说明与管理命令，追加“已安装并运行 Xray <实际版本>：监听 TCP 443，待配置”“Caddy <实际版本>：仅本机回环 8443，待配置；自动 HTTPS 已关闭”“尚未配置任何代理节点”。不打印任何节点凭证/分享链接/二维码或可用提示。防火墙提示放行面板 TCP 端口和 TCP 443，说明 Caddy 8443 仅回环无需放行、公网可达性未验证。

## 验证结果

### A. 本地定向检查（只检查受影响包/脚本，一次集中执行）

| 检查 | 结果 |
| --- | --- |
| `gofmt -l` 对改动 Go 文件；`go vet ./internal/installer ./cmd/vpshub-installer` | 通过，无格式/vet 问题 |
| `go test -count=1 ./internal/installer ./cmd/vpshub-installer` | **通过**：`internal/installer` ok 4.873s；`cmd/vpshub-installer` ok 0.133s。含新增正常/恶意解包、绑定/版本/回滚/端口规则/无节点材料测试及复用旧安装器测试 |
| `python3 -m unittest scripts.tests.test_install_bootstrap -v` | **13 项全部 OK**（106.505s；Windows + Git Bash/OpenSSL 临时测试密钥/假 curl），含四归档下载顺序、参数绑定、Xray/Caddy 篡改及签名声明不符不切源、兜底/拒绝/渲染契约等 |
| `py_compile` 改动 Python 脚本；`bash -n` 引导模板与 E2E 脚本；YAML 解析 | 通过 |
| `actionlint v1.7.12` 检查 `m2-checks.yml`、`registry.yml` | 退出码 0，无告警（用本地缓存编译 actionlint，未改仓库依赖） |

### B. Debian 13 候选真机验收

环境：Debian 13 trixie amd64、1 vCPU、约 2 GiB RAM、systemd 257，原有 Apache2 监听 80、sshd 监听 22。用本轮 `8917cf3` 源码交叉构建 Linux amd64 面板与安装器，测试版本 `0.5.0-m5.1`，**临时测试签名密钥 + 本机回环 HTTPS 镜像**（未碰生产密钥/Alwaysdata 上传/Release）。测试清单只用于候选验收，arm64 面板/安装器槽位为本地结构占位；实际运行只针对 amd64。真实下载并核对的官方 amd64 归档：

- Xray `xray-v26.11.9-linux-amd64.zip`：16,754,078 字节，SHA-256 `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`（与已验签主源清单一致）。
- Caddy `caddy-v2.11.9-linux-amd64.tar.gz`：18,020,988 字节，SHA-256 `5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb`（与已验签主源清单一致）。

用真实 pty 执行引导交互（非默认随机值仅用于本次测试；凭据与临时测试密码只存在一次性测试环境，不写入本报告/仓库/进度卡）：

- 引导验签/清单声明/大小/SHA-256 通过 → 安装程序解包/版本检查/落位/启用/启动全部通过，退出码 0；控制台卡片通过无节点材料扫描。
- `systemctl is-active vpshub.service xray.service caddy.service` 全部 `active`；`is-enabled` 全部 `enabled`；`systemd-analyze verify` 三个单元退出码 0。
- 首次真机尝试时，非 root Xray 因缺少绑定 443 的内核能力启动失败；安装器在 30 秒内检测到失败并完整回滚，测试机恢复为无受管目录/用户/端口。修正为仅 `CAP_NET_BIND_SERVICE` 后重跑成功，证明真实失败路径与回滚有效。

成功后 `scripts/ci_verify_m5_runtime.py --panel-port 23456` 的真实内核/进程证据：

| 单元 | MainPID（安装后） | 实际由该 PID 持有的监听（`/proc`） | 空闲 VmRSS |
| --- | --- | --- | --- |
| `vpshub.service` | 4436 | `tcp [::]:23456`（双栈通配） | 34,348 KiB（33.54 MiB） |
| `xray.service` | 4447 | `tcp [::]:443`（双栈通配 `*:443`） | 33,236 KiB（32.46 MiB） |
| `caddy.service` | 4461 | `tcp 127.0.0.1:8443` 仅此一项 | 47,772 KiB（46.65 MiB） |

- 面板 RSS 34,348 KiB **低于未放宽的 81,920 KiB 门禁**；Xray/Caddy 的 RSS 单独测量，不把三者合计当面板门禁。
- 二进制大小：Xray 35,434,620 字节（约 33.79 MiB）；Caddy 50,892,960 字节（约 48.54 MiB）。面板候选二进制 12,648,608 字节。
- Caddy 回环明文 `HTTP 200` 空 body；`xray` HTTP 代理由真实探针连接后关闭且无转发响应；结构扫描确认 Xray 仅 `tunnel`+`blackhole`，Caddy 无 TLS/ACME/站点/反代，配置均无 UUID/REALITY/X25519/ShortID/SNI/flow/客户端/密码等节点材料。
- Caddy journald 只有普通启动/停止行，**没有 ACME 或证书获取/管理记录**。
- `systemctl restart xray.service` 与 `caddy.service` 后：MainPID 分别变为 4565、4570（确认重启发生），再次执行真实监听/配置/端口/代理不可用验收全部通过；面板 PID 4436 未受影响。重启后 RSS：Xray 33,680 KiB，Caddy 46,360 KiB。
- 端口快照：Xray `*:443`、Caddy `127.0.0.1:8443`、面板 `*:23456`；测试用回环 HTTPS 镜像临时监听 `127.0.0.1:28443` 不属于安装器并在清理时停止。原有 Apache2 `*:80` 与 sshd 22 保持原 PID，未被抢占。
- **80 口径**：这三个受管进程均未监听 80/TCP 或 UDP，`--require-port-80-free` 干净主机全机门禁已加入只读 E2E 脚本供以后运行；本测试机在验收前就由原有 Apache2 占 80，按总控要求未停/未改，因此不声称整机 80 空闲，只声称“安装器及三受管服务未占用 80，原 Apache2 不受影响”。本轮未触发 GitHub 云端全量 CI（按最新口径跳过重复环境）；真机是本轮唯一 Linux 运行验收。
- 测后清理：停止/移除三个单元并禁用，删本次 `/opt/vpshub`、`/etc/vpshub`、`/var/lib/vpshub`、临时镜像及本次测试目录，删除 `vpshub/xray/caddy` 用户/组；复查只剩 sshd 22 与 Apache2 80，`apache2`/`ssh` 均 active，`getent` 无三个服务账号、`systemctl list-unit-files` 无三个单元、无受管目录残留。

### C. 未做/跳过（按最新口径如实说明）

- 未重跑旧 M1–M4 全量验收、前端类型/构建、真实登录/2FA、全仓 Go 单测/竞态、Node 全量测试或其多环境重复验证；它们沿用已验收结果。本轮改动仅通过受影响 Go 包全部测试、受影响 Python 引导测试、静态脚本/YAML/actionlint 检查和真实 VM E2E 验证。
- 未运行 GitHub Actions 云端只读全量 CI，也未发布/合并 `main`；工作流只完成最小更新与静态检查。未做 arm64 原生运行验收（真机/本地执行仅 amd64；发布流水线原 arm64 静态构建任务未改）。
- 未验证公网入站可达、云安全组/本机防火墙放行、真正代理节点/REALITY/Vision、节点升级重载、网站/证书/ACME 功能、卸载/升级向导。安装阶段的占位配置不是可用节点，不包含任何可认证客户端/真实节点参数。

## 待评审点与风险

1. **占位 Xray 的边界**：为同时满足“真实 Xray active + 独占 443 + 没有任何可用节点”，采用官方 `tunnel` 固定回环接收端 + 唯一 `blackhole` 出口；它没有认证/代理协议/任意目标转发，实测代理探测不可用。请确认这一“惰性端口占位”是否符合“不可作为代理使用”的口径；若要求 Xray 完全不配置任何 inbound，则官方 v26.11.9 当前未找到既监听 443 又完成任务的其它无入站方式，未偷偷生成节点或降低红线。
2. **Xray 最小 capability**：非 root 绑定 443 必须 `CAP_NET_BIND_SERVICE`；实际测试证明缺少即失败、只给这一项即可，Caddy 仍零 capability。未使用 root 运行 Xray。
3. **上游版本不写死**：发布流水线继续采集官方最新 Xray/Caddy，M5 占位 JSON 依赖 Caddy v2.11 的 `automatic_https.disable` 与 Xray 的 `tunnel`/`blackhole` 字段；安装器会核对二进制版本/哈希，遇到不兼容上游版本会安全失败回滚，发布前应由负责人按实际采集版本评审/试跑。未新增依赖。
4. **候选只从未合入的测试签名包验证**：生产发布尚未发生（按红线）；正式 `0.5.0-m5.<run>` 发布需负责人验收后合并到 `main`，由原发布流程完成，本轮未改生产 Secrets、Alwaysdata、旧工作树或 D1。
