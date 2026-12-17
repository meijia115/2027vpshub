# VPS Hub M1 验证与上线验收报告

- 日期：2026-12-17（Asia/Shanghai）
- 最终结论：**M1（新项目骨架 + 签名发布底座）本地代码、自动化测试、双架构构建、真实 Alwaysdata 发布、GitHub 兜底镜像与独立验签均已通过。** 最新线上版本 `0.1.0-m1.2`，GitHub Actions 第 2 次运行全部 6 个作业成功。
- 当前合法签名公钥指纹：`c0f641fea4698e12`（SPKI DER 的 SHA-256 前 16 位）。
- 范围：仅 M1；不含一键安装脚本、完整登录/2FA、网站管理、代理配置、第三方软件采集、动态清单或升级器。

> **后续状态注记（2026-12-17，M2 发布后追加）**：下方 M1 当时的代码、运行、验签和资源记录保持不变，继续作为历史基线；线上最新版本已被通过负责人评审的 M2 `0.2.0-m2.3` 取代（合并提交 `7a718138ea56366f0c9afff8d655537a1a02140c`，发布运行 49999424073）。M2 合并、Alwaysdata 主源独立验签与五个文件校验结果见 [M2 验证与交付报告](M2_TEST_REPORT.md)。签名公钥指纹未变，M2 没有改密钥、没有降低 RSS 门禁。

## 1. 环境、仓库与发布记录

| 项目 | 实测 |
| --- | --- |
| 开发机 | Microsoft Windows 10 企业版 LTSC，10.0.19044 |
| Go | `go1.27.5 windows/amd64`；CI 使用 go.mod 指定版本 |
| Node.js | v24.22.3（开发/CI 工具，不是目标 VPS 运行依赖） |
| pnpm | 11.28.5（与 `web/package.json` 的 `packageManager` 一致） |
| Python | 3.12.14（仅 CI/开发脚本，不是目标 VPS 运行依赖） |
| 浏览器实测 | Microsoft Edge 无头模式，1440×1000 视口 |
| 最新 CI 运行环境 | Ubuntu 24.04 GitHub 托管运行器 |

- 新仓库：`https://github.com/meijia115/2027vpshub`，现默认分支 `main`；本地默认分支 `main`。
- 项目所有者已停用旧项目对 Alwaysdata 的写入、清理旧站点根目录、配置必需 Secrets 并完成新私钥离线备份；首次发布前已取得明确确认。旧仓库和 `vps_hub_v2.md` 未被本轮修改。
- 第一把密钥在尚未配置 Secrets、尚未发布前丢失且无法恢复，已按“未上线前密钥轮换”重做；线上与本地当前只信任新指纹 `c0f641fea4698e12`。
- 第一次执行 `git push main` 时，仓库默认分支仍是先前推送的 `m1-foundation`，GitHub 尚未登记工作流；随后将默认分支改为 `main`，工作流立即被登记，并通过 `workflow_dispatch` 触发首跑。之后对 `main` 的代码/工作流推送可直接触发；本次收尾仅改文档，不匹配发布路径，不会再触发新版本。

| 运行 | 提交 | 触发 | 版本 | 结果 |
| --- | --- | --- | --- | --- |
| [49989058817](https://github.com/meijia115/2027vpshub/actions/runs/49989058817) | `974436563d76092be745a3529d0ea96327047324` | 手动派发 | `0.1.0-m1.1` | **success** |
| [49989782736](https://github.com/meijia115/2027vpshub/actions/runs/49989782736) | `95565b0c16db905a909cc3c1098a810bb2515a2a` | 推送 `main`，新增 Linux RSS 强制检查 | `0.1.0-m1.2`（最新） | **success** |

## 2. 自动化检查结果

| 检查 | 实际执行与结果 |
| --- | --- |
| 前端类型检查与生产构建 | `pnpm build`（`vue-tsc --noEmit && vite build`）通过，退出码 0 |
| 前端产物 | `index.html` 558 B；CSS 23,002 B（gzip 5.00 KB）；JS 95,671 B（gzip 37.39 KB）；`favicon.svg` 268 B。只按需打包三个 Element Plus 组件 |
| Go 格式 | `go fmt ./...` 无待改文件；`gofmt -l` 对全部 Go 源码为空；CI 检查通过 |
| Go 静态检查 | `go vet ./...` 通过；CI 通过 |
| Go 测试 | 本地 `go test -count=1 ./...`：**21 个测试/子测试通过，0 跳过**（`internal/app` 9、`internal/registry` 10、`keys` 2）；CI 通过 |
| Go 竞态测试 | 本机 Windows 无 C 编译器，不能执行 `-race`；**Linux CI 的 `go test -race ./...` 两次运行均成功** |
| Node 测试 | `node --test scripts/tests/test_signing.mjs scripts/tests/test_release.mjs`：**9 通过、0 失败**；CI 通过 |
| Python 测试 | `python3 -m unittest discover -s scripts/tests -p 'test_*.py'`：**22 通过、0 失败**，`compileall` 通过；CI 通过 |
| 工作流静态检查 | actionlint v1.7.12 检查通过 |
| 本地校验和与独立校验 | `sha256sum --strict -c SHA256SUMS`、`node scripts/verify_manifest.mjs`、`node scripts/verify_release.mjs --dir dist` 全部通过 |

本地自动化合计：**21 Go + 22 Python + 9 Node = 52 个通过**。测试不使用真实私钥或生产 FTP，测试密钥临时生成，FTPS 通过模拟传输验证，公开回读用本机回环 HTTP 服务器真实验证。

### 测试覆盖的主要风险

- **面板**：真实 TCP 监听下的 HTTP/HTTPS、TLS 最低版本、HSTS 仅 HTTPS、健康 JSON、首页、哈希资源长期缓存、缺失/非法资源 404、错误方法 405、CSP/防点击劫持、panic 不回显细节、错误配置拒绝、优雅退出与端口释放。
- **签名**：私钥只接受一行 Base64 的 PKCS#8 PEM；拒绝原始 PEM、错误填充、RSA 等非 Ed25519 密钥；派生公钥必须与仓库公钥一致；清单任意字节、签名任意字节、错误公钥、截断/多行/尾随垃圾全部拒绝；错误输出不含私钥；Go 与 Node 测试都固定校验当前公钥指纹 `c0f641fea4698e12`。
- **清单与校验和**：v2.0 §6.2 字段、`vpshub.upgrade === true`、双架构齐全；从实际磁盘字节算哈希/大小；预记录摘要或大小变化时拒绝；路径穿越、绝对路径、保留文件名、重复 slug/文件名、未知架构、非法 semver、错误类型、空资产、非法时间戳与序号均拒绝；`SHA256SUMS` 只包含精确资产清单、清单和签名。
- **上传**：缺少 Alwaysdata 凭据立即抛错；先 `AUTH TLS`、再登录、`PROT P` 加密数据、校验证书与主机名；资产先于控制文件，签名先于清单，校验和最后；逐文件 FTP 回读；上传/回读/公开 HTTPS 不一致都失败且不继续；临时网络失败有限重试；公开源必须是 HTTPS（仅回环测试允许 HTTP）；日志不含测试密码。
- **Linux 资源门禁**：CI 在 Ubuntu 24.04 上实际运行 amd64 二进制、请求健康接口和首页、静置 2 秒读取 `/proc/<pid>/status`；空闲 `VmRSS > 81920 KiB` 直接失败，并验证 `SIGTERM` 优雅退出。

## 3. 未上线前密钥轮换记录

- 第一把密钥的公钥指纹为 `e3eb32ebdc14b953`。项目所有者在离线备份和配置 Secrets 之前误删其临时私钥，无法恢复，旧公钥作废。轮换当时没有任何 GitHub Secret、没有任何线上签名或发布。
- 按“未上线前密钥轮换”处理：在新的受当前 Windows 用户 ACL 保护的临时目录重新生成 Ed25519 密钥对，替换唯一公钥源；Go/Node 测试固定新指纹 `c0f641fea4698e12`；私钥内容与路径不入库。
- 替换公钥后，旧本地 `dist/` 清单/签名验证得到退出码 1 和 `Ed25519 signature does not match manifest and pinned key`；随后重建嵌入新公钥的双架构二进制并重新生成清单、签名、校验和，全部通过。
- 之后项目所有者完成离线备份、配置 Secrets 并批准首次发布；正式 CI 预检再次输出 `[preflight] signing key format OK; matches pinned Ed25519 public key (fingerprint c0f641fea4698e12)`。
- 当前公钥文件 SHA-256：`00c1685f8f8dfce1e5d3a7f859e1e933abd5406e52c26ebd07074ac987e12354`。

### 本地签名预演（轮换后，不是线上产物）

| 项目 | 实测值 |
| --- | --- |
| 预演版本 | `0.1.0-m1.local` |
| 清单 | 849 字节，1 个包 `vpshub`，2 个资产，`policy: "semver"`，`upgrade: true`，`sequence: 1797486869` |
| 本地清单 SHA-256 | `7d64723ccf2040090da973bcfa875c15f49289b55c3545f79315523edadc3a59` |
| 本地签名文件 | 89 字节（64 字节签名 Base64 + LF），SHA-256 `da7c15b3442882390650fc7f1103808c62a38eedc11aaafe210a9725cefecea9` |
| 结果 | 签名、验签、整包资产 SHA-256/大小、GNU `sha256sum -c` 全部通过 |

本地 `dist/` 与 `.work/primary-verify`、`.work/github-verify` 都是忽略目录中的验证副本，不是线上地址；线上以第 6 节为准。

## 4. 双架构与资源实测

构建：先 `pnpm build`，再用 Linux `CGO_ENABLED=0`、`-trimpath`、`-buildvcs=false`、`-s -w` 嵌入前端并注入版本；CI 验证 `file` 结果为静态链接。

| 产物 | 大小（字节） | 结果 |
| --- | ---: | --- |
| Linux amd64 面板 | 7,475,360（约 7.13 MiB） | 本地/CI 构建成功；Linux CI 实际启动、HTTP、空闲内存与优雅退出通过 |
| Linux arm64 面板 | 6,946,976（约 6.62 MiB） | 本地/CI 成功编译并通过字节级清单/签名/哈希校验；CI 不原生执行 ARM 指令，运行验收留待 ARM 目标机 |
| Windows 冒烟二进制 | 7,681,536（约 7.33 MiB） | 仅本地开发实测用，不进发布清单 |

### Linux amd64 空载常驻 RSS（目标口径）

GitHub Actions 运行 [49989782736](https://github.com/meijia115/2027vpshub/actions/runs/49989782736) 的 `Static Linux binary (amd64)` 作业实际启动构建出的 `vpshub-0.1.0-m1.2-linux-amd64`，访问健康接口与首页后静置 2 秒：

| 指标 | 实测 |
| --- | ---: |
| `/proc/<pid>/status` 的 `VmRSS` | **7824 KiB = 7.64 MiB** |
| `VmHWM` 峰值常驻 | **7824 KiB = 7.64 MiB** |
| M1 上限 | 81920 KiB = 80 MiB |
| 结论 | **通过，余量充足** |
| 发送 `SIGTERM` | `LINUX_AMD64_GRACEFUL_STOP=passed`，进程正常退出 |

工作流已把该检查设为门禁：以后空闲 `VmRSS` 超过 81920 KiB 会让构建失败，不能静默放宽目标。该数字是在 GitHub 托管 Ubuntu 运行器上的骨架基线，不等于 1C1G 真实 VPS 性能测试，但已是真实 Linux RSS。

### Windows 本地内存补充

轮换后用新公钥重建的 Windows 二进制，访问 `/healthz`、`/`、JS/CSS/favicon 后静置 2 秒：工作集 **9.06 MiB**、峰值 9.06 MiB、私有提交 46.08 MiB、线程 9、句柄 126。它只是开发机参考，不是 Linux 目标机验收口径。

## 5. 骨架运行证据

### HTTP

```text
HEALTH_STATUS=200
HEALTH_BODY={"status":"ok","service":"vpshub","version":"0.1.0-m1.local"}
HEALTH_CACHE=no-store
HOME_STATUS=200 LENGTH=558 HAS_APP=True
ASSET /assets/index-DyOt5UN6.js status=200 bytes=95671 cache=public, max-age=31536000, immutable
ASSET /assets/index-DajsCfbV.css status=200 bytes=23002 cache=public, max-age=31536000, immutable
FAVICON status=200 bytes=268
```

返回头包含 CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` 等；普通 HTTP 不发送 HSTS。stderr 为结构化日志，只含方法、路径、状态、耗时。

### HTTPS

用仅本地测试的临时自签证书启动同一二进制的 HTTPS 模式（临时测试密钥随后清理，不属于项目密钥）：

```text
HTTPS_HEALTH_STATUS=200
HTTPS_HEALTH_BODY={"status":"ok","service":"vpshub","version":"0.1.0-m1.local"}
Strict-Transport-Security: max-age=31536000
HTTPS_HOME_STATUS=200
HTTPS_HOME_LENGTH=558
HTTPS_LOG: level=INFO msg="VPS Hub listening" addr=127.0.0.1:18444 tls=true
```

### 真浏览器渲染

轮换后用 Edge 无头模式打开重建的骨架，等待 2.5 秒虚拟时间：DOM 含“VPS Hub 已启动”“服务响应正常”“M1 骨架版本”和 `el-card` 渲染结果；HTML、JS、CSS、favicon 均 200；本地截图 `.work/home-desktop.png`（不入库）布局完整、无破版。

## 6. 线上发布验收（最新：`0.1.0-m1.2`）

### 运行与签名日志证据

- 两次 GitHub Actions 运行均 `completed / success`，6 个作业全部成功：preflight、verify（含 race）、amd64、arm64、publish、verify-primary。最新运行：<https://github.com/meijia115/2027vpshub/actions/runs/49989782736>。
- 最新清单：`version: 0.1.0-m1.2`，`policy: semver`，`upgrade: true`，`issued_at: 2026-12-17T06:13:03Z`，`sequence: 1797487982`，1 个包、2 个资产。
- `[sign] Ed25519 signature written (837 manifest bytes -> deps-manifest.sig)`；`[verify] Ed25519 signature OK`；整包 `[verify-release]` 通过。
- 最新运行的真实 Alwaysdata 上传日志（从该次 Actions 日志提取，顺序与设计一致）：

```text
[alwaysdata] uploaded + FTPS readback OK: vpshub-0.1.0-m1.2-linux-amd64 (7475360 bytes)
[alwaysdata] uploaded + FTPS readback OK: vpshub-0.1.0-m1.2-linux-arm64 (6946976 bytes)
[alwaysdata] uploaded + FTPS readback OK: deps-manifest.sig (89 bytes)
[alwaysdata] uploaded + FTPS readback OK: deps-manifest.json (837 bytes)
[alwaysdata] uploaded + FTPS readback OK: SHA256SUMS (361 bytes)
[alwaysdata] primary HTTPS readback matched all 5 files
```

- 工作流最后的独立 `verify-primary` 作业成功：它重新从 Alwaysdata 下载，先验签再解析，逐个核对两个资产的 SHA-256 与大小。
- 本机另行用 `curl` 从 Alwaysdata 实际下载最新 5 个文件到 `.work/primary-verify`，再用仓库公钥运行独立 Node 校验与 GNU `sha256sum --strict -c`，得到 `[verify] Ed25519 signature OK`、`[verify-release] vpshub 0.1.0-m1.2: 1 package(s), 2 asset(s) match SHA-256 and size`，4 条校验和全部 `OK`。

### 最新线上产物与校验值

主源基地址：<https://guitu.alwaysdata.net>。最新文件可直接从以下地址获取：

| 文件 | 大小（字节） | SHA-256 |
| --- | ---: | --- |
| [deps-manifest.json](https://guitu.alwaysdata.net/deps-manifest.json) | 837 | `c24c99bc65d5cdcfde771d31f94a20ff86c4f03145238834049ce7b27e61ee96` |
| [deps-manifest.sig](https://guitu.alwaysdata.net/deps-manifest.sig) | 89 | `39af59209a7bb0dc8de33e60ca7e324dc3ec2e4aa0c63c3b5f956dd17f271911` |
| [SHA256SUMS](https://guitu.alwaysdata.net/SHA256SUMS) | 361 | `98be855539afbbdd4265d09d785d99c057bfa0a5baa683d5c25060c7a1a63366` |
| [vpshub-0.1.0-m1.2-linux-amd64](https://guitu.alwaysdata.net/vpshub-0.1.0-m1.2-linux-amd64) | 7,475,360 | `5099dd1afb7becbdac3e8bc26d65df48f17fef205fcbb093497aa6f611b27734` |
| [vpshub-0.1.0-m1.2-linux-arm64](https://guitu.alwaysdata.net/vpshub-0.1.0-m1.2-linux-arm64) | 6,946,976 | `2f6bf031d2aae1f3764c9e8b9605017e21bc3a835230a6380e5fdd206230df50` |

`SHA256SUMS` 包含清单、签名和两个二进制，不包含自身；本机重新计算上表哈希与 `SHA256SUMS`/签名清单一致。

### GitHub Release 兜底镜像

- 地址：<https://github.com/meijia115/2027vpshub/releases/tag/registry-v1>，滚动标签 `registry-v1`，`prerelease: true`、`draft: false`。
- Release API 返回 7 个已上传资产：当前控制文件（清单、签名、校验和）已更新为 `0.1.0-m1.2` 版本，并同时保留 `0.1.0-m1.1` 与 `0.1.0-m1.2` 两代版本化二进制，便于回滚；**当前签名清单只引用 `m1.2` 两个二进制**。
- 本机从 GitHub Release 下载最新 5 个文件，逐一与 Alwaysdata 下载版本比较：**5/5 字节哈希完全一致**；GitHub Release API 的资产 `digest` 也与上表一致。GitHub 兜底内容完整，但运行时切源规则仍未实现，后续必须经用户明确同意才能使用兜底。

### M1 完成标准对照

| DoD 项目 | 最终状态 |
| --- | --- |
| 本地前端构建、双架构 Go 构建、gofmt/vet/test | **完成**；竞态测试已在 Linux CI 两次通过 |
| 本地签名验签、校验和、上传回读离线测试 | **完成** |
| 新仓库 GitHub Actions 成功运行 | **完成**：第 1、2 次运行均成功，最新 6 个作业全绿 |
| GitHub Release 兜底有产物 | **完成**：真实 7 个资产，最新控制文件与主源一致 |
| Alwaysdata 实际 FTPS 上传、回读 | **完成**：两次成功，最新运行日志与回读一致 |
| 从 Alwaysdata 独立下载并验签/核对哈希 | **完成**：CI 独立作业与本机另行下载复验均通过 |
| 二进制大小、Linux 空载 RSS 基线 | **完成**：amd64/arm64 静态二进制大小与 Linux `VmRSS 7824 KiB (7.64 MiB)` 已记录，工作流超 80 MiB 即失败 |

**M1 范围内已无待用户操作或待上线验证项目。** 旧项目停用与清理、Secrets、新私钥离线备份由项目所有者确认完成；本机新、旧受保护临时目录均已不存在（发布后以 `Test-Path` 核对），正式签名只发生在 CI。旧私钥已作废且无法恢复。公开仓库与 Release 只含公钥、签名和公开产物，不含任何私钥。

下一里程碑按 v2.0 一期路线继续：一键安装脚本（主源优先、失败用中文说明原因并经用户同意才切 GitHub）、完整登录/2FA/入口安全、底座 Xray+Caddy 部署、受控升级与一期其余能力。本报告不对后续功能作已完成承诺。
