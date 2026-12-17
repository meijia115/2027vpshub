# VPS Hub M1 本地验证与测试报告

- 日期：2026-12-17（Asia/Shanghai）
- 结论：**本地代码与发布流水线就绪，自动化测试、双架构构建、本地签名预演与骨架运行实测通过；线上首次发布尚未执行，等待用户配置 Secrets、离线备份私钥、停用旧项目写入并明确确认。**
- 范围：仅 M1（新项目骨架 + 签名发布底座）；不含完整登录、网站管理、代理配置、安装脚本、第三方软件采集、动态清单或升级器。

## 1. 本地环境

| 项目 | 实测 |
| --- | --- |
| 开发机 | Microsoft Windows 10 企业版 LTSC，10.0.19044 |
| Go | `go1.27.5 windows/amd64`（从 go.dev 官方 ZIP 下载；SHA-256 与官方索引核对通过） |
| Node.js | v24.22.3（Harness 自带运行时，仅开发/测试用） |
| pnpm | 11.28.5（与 `web/package.json` 的 `packageManager` 一致） |
| Python | 3.12.14（仅 CI/开发脚本，不是目标 VPS 运行依赖） |
| 浏览器实测 | Microsoft Edge 无头模式，1440×1000 视口 |

新仓库本地路径：`C:\Users\ATing\Desktop\1217\2027vpshub`；本地默认分支 `main`，远端指向 `https://github.com/meijia115/2027vpshub.git`。代码已推送到新仓库的 `m1-foundation` 审查分支（不匹配 `push: branches: [main]`，因此不会触发发布）；远端 `main` 尚未推送，GitHub Actions 运行数为 0。未改动旧仓库、旧项目文件或 `vps_hub_v2.md`。

## 2. 自动化检查结果

| 检查 | 实际执行与结果 |
| --- | --- |
| 前端类型检查与生产构建 | `pnpm build`（`vue-tsc --noEmit && vite build`）通过，退出码 0 |
| 前端产物 | `index.html` 558 B；CSS 23,002 B（gzip 5.00 KB）；JS 95,671 B（gzip 37.39 KB）；`favicon.svg` 268 B。共 1590 个模块被 Vite 处理，只按需打包三个 Element Plus 组件 |
| Go 格式 | `go fmt ./...` 无待改文件；`gofmt -l` 对全部 Go 源码为空 |
| Go 静态检查 | `go vet ./...` 通过 |
| Go 测试 | `go test -count=1 ./...` 通过；**21 个测试/子测试通过，0 个跳过**：`internal/app` 9、`internal/registry` 10、`keys` 2 |
| Go 竞态测试 | CI 工作流已配置 `go test -race ./...`。**本机未跑成**：Windows 本机没有 C 编译器（`-race requires cgo`，且 PATH 无 gcc）；不能把“已配置”写成“已通过”，以 Linux 工作流结果为准 |
| Node 测试 | `node --test scripts/tests/test_signing.mjs scripts/tests/test_release.mjs`：**9 通过、0 失败** |
| Python 测试 | `python3 -m unittest discover -s scripts/tests -p 'test_*.py'`：**22 通过、0 失败**，`compileall` 通过 |
| 工作流静态检查 | actionlint v1.7.12（官方发布包，SHA-256 核对通过）检查 `.github/workflows/registry.yml`：退出码 0 |
| 校验和 | `sha256sum --strict -c SHA256SUMS`（GNU coreutils 9.0）：4 条全部 `OK` |
| 签名独立校验 | `node scripts/verify_manifest.mjs`、`node scripts/verify_release.mjs --dir dist` 均通过 |

合计本地自动化用例：**21 Go + 22 Python + 9 Node = 52 个通过**（Go 子测试嵌入主测试，计数按 Go 测试事件）。测试不使用真实私钥，不连接生产 FTP；测试密钥每次临时生成，FTPS 操作通过模拟传输验证，公开回读用本机回环 HTTP 服务器真实验证。

### 测试覆盖的主要风险

- **面板**：真实 TCP 监听下的 HTTP 与 HTTPS、TLS 最低版本、HSTS 仅在 HTTPS、健康 JSON、首页、带哈希资源长期缓存、缺失资源/非法资源名 404、错误方法 405、CSP/防点击劫持等响应头、panic 不回显细节、错误配置拒绝启动、取消上下文后的优雅退出与端口释放。
- **签名**：一份私钥只接受一行 Base64 的 PKCS#8 PEM；拒绝多行/原始 PEM、错误填充、RSA 等非 Ed25519 密钥；派生公钥必须与仓库公钥一致；清单任意字节变化、签名任意字节变化、错误公钥、截断/多行/尾随垃圾签名全部拒绝；错误输出不含私钥内容。
- **清单与校验和**：v2.0 §6.2 字段齐全，`vpshub.upgrade === true`、双架构齐全；从实际磁盘字节算哈希/大小；采集器预记录摘要或大小变化时拒绝；路径穿越、绝对路径、保留文件名、重复 slug/文件名、未知架构、非法 semver、错误类型、空资产、非法时间戳与序号均拒绝；`SHA256SUMS` 只包含精确资产清单、清单和签名。
- **上传**：缺少 Alwaysdata 用户名或密码立即抛错；FTPS 包装层先 `AUTH TLS`、再登录、`PROT P` 加密数据、校验证书与主机名；资产先于控制文件，签名先于清单，校验和最后；逐文件 FTP 回读；任一上传/回读/公开 HTTPS 不一致都失败且不继续后续步骤；临时网络失败会在限定次数内重试；公开源必须是 HTTPS（仅本机回环测试允许 HTTP）；日志不含测试密码。

## 3. 本地签名预演（不是线上发布）

使用轮换后的新 Ed25519 密钥，写入被 `.gitignore` 忽略的本地 `dist/`。私钥只通过受本机 ACL 保护的临时文件进入签名进程的环境变量，没有出现在命令输出、测试日志或仓库中。

| 项目 | 实测值 |
| --- | --- |
| 公钥文件 | `keys/registry_ed25519_public.pem`（SPKI PEM，仅公钥） |
| 公钥 SPKI DER 的 SHA-256 前 16 位（指纹） | `c0f641fea4698e12` |
| 公钥文件 SHA-256 | `00c1685f8f8dfce1e5d3a7f859e1e933abd5406e52c26ebd07074ac987e12354` |
| 预演版本 | `0.1.0-m1.local` |
| 清单 | 849 字节，1 个包 `vpshub`，2 个资产，`policy: "semver"`，`upgrade: true`，`sequence: 1797486869` |
| 清单 SHA-256 | `7d64723ccf2040090da973bcfa875c15f49289b55c3545f79315523edadc3a59` |
| 签名文件 | 89 字节（64 字节签名 Base64 + LF），SHA-256 `da7c15b3442882390650fc7f1103808c62a38eedc11aaafe210a9725cefecea9` |
| Node 签名前检查 | `[preflight] signing key format OK; matches pinned Ed25519 public key (fingerprint c0f641fea4698e12)` |
| 验签 | `[verify] Ed25519 signature OK`；整包校验同时确认 2 个资产的 SHA-256 与大小完全一致 |

本地 `dist/` 中只用于本次验证的 5 个文件：`deps-manifest.json`、`deps-manifest.sig`、`SHA256SUMS`、`vpshub-0.1.0-m1.local-linux-amd64`、`vpshub-0.1.0-m1.local-linux-arm64`。它们不是已发布产物，也没有上传到 GitHub 或 Alwaysdata。

### 未上线前密钥轮换记录（2026-12-17）

- 第一把密钥的公钥指纹为 `e3eb32ebdc14b953`。项目所有者误在离线备份和配置 Secrets 之前删除了它的临时私钥文件；该私钥无法恢复，旧密钥作废，**从未配置任何 GitHub Secrets、从未签名发布任何线上文件**。远端 GitHub Actions 运行数仍为 0、`main` 仍不存在。
- 按“未上线前密钥轮换”处理：在另一个受当前 Windows 用户 ACL 保护的新临时目录生成全新 Ed25519 密钥对，替换仓库唯一公钥源；Go `keys` 测试和 Node 签名测试都新增/更新了对当前指纹 `c0f641fea4698e12` 的固定校验，防止误用旧公钥。轮换记录与当前公开指纹入库，私钥及文件路径不入库。
- 替换公钥后，先用旧的本地 `dist/` 清单/签名验证，得到 `OLD_ARTIFACT_VERIFY_EXIT=1` 和 `Ed25519 signature does not match manifest and pinned key`，确认旧本地签名被新信任根拒绝；随后重新构建嵌入新公钥的双架构二进制，重新生成清单、签名、校验和并全部验证通过。上表是轮换后的新数据。
- 新私钥仍在受保护的临时文件中，**尚未离线备份、尚未填入 GitHub Secrets，也尚未删除**。旧的本地 Windows 冒烟二进制已用新公钥重建；其体积不变，重新实测 Windows 工作集为 9.06 MiB（见下节）。

## 4. 双架构构建与资源实测

构建方式与 CI 一致：先 `pnpm build`，再 Go 嵌入前端；Linux 目标使用 `CGO_ENABLED=0`、`GOOS=linux`、`-trimpath`、`-buildvcs=false`、`-s -w` 和版本注入。

| 产物 | 大小（字节） | 结果 |
| --- | ---: | --- |
| `vpshub-0.1.0-m1.local-linux-amd64` | 7,475,360（约 7.13 MiB） | 成功构建；本地预演清单/签名/校验和验证通过；CI 同架构将在 Ubuntu 原生执行 `--version` 与静态链接检查 |
| `vpshub-0.1.0-m1.local-linux-arm64` | 6,946,976（约 6.62 MiB） | 成功交叉编译；本地完成字节级清单/签名校验；本机不能执行 ARM 指令，运行验证由后续目标机/CI 负责 |
| Windows 冒烟用 `vpshub-0.1.0-m1.local-windows-amd64.exe` | 7,681,536（约 7.33 MiB） | 仅本机运行实测用，位于忽略目录，不进发布清单 |

**空载常驻内存实测（Windows 10，本地运行上述 Windows 二进制）**：

1. 启动后访问 `/healthz`、`/`、两个哈希静态资源、`favicon.svg`；
2. 静置 2 秒；
3. 读取进程计数器：

| 指标 | 实测 |
| --- | ---: |
| 工作集（Working Set，本机“常驻内存”口径） | **9.06 MiB**（新公钥重建后的实测，按进程计数器换算并保留两位小数） |
| 峰值工作集 | 9.06 MiB |
| 私有提交（Private Memory，不能当作 RSS） | 46.08 MiB |
| 线程数 | 9 |
| 句柄数 | 126 |

对照目标：一期后端空载常驻 RSS **≤ 80 MiB**。本机工作集 9.06 MiB 明显低于目标；但 Windows 工作集不等同于 Linux RSS，且未在 1C1G Linux 目标机/CI 上实测，**不把 Windows 数据冒充目标机最终验收值**。工作流已在 Ubuntu 上编译并快速验证 amd64；后续首次 Actions 运行或目标机验收应补记 Linux `/proc/<pid>/status` 的 `VmRSS`，如超过 80 MiB 必须查明原因，不能放宽目标。

## 5. 实际运行骨架的证据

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

返回头包含 `Content-Security-Policy`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` 等；普通 HTTP 不发送 HSTS。stderr 有结构化启动与请求日志（只含方法、路径、状态、耗时）。

### HTTPS

使用仅用于本机测试的临时自签证书启动同一个二进制的 HTTPS 模式（临时测试密钥随后清理，不属于项目密钥）：

```text
HTTPS_HEALTH_STATUS=200
HTTPS_HEALTH_BODY={"status":"ok","service":"vpshub","version":"0.1.0-m1.local"}
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000
HTTPS_HOME_STATUS=200
HTTPS_HOME_LENGTH=558
HTTPS_LOG: level=INFO msg="VPS Hub listening" addr=127.0.0.1:18444 tls=true
```

### 真浏览器渲染

用 Microsoft Edge 无头模式打开 `http://127.0.0.1:18445/`，等待 2.5 秒虚拟时间后：

- DOM 中包含“VPS Hub 已启动”“服务响应正常”“M1 骨架版本”和 Element Plus 的 `el-card` 渲染结果；
- 页面真实请求了 HTML、JS、CSS、favicon，均 200；
- 本机临时截图 `.work/home-desktop.png`（不入库）经人工查看布局完整、中文显示正常，无破版或空白。

## 6. 尚未完成 / 需要用户操作

| DoD 项目 | 当前状态 | 还缺什么 |
| --- | --- | --- |
| 本地前端构建、双架构 Go 构建、go vet/test | **已完成** | 无；竞态测试仅待 Linux CI/有 C 编译器环境执行 |
| 本地签名验签、校验和、上传回读离线测试 | **已完成** | 无 |
| 新仓库 GitHub Actions 成功运行 | **未完成：本地代码与流水线就绪，等待用户配置** | 代码已推送到 `m1-foundation` 审查分支供查看；用户配置 Secrets、备份/清理私钥并确认后，将代码推送到 `main` 或手动触发；当前运行数为 0 |
| GitHub Release 兜底有真实产物 | **未执行** | 同上；工作流推送 `main` 会触发发布，因此不能在用户确认前擅自触发 |
| Alwaysdata 实际 FTPS 上传、HTTPS 回读 | **未执行，等待用户配置/确认** | 用户提供仓库 Secrets（不发给对话）；确认旧项目写入已停用；真实 FTPS 服务器兼容性待首次运行验证 |
| 从 Alwaysdata 独立下载并验签/核对哈希 | **未执行** | 依赖上一条；脚本与工作流独立作业已就绪并通过本地回环测试 |
| Linux 目标机/CI 的最终 RSS | **未实测** | Windows 工作集基线 9.06 MiB 已记录；待 Linux CI 或目标机补充 |

**当前唯一阻塞是真实上线前的用户操作与确认，不是本地代码：**

1. 停用旧项目对 Alwaysdata 的写入并清理旧站点根目录（需项目所有者执行/确认）；
2. 在新 GitHub 仓库填写三个 Secrets，从一个受保护的本机临时文件复制新私钥（步骤见交付消息；不要把秘密发进对话）；
3. 离线备份该私钥后删除本机临时文件；
4. 明确确认首次发布。在此之前，不得把 M1 标记为“全部完成”或声称已上线。

下一里程碑按 v2.0 的一期路线继续：在发布底座通过真实验收后，再实现一键安装脚本（含主源优先与经同意切源）、完整登录/2FA/入口安全、底座 Xray+Caddy 部署及一期其余能力；本报告不对后续功能作已完成承诺。
