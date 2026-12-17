# VPS Hub M4 上线验收报告（底座软件签名源：Xray-core 与 Caddy）

> 状态：**已通过项目负责人评审、合并到 `main` 并正式上线（2026-12-17）**。审查分支 `m4-base-packages` 以保留历史的非快进合并提交 `e77b9fbbb8ab0ac509febfa7f02398714b0e1f18` 合并到 `main`；正式发布运行 [50017336238](https://github.com/meijia115/2027vpshub/actions/runs/50017336238)（`run_number=5`，completed/success，4m35s）成功，发布版本 **`0.4.0-m4.5`**，发布时实际采集 Xray-core **`v26.11.9`**、Caddy **`v2.11.9`**。已从 `https://guitu.alwaysdata.net/` 独立下载并验签全部 12 个文件。本轮只补供应链，**未安装/启动 Xray/Caddy，未进入下一里程碑**。

## 1. 结论

M4 把 Xray-core 与 Caddy 的官方“发布时最新”正式版纳入新项目自己的同一份 Ed25519 签名清单（`vpshub`、`vpshub-installer`、`xray`、`caddy` 共 4 个包、9 个资产），沿用原有 `SHA256SUMS`、GitHub Release 兜底、Alwaysdata 强制上传/回读与独立 `verify-primary`，不削弱任何原有步骤。没有改签名密钥、Alwaysdata 强制步骤、80 MiB 门禁，也没有改安装器部署、面板 Go 代码、前端或认证。

- 审查基线：`main @ a6ae380a3c85cd4aca64b81a1077c3ab38e7f5c9`；审查分支 `m4-base-packages`（功能提交 `d6523a0a342fd8c5b3a23401fdfd6ed499079038`、测试与首版报告 `2fef508544c051796b12c525d5418e8e45c4fa8e`、审查证据 `b748d3e362c9086d2d4d4afa7a78548309b211d1`）。
- 最终 `main`：合并提交 `e77b9fbbb8ab0ac509febfa7f02398714b0e1f18`；正式发布运行 [50017336238](https://github.com/meijia115/2027vpshub/actions/runs/50017336238) 的 `preflight`、`verify`、amd64/arm64 构建、`publish`、`verify-primary` 全部 success（详见第 6 节）。
- 实际发布版本：**`0.4.0-m4.5`**（`0.4.0-m4.<run_number>`）；实际 Xray-core **`v26.11.9`**、Caddy **`v2.11.9`**（采集时上游最新，以主源受签清单为准）。
- 独立主源验收：用仓库固定公钥对清单原始字节 Ed25519 验签通过；9 个资产 SHA-256 与大小全部一致；`SHA256SUMS` 精确 11 条、无缺失无多余；Xray `upgrade: true`、Caddy `upgrade: false`，repo/policy/version/文件名符合约定；`install.sh` 的版本与 12 项内嵌面板/安装器值全部与清单一致；M3 引导声明兼容性通过（详见第 7 节）。
- 设计说明：[ADR-0005](adr/0005-m4-base-package-supply-chain.md)（已更新为已接受并上线）。

## 2. 实际改了什么

| 文件 | 变更 |
| --- | --- |
| `scripts/collect_upstream.py`（新增） | 官方 release 解析、精确资产选择、上游摘要核验、有界重试、私有暂存、原子落盘/回滚、版本化文件名、可选 JSON 证据报告；只用 Python 标准库 |
| `scripts/combine_plans.py`（新增） | 把面板/安装器计划与上游包计划合并为同一份严格计划（snapshot 一致、slug 不重复、原子写入） |
| `scripts/verify_release.mjs` | 在原有先验签、逐资产 SHA-256/大小核对基础上，明确检查 `xray`/`caddy` 的官方仓库、`latest` 策略、`upgrade`（true/false）、稳定版本标签、恰好 amd64/arm64 及固定版本化文件名；CLI 输出解析到的底座版本 |
| `.github/workflows/registry.yml` | 版本前缀 `0.4.0-m4.<GITHUB_RUN_NUMBER>`；新增采集（使用 GitHub 自动只读 `GITHUB_TOKEN`，不新增仓库 Secrets）与计划合并步骤，之后进入原有统一清单、签名、校验和、`verify_release`、GitHub Release 兜底、Alwaysdata 强制 FTPS 上传/回读、独立 `verify-primary`；触发仍只有 `main` |
| `.github/workflows/m2-checks.yml` | 名称改 M4 review checks，触发分支新增 `m4-base-packages`；新增仅在 M4 审查分支 push / 手动审查运行的 `upstream-dry-run` 作业（只读、不发布、只上传元数据报告）；其余 Go/前端/race/RSS/E2E 回归保留 |
| `scripts/tests/test_collect_upstream.py`、`scripts/tests/m4_fixtures.py`（新增） | 假上游夹具：动态版本、精确资产选择与诱饵排除、缺架构/错命名/重复名/非官方 URL/预发布拒绝、上游摘要与 API digest 校验、缺摘要/改格式拒绝、限流与网络重试、重试耗尽/404、失败清理、覆盖保护、计划合并 |
| `scripts/tests/test_m4_pipeline.py`（新增） | 跨语言调用真实脚本（`sign_manifest.mjs`、`verify_manifest.mjs`、`verify_release.mjs` 及 Python 清单/校验和/发布器加载），用临时 Ed25519 密钥验证 **4 包 9 资产**清单、11 条 `SHA256SUMS`、篡改拒绝与离线发布器库存；不访问网络/生产秘密 |
| `scripts/tests/test_release.mjs` | 夹具扩展为四包；逐项验证 Xray/Caddy 版本、仓库、策略、升级标志、架构集合、资产命名与各架构哈希/大小篡改拒绝；回环 HTTP 验证全部 9 个资产 |
| `scripts/tests/test_install_bootstrap.py` | 增加 M3 引导脚本对四包清单的兼容用例（仍只下载/校验面板与安装器，不消费 Xray/Caddy） |
| `README.md`、`docs/adr/0005-m4-base-package-supply-chain.md`、本报告 | 简短设计决定、上线验收证据与使用说明；未改需求基线 |

未改：`install.sh` 模板/渲染/安装器 Go 代码、面板 Go/前端/认证、`finalize_manifest.py` 的通用哈希与字段约定、`make_checksums.py`、`publish_alwaysdata.py` 的强制上传/回读逻辑、签名密钥与任何凭据。

## 3. 真实上游采集与最终发布版本

上游核对日期：2026-12-17（UTC）；来源仅官方 GitHub release：<https://github.com/XTLS/Xray-core/releases/tag/v26.11.9>、<https://github.com/caddyserver/caddy/releases/tag/v2.11.9>。版本策略是 `latest`，**代码里没有任何写死的 Xray/Caddy 版本号**；最终发布时实际采集到的版本如下（与本地真实 dry-run 和只读 CI dry-run 一致）。

| 包 | 最终版本（上游 tag） | 架构 | 官方资产 | 本项目发布文件名 | 大小（字节） | 最终主源 SHA-256 | 已核对上游摘要 |
| --- | --- | --- | --- | --- | ---: | --- | --- |
| `xray` | `v26.11.9` | amd64 | `Xray-linux-64.zip` | `xray-v26.11.9-linux-amd64.zip` | 16,754,078 | `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` | `.dgst` SHA2-256、SHA2-512、GitHub API sha256 digest |
| `xray` | `v26.11.9` | arm64 | `Xray-linux-arm64-v8a.zip` | `xray-v26.11.9-linux-arm64.zip` | 15,231,921 | `64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be` | `.dgst` SHA2-256、SHA2-512、GitHub API sha256 digest |
| `caddy` | `v2.11.9` | amd64 | `caddy_2.11.9_linux_amd64.tar.gz` | `caddy-v2.11.9-linux-amd64.tar.gz` | 18,020,988 | `5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb` | `checksums.txt` SHA-512、GitHub API sha256 digest |
| `caddy` | `v2.11.9` | arm64 | `caddy_2.11.9_linux_arm64.tar.gz` | `caddy-v2.11.9-linux-arm64.tar.gz` | 16,342,262 | `5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165` | `checksums.txt` SHA-512、GitHub API sha256 digest |

- 最终主源清单：`snapshot_tag: registry-v1`，`sequence: 1797498714`，`issued_at: 2026-12-17T09:11:54Z`，`vpshub`/`vpshub-installer` 版本均为 **`0.4.0-m4.5`**。
- 许可证：Xray-core 官方 tag 的 `LICENSE` 为 MPL-2.0；Caddy 为 Apache-2.0。本轮只保存上游归档原样，不复制第三方源码进本项目，不改许可证。
- 归档格式实测：Xray zip 根成员 `geosite.dat`、`README.md`、`LICENSE`、`xray`、`geoip.dat`；Caddy tar.gz 根成员 `LICENSE`、`README.md`、`caddy`。安全解包、固定成员选择、许可证保留、服务单元/配置属于下一里程碑，本轮未做。
- 重复采集方式（不发布；GitHub API 匿名限流时可设置自己的只读 `GITHUB_TOKEN` 环境变量；CI 使用自动只读 token）：
  ```bash
  python3 scripts/collect_upstream.py --out .work/upstream-dist \
    --plan .work/upstream-plan.json --report .work/upstream-report.json
  ```
- 采集时最新：本地真实 dry-run（2026-12-17 09:05 UTC 左右，GitHub 匿名 API 配额重置后）、只读 CI 的 `upstream-dry-run`（08:55 UTC，artifact 报告 1.46 KB）与正式 `main` 发布运行中的 `Collect official Xray-core and Caddy latest releases` 步骤均成功，解析到同一版本与摘要。上游以后更新属于预期行为，不会影响已签名旧快照的可验证性。

## 4. 本地验证（Windows 开发机，2026-12-17）

| 检查 | 结果 |
| --- | --- |
| 前端 `pnpm build`（`vite build`） | 通过 |
| `gofmt -l cmd internal keys web/embed.go` | 无输出 |
| `go vet ./...` | 通过 |
| `go test -count=1 ./...` | 全部包通过（本轮未改 Go 代码） |
| Python `compileall scripts` | 通过 |
| Python `unittest discover -s scripts/tests -p 'test_*.py'` | **53 项通过**（含原 M1–M3 测试；新增采集器/合并/4 包流水线/M4 版引导兼容） |
| Node `node --test test_signing.mjs test_release.mjs` | **31 项通过**（含四包契约与各架构篡改拒绝） |
| `actionlint`（`registry.yml`、`m2-checks.yml`） | 通过 |
| `bash -n` 引导模板/CI 安装脚本/下载的 `install.sh` | 通过 |

- 本地无 C 编译器，`go test -race` 由 CI 运行；Linux 80 MiB 空闲 RSS 门禁与真实 Ubuntu 安装/systemd/HTTPS/登录 2FA 也由 CI 运行，结果均见第 5、6 节。
- 测试只用临时目录、回环地址、假上游响应与临时生成的 Ed25519 密钥；未读取或输出真实签名私钥、FTP 账密或任何仓库 Secrets，未访问生产 FTP。

## 5. 合并前只读审查 CI（历史证据）

- 审查分支 `m4-base-packages @ 2fef508544c051796b12c525d5418e8e45c4fa8e` 推送触发只读 `m2-checks.yml`（M4 review checks）运行 **[50014581187](https://github.com/meijia115/2027vpshub/actions/runs/50014581187)**，三个作业全部 success：
  - `verify` — [job 154172379737](https://github.com/meijia115/2027vpshub/actions/runs/50014581187/job/154172379737)：前端类型检查/构建、`gofmt`、`go vet`、Go 单元/HTTP 集成测试、**Go race detector**、Python 离线 53 项、Node 离线 31 项、引导语法/渲染/清单检查、静态 Linux 构建、**80 MiB RSS 门禁** 全部 success。
  - `installer-linux-e2e` — [job 154173607524](https://github.com/meijia115/2027vpshub/actions/runs/50014581187/job/154173607524)：Ubuntu 24.04 临时机真实安装、systemd、HTTPS、登录与 2FA 测试 success（**M3 安装 E2E**）。
  - `upstream-dry-run` — [job 154173607452](https://github.com/meijia115/2027vpshub/actions/runs/50014581187/job/154173607452)：真实官方上游采集与摘要核验、元数据报告 artifact 上传成功（不发布）。
- 审查期间 `registry.yml` 未触发；审查通过后由负责人批准合并，才出现下节的正式发布运行。

## 6. 正式发布运行与作业结果

- 负责人评审通过后，审查分支以 `--no-ff` 合并为 `e77b9fbbb8ab0ac509febfa7f02398714b0e1f18` 并推送到 `main`，触发唯一一次正式发布运行 **[50017336238](https://github.com/meijia115/2027vpshub/actions/runs/50017336238)**（`run_number=5`，created 2026-12-17T09:09:02Z，duration 4m35s，conclusion **success**）。
- 六个作业全部 success：

| 作业 | Job | 结果与覆盖内容 |
| --- | --- | --- |
| `preflight` | [154181694102](https://github.com/meijia115/2027vpshub/actions/runs/50017336238/job/154181694102) | success：必需 Secrets 存在、签名私钥与仓库固定公钥匹配、Alwaysdata 配置校验通过（不打印秘密） |
| `verify` | [154181694940](https://github.com/meijia115/2027vpshub/actions/runs/50017336238/job/154181694940) | success：前端 type-check/build、Go `gofmt`/`vet`/单元与集成测试、**Go race**、Python 离线 53 项、Node 离线 31 项 |
| `binaries` (amd64) | [154182840179](https://github.com/meijia115/2027vpshub/actions/runs/50017336238/job/154182840179) | success：静态面板与安装器构建、Linux amd64 smoke 与 **80 MiB 空闲 RSS 门禁** |
| `binaries` (arm64) | [154182840434](https://github.com/meijia115/2027vpshub/actions/runs/50017336238/job/154182840434) | success：静态面板与安装器构建、产物上传（smoke/RSS 步骤仅 amd64 执行，arm64 按设计 skipped） |
| `publish` | [154183324234](https://github.com/meijia115/2027vpshub/actions/runs/50017336238/job/154183324234) | success：渲染 `install.sh`、计划、采集 Xray/Caddy（官方最新）、合并计划、按实际字节生成清单、Ed25519 签名、验签、生成并核对 `SHA256SUMS`、整包 `verify_release`、GitHub Release 兜底、**Alwaysdata 强制 FTPS 上传/回读** |
| `verify-primary` | [154184005732](https://github.com/meijia115/2027vpshub/actions/runs/50017336238/job/154184005732) | success：从主源 HTTPS 重新下载并验证签名、全部资产大小与 SHA-256 |

- 发布运行记录的版本为 **`0.4.0-m4.5`**；`publish` 步骤实际采集 Xray-core **`v26.11.9`**、Caddy **`v2.11.9`**，与第 3 节和主源清单一致。
- 说明：发布工作流 `registry.yml` 的 `verify` 作业本身不包含 Ubuntu 安装 E2E；**M3 安装 E2E**由合并前同一代码树的只读 CI 运行 [50014581187](https://github.com/meijia115/2027vpshub/actions/runs/50014581187) 的 `installer-linux-e2e` 作业覆盖并 success（见第 5 节），主源四包清单下的 M3 兼容性也已再次核对（见第 7 节）。
- 发布后仅追加本报告、README、ADR 的纯文档证据提交（提交信息含 `[skip ci]`，不改代码/工作流，不再次触发发布）。

## 7. 主源独立验收（2026-12-17，`https://guitu.alwaysdata.net/`）

- 方法：独立重新下载清单、签名、`SHA256SUMS` 与全部 9 个资产（共 **12 个文件**，带缓存破除参数与 `no-cache`），保存后用**仅依赖 Node 内置 `crypto`/`fs` 的独立脚本**（不导入仓库验证模块）和仓库固定公钥 `keys/registry_ed25519_public.pem` 验证；另用仓库 `verify_release.mjs --dir ... --public-key keys/registry_ed25519_public.pem` 与 GNU `sha256sum --strict -c SHA256SUMS` 交叉复核，均通过（`verify-primary` CI 作业也已从主源独立验证成功）。
- **签名**：`deps-manifest.sig` 是 64 字节 Ed25519 签名的规范 Base64 单行 + LF；对 `deps-manifest.json` **原始字节**用仓库固定公钥验签 **通过**。未接触任何私钥。
- **清单**：`schema_version: 1`、`snapshot_tag: registry-v1`、`sequence: 1797498714`、`issued_at: 2026-12-17T09:11:54Z`；4 个包顺序为 `vpshub`、`vpshub-installer`、`xray`、`caddy`，共 9 个资产。
- **Xray/Caddy 契约**：`xray`（`repo: XTLS/Xray-core`、`version: v26.11.9`、`policy: latest`、`upgrade: true`、恰好 amd64/arm64）；`caddy`（`repo: caddyserver/caddy`、`version: v2.11.9`、`policy: latest`、`upgrade: false`、恰好 amd64/arm64）；文件名分别符合 `xray-<version>-linux-<arch>.zip` 与 `caddy-<version>-linux-<arch>.tar.gz`。
- **全部 12 个文件**（大小与 SHA-256 均与清单/实际字节一致）：

| 角色 | 文件 | 大小（字节） | SHA-256 |
| --- | --- | ---: | --- |
| `vpshub` amd64 | `vpshub-0.4.0-m4.5-linux-amd64` | 12,648,608 | `8040ba90ebed162f09177983443b0d2a073473f76676fa5a1f1c0d0e6b94cd5c` |
| `vpshub` arm64 | `vpshub-0.4.0-m4.5-linux-arm64` | 11,862,176 | `ef07186b1266fc52d50aab173ed43a472d81ae4a9f6a54fb504eb4b8ae521a90` |
| `vpshub` noarch | `install.sh` | 11,544 | `175bc6ffef472e072a945d7205ef709e495c4389d112ce6b14b332eff7460f6c` |
| `vpshub-installer` amd64 | `vpshub-installer-0.4.0-m4.5-linux-amd64` | 11,145,376 | `ec2c2a9fbc760dacd7e26a43d2d70f8b499e42ade16cfd4d6c95fbdccd5373a7` |
| `vpshub-installer` arm64 | `vpshub-installer-0.4.0-m4.5-linux-arm64` | 10,485,920 | `00447ebba9552647dddfb879a9e7441dab000319e2531419445a341684f1b987` |
| `xray` amd64 | `xray-v26.11.9-linux-amd64.zip` | 16,754,078 | `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` |
| `xray` arm64 | `xray-v26.11.9-linux-arm64.zip` | 15,231,921 | `64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be` |
| `caddy` amd64 | `caddy-v2.11.9-linux-amd64.tar.gz` | 18,020,988 | `5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb` |
| `caddy` arm64 | `caddy-v2.11.9-linux-arm64.tar.gz` | 16,342,262 | `5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165` |
| 控制文件：清单 | `deps-manifest.json` | 3,028 | `6bf40e3cd46741af97a6fd6a0858196a9c5847a83dd85e03b428f3a2874e9a22` |
| 控制文件：签名 | `deps-manifest.sig` | 89 | `cad9b60908cbbcca87bcd2e6e478b0bf2a9adfd4aeb9f067db58f505dc9f4804` |
| 控制文件：校验和 | `SHA256SUMS` | 1,040 | `ebcb70cb29dd5731f048d40e3924336f67bc9935a8e104c3362fd2e23234d331` |

- **SHA256SUMS**：标准格式（`<sha256>␠␠<filename>`）共 **11 条**，集合精确等于 9 个清单资产 + `deps-manifest.json` + `deps-manifest.sig`，无缺失、无多余、无重复、不含 `SHA256SUMS` 自身；每条摘要与本地文件实际 SHA-256 一致；GNU `sha256sum --strict -c` 11 条全部 `OK`。
- **`install.sh`**：`readonly VPSHUB_VERSION='0.4.0-m4.5'` 与清单一致；`PANEL_{AMD64,ARM64}_{FILE,SHA256,SIZE}` 与 `INSTALLER_{AMD64,ARM64}_{FILE,SHA256,SIZE}` 共 **12 项**内嵌值与签名清单逐一相同；内嵌 `VPSHUB_PUBLIC_KEY_PEM` 与仓库固定公钥一致；`PRIMARY_BASE='https://guitu.alwaysdata.net/'`；`bash -n` 语法通过；脚本仍只处理面板与安装器，不含 xray/caddy 下载或消费逻辑。
- **M3 已有安装器兼容性**：在新四包清单中，`vpshub`（semver、upgrade true、amd64/arm64/noarch、`install.sh`）与 `vpshub-installer`（pinned、upgrade false、与面板同版本、amd64/arm64）的资产命名和声明形状保持不变（版本更新为 `0.4.0-m4.5`）。按 M3 引导脚本 `verify_manifest_declarations` 的空白归一化子串规则复核 **4 条面板/安装器声明全部匹配**；M3 引导兼容测试与真实 Ubuntu 安装 E2E 均通过（新增 M4 测试及第 5 节）。M3 旧安装器不会被要求消费 Xray/Caddy。

## 8. 未做、限制与后续

- **未做**：未在 VPS 上安装/启动 Xray 或 Caddy，未写 systemd 单元/配置/防火墙/证书，未改 `install.sh`/`vpshub-installer` 部署逻辑，未改面板 Go/前端/认证/UI，未采集其他软件，未进入下一里程碑。本次发布未改签名密钥、Alwaysdata 强制上传/回读步骤或 80 MiB 门禁。
- **限制**：Caddy 的 `.sig`/`.pem`（cosign 上游签名）本轮未验证；使用官方 HTTPS release 的 `checksums.txt` SHA-512、GitHub API `digest` 与本项目受签 Ed25519 清单建立信任。GitHub API 未认证请求可能限流，CI 使用自动只读 token；限流失败会清晰报错且不会写死旧版本。
- **历史与契约**：`verify_release.mjs` 现在执行 M4 当前发布契约（四个包）；历史 M1/M2/M3 报告与历史发布记录未被改写。Xray/Caddy 是发布时最新版本，以后上游更新属于预期行为，不影响已签名旧快照的可验证性。
- **后续**：消费 Xray/Caddy 安装、安全解包与许可证落位、升级回滚和服务配置属于下一里程碑，不在 M4 范围内。
