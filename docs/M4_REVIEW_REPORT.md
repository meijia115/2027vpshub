# VPS Hub M4 审查交付报告（底座软件签名源：Xray-core 与 Caddy）

> 状态：**审查中，未合并 `main`、未发布 Alwaysdata / GitHub Release、未部署 Xray/Caddy**。审查分支 `m4-base-packages`，基线 `main @ a6ae380a3c85cd4aca64b81a1077c3ab38e7f5c9`；线上仍为 M3 `0.3.0-m3.4`。评审通过后再由负责人合并发布并独立验签。

## 1. 结论

M4 只补软件供应链：新仓库现在可以从两个官方上游现采 Xray-core 与 Caddy 的“发布时最新”正式版，与 `vpshub`、`vpshub-installer` 一起进入**同一份 Ed25519 签名清单**（4 个包、9 个资产），沿用原有 `SHA256SUMS`、GitHub Release 兜底、Alwaysdata 强制上传/回读、独立 `verify-primary`，不削弱任何原有步骤。本轮没有安装/启动 Xray/Caddy，也没有改安装器部署、Go 代码、前端或认证。

- 审查分支：`m4-base-packages`；功能提交 `d6523a0a342fd8c5b3a23401fdfd6ed499079038`，测试与首版报告提交 `2fef508544c051796b12c525d5418e8e45c4fa8e`（只读 CI 运行针对该提交）。后续仅文档证据补充（提交信息含 `[skip ci]`，不改代码）。
- 设计说明：[ADR-0005](adr/0005-m4-base-package-supply-chain.md)。
- 真实上游 dry-run（采集时最新，不是写死版本）：Xray-core **`v26.11.9`**、Caddy **`v2.11.9`**；四个官方归档的 SHA-256 与上游 `.dgst` / `checksums.txt` 全部核对通过，结果见第 3 节。
- 本地离线测试：Python 全量通过（新增采集器、合并、4 包流水线与 M4 版引导兼容用例），Node 验签/发布器测试通过；Go `gofmt`/`vet`/`test`、前端构建、`actionlint`、引导模板语法通过；完整 race、Linux RSS、真实安装 E2E 与真实上游 dry-run 由只读 CI 执行，结果见第 5 节。
- **待评审重点**：新采集器的上游选择/摘要/重试/失败清理边界；`verify_release.mjs` 对 Xray/Caddy 的强制检查；发布工作流只在合并后 `main` 触发；真实 dry-run 日志。**未触发任何生产发布。**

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
| `README.md`、`docs/adr/0005-m4-base-package-supply-chain.md`、本报告 | 简短设计决定、使用与审查证据；未改需求基线 |

未改：`install.sh` 模板/渲染/安装器 Go 代码、面板 Go/前端/认证、`finalize_manifest.py` 的通用哈希与字段约定、`make_checksums.py`、`publish_alwaysdata.py` 的强制上传/回读逻辑、签名密钥与任何凭据。

## 3. 真实上游 dry-run（采集时最新，以后可更新）

上游核对日期：2026-12-17（UTC）；来源仅官方 GitHub release：<https://github.com/XTLS/Xray-core/releases/tag/v26.11.9>、<https://github.com/caddyserver/caddy/releases/tag/v2.11.9>。版本策略是 `latest`，**代码里没有任何写死的 Xray/Caddy 版本号**。

| 包 | 版本（上游 tag） | 架构 | 官方资产 | 本项目发布文件名 | 大小（字节） | SHA-256 | 已核对上游摘要 |
| --- | --- | --- | --- | --- | ---: | --- | --- |
| `xray` | `v26.11.9` | amd64 | `Xray-linux-64.zip` | `xray-v26.11.9-linux-amd64.zip` | 16,754,078 | `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` | `.dgst` SHA2-256、SHA2-512（及 API digest 若存在） |
| `xray` | `v26.11.9` | arm64 | `Xray-linux-arm64-v8a.zip` | `xray-v26.11.9-linux-arm64.zip` | 15,231,921 | `64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be` | `.dgst` SHA2-256、SHA2-512（及 API digest 若存在） |
| `caddy` | `v2.11.9` | amd64 | `caddy_2.11.9_linux_amd64.tar.gz` | `caddy-v2.11.9-linux-amd64.tar.gz` | 18,020,988 | `5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb` | `checksums.txt` SHA-512（及 API digest 若存在） |
| `caddy` | `v2.11.9` | arm64 | `caddy_2.11.9_linux_arm64.tar.gz` | `caddy-v2.11.9-linux-arm64.tar.gz` | 16,342,262 | `5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165` | `checksums.txt` SHA-512（及 API digest 若存在） |

- 许可证：Xray-core 官方 tag 的 `LICENSE` 为 MPL-2.0；Caddy 为 Apache-2.0。本轮只保存上游归档原样，不复制第三方源码进本项目，不改许可证。
- 归档格式实测：Xray zip 根成员 `geosite.dat`、`README.md`、`LICENSE`、`xray`、`geoip.dat`；Caddy tar.gz 根成员 `LICENSE`、`README.md`、`caddy`。安全解包、固定成员选择、许可证保留、服务单元/配置属于下一里程碑，本轮未做。
- 重复方式（不发布；GitHub API 匿名限流时可设置自己的只读 `GITHUB_TOKEN` 环境变量；CI 使用自动只读 token）：
  ```bash
  python3 scripts/collect_upstream.py --out .work/upstream-dist \
    --plan .work/upstream-plan.json --report .work/upstream-report.json
  ```
- 本地真实 dry-run：2026-12-17 09:05 UTC 左右（GitHub 匿名 API 配额重置后）执行上述命令 exit 0；成功解析到 `v26.11.9` / `v2.11.9`，四个归档的 GitHub API `digest`（sha256）、Xray `.dgst` 的 SHA2-256/SHA2-512、Caddy `checksums.txt` 的 SHA-512 均核对通过，输出字节/摘要与上表完全一致。
- 只读 CI 真实 dry-run：`upstream-dry-run` 作业在 2026-12-17 08:55 UTC 成功执行同一采集命令（使用自动只读 token），并上传元数据报告 artifact `m4-upstream-dry-run-report`（1.46 KB，artifact digest `sha256:4a803dc5d11f8bcb17b20749a6c2bc136885a3a49d4483c9622502c000d5d87c`）；运行链接见第 5 节。版本是“采集时最新”，上游以后更新属于预期行为，不会影响已签名旧快照的可验证性。

## 4. 本地验证（Windows 开发机，2026-12-17）

| 检查 | 结果 |
| --- | --- |
| `go build` 前端（`pnpm build` / `vite build`） | 通过 |
| `gofmt -l cmd internal keys web/embed.go` | 无输出 |
| `go vet ./...` | 通过 |
| `go test -count=1 ./...` | 全部包通过（本轮未改 Go 代码） |
| Python `compileall scripts` | 通过 |
| Python `unittest discover -s scripts/tests -p 'test_*.py'` | **53 项通过**（含原 M1–M3 测试；新增采集器/合并/4 包流水线/M4 版引导兼容） |
| Node `node --test test_signing.mjs test_release.mjs` | **31 项通过**（含四包契约与各架构篡改拒绝） |
| `actionlint`（`registry.yml`、`m2-checks.yml`） | 通过 |
| `bash -n` 引导模板/CI 安装脚本 | 通过 |

- 本地无 C 编译器，`go test -race` 由只读 CI 运行；Linux 80 MiB 空闲 RSS 门禁与真实 Ubuntu 安装/systemd/HTTPS/登录 2FA 也由只读 CI 运行（本轮未改 Go/前端/安装器，预期保持通过，以 CI 结果为准）。
- 测试只用临时目录、回环地址、假上游响应与临时生成的 Ed25519 密钥；未读取或输出真实签名私钥、FTP 账密或任何仓库 Secrets，未访问生产 FTP。

## 5. 只读 CI 结果

- 审查分支推送（`2fef508544c051796b12c525d5418e8e45c4fa8e`）触发只读 `m2-checks.yml`（M4 review checks）运行 **[50014581187](https://github.com/meijia115/2027vpshub/actions/runs/50014581187)**；页面显示 run 已完成，三个作业全部成功（无失败、取消或运行中作业）：
  - `verify` — [job 154172379737](https://github.com/meijia115/2027vpshub/actions/runs/50014581187/job/154172379737)：Type-check and build frontend、Check Go formatting、Go vet、Go unit and HTTP integration tests、**Go race detector tests**、Python offline tests（53 项）、Node offline tests（31 项）、引导语法/渲染/M3 计划检查、静态 Linux 构建以及 **80 MiB RSS 门禁** 全部 success。
  - `installer-linux-e2e` — [job 154173607524](https://github.com/meijia115/2027vpshub/actions/runs/50014581187/job/154173607524)：Ubuntu 24.04 临时机真实安装、systemd、HTTPS、登录与 2FA 测试 success。
  - `upstream-dry-run` — [job 154173607452](https://github.com/meijia115/2027vpshub/actions/runs/50014581187/job/154173607452)：真实官方上游采集与摘要核验、元数据报告 artifact 上传均 success（不发布）。
- 发布工作流未触发：`registry.yml` 页面最新仍是 M3 的运行 [50011063139](https://github.com/meijia115/2027vpshub/actions/runs/50011063139)（Run 4），没有 `m4-base-packages` 的运行记录；本轮没有读取生产 Secrets、没有调用 Alwaysdata FTPS、没有创建或上传任何 GitHub Release，线上主源仍为 `0.3.0-m3.4`。

## 6. 未做、限制与待评审点

- **未做**：未安装/启动 Xray/Caddy，未写 systemd 单元/配置/防火墙/证书，未改 `install.sh`/`vpshub-installer` 部署逻辑，未改面板 Go/前端/认证/UI，未采集其他软件，未合并 `main`，未发布 Alwaysdata/GitHub Release，未读取或修改任何生产凭据。
- **限制**：Caddy 的 `.sig`/`.pem`（cosign 上游签名）本轮未验证；使用官方 HTTPS release 的 `checksums.txt` SHA-512、API `digest`（若存在）与本项目受签 Ed25519 清单。GitHub API 未认证请求可能限流，CI 使用自动只读 token；限流失败会清晰报错且不会写死旧版本。
- `verify_release.mjs` 现在执行 M4 当前发布契约（四个包）；历史 M1/M2/M3 报告与清单未被改写，对应历史验证记录保留。M3 引导脚本经新增测试确认仍可与四包清单配合工作，且仍只下载/校验面板与安装器（不消费 Xray/Caddy）。
- **待评审/下一步**：负责人评审分支与只读 CI 后决定是否合并 `main` 并正式发布；发布后按既有流程独立验签主源。消费 Xray/Caddy 安装、升级回滚、服务配置和许可证落位属于下一里程碑。
