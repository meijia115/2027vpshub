# ADR-0005：M4 底座软件签名源（Xray-core 与 Caddy）

- 状态：已接受并正式上线（2026-12-17 项目负责人评审通过；审查分支 `m4-base-packages` 已非快进合并到 `main`，合并提交 `e77b9fbbb8ab0ac509febfa7f02398714b0e1f18`；发布运行 [50017336238](https://github.com/meijia115/2027vpshub/actions/runs/50017336238) 全部成功，发布版本 **`0.4.0-m4.5`**）
- 依据：`vps_hub_v2.md` §1.3、§6.2、§7；M4 任务书
- 关联：[ADR-0001（签名发布底座）](0001-m1-signed-release-foundation.md)、[ADR-0004（M3 签名安装器）](0004-m3-signed-installer.md)、[M4 审查交付报告](../M4_REVIEW_REPORT.md)

## 1. 范围

M4 只补软件供应链：把两个底座软件的官方正式发布采集进新项目自己的签名清单。**不安装、不启动 Xray/Caddy，不改安装器部署、systemd 配置、面板 Go 代码、前端或认证，不发布到 Alwaysdata。** 消费这些包（解包、落位、服务与配置）属于下一里程碑。

## 2. 上游、资产与版本策略（2026-12-17 核对官方 release）

| slug / display_name | 官方仓库 | policy / upgrade | 许可证 | 官方资产（amd64 / arm64）→ 本项目版本化文件名 |
| --- | --- | --- | --- | --- |
| `xray` / `Xray-core` | `XTLS/Xray-core` | `latest` / `true` | MPL-2.0 | `Xray-linux-64.zip` → `xray-<tag>-linux-amd64.zip`；`Xray-linux-arm64-v8a.zip` → `xray-<tag>-linux-arm64.zip` |
| `caddy` / `Caddy Web Server` | `caddyserver/caddy` | `latest` / `false` | Apache-2.0 | `caddy_<ver>_linux_amd64.tar.gz` → `caddy-<tag>-linux-amd64.tar.gz`；`caddy_<ver>_linux_arm64.tar.gz` → `caddy-<tag>-linux-arm64.tar.gz` |

- 只看这两个官方仓库的 GitHub `releases/latest`；`<tag>` 原样写入 `version`（如 `v26.11.9`、`v2.11.9`），拒绝预发布、草稿、非稳定语义化版本，以及非官方资产 URL。没有写死任何“当前最新版”；以后上游发布新正式版时下一次发布自动跟随。
- 资产按**精确官方文件名**选择，不做模糊匹配。Xray arm64 必须是 `Xray-linux-arm64-v8a.zip`（不接受 `Xray-linux-arm64.zip` 等近似名）；Caddy 版本段去掉前缀 `v`，且只接受 `_linux_amd64.tar.gz` / `_linux_arm64.tar.gz` 两种归档。缺失任一架构、重复资产名、资产 URL 不是官方 release 路径都直接失败。
- 文件名带版本号，已发布旧资产不会因新快照被覆盖；归档内容原样保存（不重打包、不改名内部文件、不执行）。`policy` 按 v2.0“发布时最新”记为 `latest`；`xray` 允许升级，`caddy` 随快照维护不开放升级。

## 3. 采集器流程与失败语义

实现：`scripts/collect_upstream.py`（只依赖 Python 标准库），新增 `scripts/combine_plans.py` 仅做计划合并。

1. 用固定 `https://api.github.com/repos/<官方仓库>/releases/latest` 取元数据。`GITHUB_TOKEN`/`GH_TOKEN` 仅在请求 `api.github.com` 时作为 `Authorization` 发送，永不发送给资产下载主机或写进日志。
2. 从同一 release 的资产清单中精确选择两个架构的归档及上游摘要文件：Xray 每个归档的 `<name>.dgst`（必须有 `SHA2-256`，存在 `SHA2-512` 时同时核对）；Caddy 的 `caddy_<ver>_checksums.txt`（SHA-512，必须覆盖两个归档）。GitHub API 的 `digest` 字段（`sha256:…`）若存在也必须匹配；算法/格式异常直接拒绝。上游若未来移除摘要文件或改格式会明确失败并要求评审，不会静默降级。
3. 单响应有大小上限；只对网络错误、HTTP 408/425/429/5xx 及 GitHub 限流（403 且限流标记）重试，最多 4 次（可配置），指数退避并尊重 `Retry-After`（受上限约束）；404/命名不符/摘要不符等不重试，错误文本带包、架构、文件名或 HTTP 状态，绝不带 token。
4. 先写入与输出目录同卷的私有 staging 目录；两个包、四个归档全部通过后才检查目标文件名冲突（同内容可复用，不同内容拒绝覆盖），再移动版本化归档并**原子写入**计划与证据报告。任何失败都会删除 staging、本次已移动文件及本次写出的计划/报告，不留下半套清单，也不动已有无关文件。下载内容从不执行。
5. 采集只接受官方 TLS 与 GitHub 受控域重定向（`github.com`、`*.githubusercontent.com` 等），不访问旧仓库、旧镜像或第三方地址。

## 4. 流水线、清单与验证

- `.github/workflows/registry.yml` 仍只在 `main` 触发。`publish` 作业在面板/安装器计划之后新增采集步骤（使用 GitHub 自动提供、短暂的 `GITHUB_TOKEN`，不新增仓库 Secrets）、合并计划步骤；随后进入原有唯一清单生成/签名/校验和/`verify_release` 步骤，再走原样强制的 GitHub Release 兜底与 Alwaysdata FTPS 上传/回读、独立 `verify-primary`。版本前缀改为 `0.4.0-m4.<GITHUB_RUN_NUMBER>`（面板与安装器同步，`install.sh` 声明与校验约定不变）。
- 统一 `deps-manifest.json` 的顺序为 `vpshub`（amd64、arm64、noarch `install.sh`）、`vpshub-installer`（amd64、arm64）、`xray`（amd64、arm64）、`caddy`（amd64、arm64）：**4 个包、9 个资产**；`finalize_manifest.py` 仍按磁盘实际字节计算 SHA-256 与大小；`SHA256SUMS` 精确覆盖 9 个资产 + 清单 + 签名共 11 条。Ed25519 签名、`make_checksums.py`、`publish_alwaysdata.py` 的强制上传/回读逻辑未改、未削弱。
- `verify_release.mjs` 先对清单原始字节验签，再校验全部包/资产；并明确检查：`xray`/`caddy` 必须存在，`repo` 必须为官方仓库，`policy` 必须为 `latest`，`upgrade` 分别为 `true`/`false`，`version` 必须是稳定上游版本标签，资产**恰好**是 `amd64`/`arm64`（不接受多余 `noarch` 或缺失架构），文件名必须等于 `xray-<version>-linux-<arch>.zip` / `caddy-<version>-linux-<arch>.tar.gz`；最后对清单中所有资产核对大小与 SHA-256（覆盖已签名的新旧包）。该验证器执行当前 M4 发布契约；历史 M1/M2/M3 报告与历史清单保持不变，M1–M3 的构建、签名、清单、发布与引导脚本路径继续由原测试覆盖。
- `.github/workflows/m2-checks.yml` 增加 `m4-base-packages` 触发分支；`verify` 作业自动运行新增 Python/Node 离线回归、完整 Go/前端/引导回归、race 与 80 MiB RSS 门禁。新增 `upstream-dry-run` 作业只在向 M4 审查分支 push 或手动审查触发时运行：用自动只读 `GITHUB_TOKEN` 现采 Xray/Caddy 官方最新正式版并输出版本、官方文件名、SHA-256 与摘要来源；不读取仓库 Secrets、不签名发布、不上传资产到任何软件源，仅上传元数据报告供评审。

## 5. 测试

- `scripts/tests/test_collect_upstream.py`（离线，假 fetch/固定夹具）：动态版本解析、精确资产选择与诱饵排除、缺架构/错命名/重复名/非官方 URL/预发布拒绝、`.dgst` SHA2-256/512 与 Caddy SHA-512 校验、API `digest` 校验、缺摘要/改格式拒绝、429/503/网络错误重试与 `Retry-After`、重试耗尽与 404 不重试、第二包失败后清理 staging/不生成半套计划、已有文件冲突保护、计划合并规则。
- `scripts/tests/test_m4_pipeline.py`（离线，跨语言调用真实 CLI）：用假上游采集 + 面板/安装器测试夹具生成 **4 包 9 资产**清单，核对真实字节哈希/大小与 11 条 `SHA256SUMS`；用临时生成的 Ed25519 密钥运行 `sign_manifest.mjs`、`verify_manifest.mjs`、`make_checksums.py`、`verify_release.mjs`，验证通过，并拒绝 Xray 同长度字节翻转、Caddy 追加字节、清单原始字节篡改；离线加载 Alwaysdata 发布器的完整库存校验（不联网、不用真实凭据）。
- `scripts/tests/test_release.mjs` 扩展为四包夹具，逐项覆盖 Xray/Caddy 的版本、仓库、策略、升级标志、架构集合、资产命名、两个架构的哈希/大小篡改拒绝，以及回环 HTTP 多包下载验签。
- 测试只访问临时目录、回环地址与假上游响应；只生成临时测试密钥。真实上游 dry-run 的版本/资产/SHA-256 与 CI 结果记录在 [M4 审查交付报告](../M4_REVIEW_REPORT.md)。

## 6. 归档格式记录与下阶段（本轮不做）

- 实测官方 Xray `v26.11.9` zip 根成员为 `geosite.dat`、`README.md`、`LICENSE`、`xray`、`geoip.dat`；未来安装器需安全解包固定成员（拒绝路径穿越/符号链接）、校验 ELF 架构、落位 `xray` 二进制与数据/许可证文件，再生成配置和 systemd 单元。
- 实测官方 Caddy `v2.11.9` tar.gz 根成员为 `LICENSE`、`README.md`、`caddy`；下阶段同样需安全解包并保留许可证。M4 不解包、不落位、不生成任何单元或配置。
- 上游摘要校验：Caddy 的 `.sig`/`.pem`（cosign 签名）本轮未验证，使用官方 HTTPS release 的 `checksums.txt`（SHA-512）、API `digest`（若存在）以及本项目受签 Ed25519 清单建立信任；如未来需要上游签名验证，作为后续增强项评审。
- 已知限制：未验证 GitHub 之外的镜像（按需求只用官方 release）；未登录的 GitHub API 在共享 IP 可能限流，CI 使用自动只读 token，本地复现可用自己的 `GITHUB_TOKEN` 环境变量，失败时不会写死旧版本伪装成功。

## 7. 上线验收结果

- 2026-12-17 项目负责人评审通过审查分支 `m4-base-packages`；以保留历史的非快进合并提交 `e77b9fbbb8ab0ac509febfa7f02398714b0e1f18` 合并到 `main` 并推送。发布运行 [50017336238](https://github.com/meijia115/2027vpshub/actions/runs/50017336238)（`run_number=5`，completed/success，4m35s）的 `preflight`、`verify`（含 Go race、Python 53 项、Node 31 项）、`Static Linux binary (amd64)`、`Static Linux binary (arm64)`（含 80 MiB RSS 门禁）、`publish`、`verify-primary` 六个作业全部 success。
- 正式发布版本 **`0.4.0-m4.5`**；实际采集到 Xray-core **`v26.11.9`**、Caddy **`v2.11.9`**（发布时最新，以主源签名清单为准），四个架构归档均带版本化文件名并列入同一清单。
- 上线后从 `https://guitu.alwaysdata.net/` 独立下载清单、签名、`SHA256SUMS` 与全部 9 个资产共 12 个文件：仓库固定公钥 Ed25519 验签通过；9 资产 SHA-256 与大小、11 条 `SHA256SUMS` 精确无缺失无多余、Xray `upgrade: true`/Caddy `upgrade: false` 与 repo/policy/version/文件名、`install.sh` 的版本及 12 项内嵌面板/安装器值全部与签名清单一致；M3 引导脚本的声明兼容性通过（详见 [M4 上线验收报告](../M4_REVIEW_REPORT.md)）。
- 本次发布未修改签名密钥、Alwaysdata 强制上传/回读步骤或 80 MiB 门禁；未安装/启动 Xray/Caddy，未进入下一里程碑；剩余限制见验收报告。
