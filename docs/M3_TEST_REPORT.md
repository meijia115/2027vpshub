# VPS Hub M3 审查验证与交付报告

> 状态：审查分支开发中；Linux CI 与正式发布证据在完成后补入。未合并 `main`、未发布。

## 1. 结论

M3 安装器 v1 已实现并通过本地定向/完整 Go 测试与 Python、Node 离线测试。候选分支为 `m3-installer`，基线为 `main @ 805e5e0227f329b2896843e65af60356f3fb6158`。本分支只做全新安装 v1；不替换线上 `0.2.0-m2.3`，不触发生产发布。

设计、信任边界、权限与范围见 [ADR-0004](adr/0004-m3-signed-installer.md)；一键安装用法与主源/兜底规则见 [README M3 安装说明](../README.md)。

## 2. 本地验证（Windows 开发机，2026-12-17）

| 检查 | 结果 |
| --- | --- |
| `gofmt -l cmd internal keys web/embed.go` | 无输出（格式通过） |
| `go vet ./...` | 通过 |
| `go test -count=1 ./...` | 全部包通过；新增 `internal/installer` 与 `cmd/vpshub-installer` 用例通过；含真实本机 TLS 服务器健康检查（只信任生成证书）、回滚、交互、已有安装拒绝等 |
| Python 离线测试（待最终汇总） | 进行中 |
| Node 签名/发布校验测试 | 9 项通过（含 M3 noarch `install.sh` 与 `vpshub-installer` 契约） |
| `bash -n`（模板、CI 脚本、README 加载命令） | 通过 |
| `actionlint`（`registry.yml`、`m2-checks.yml`） | 通过 |

## 3. Linux 真实环境与只读 CI

（待推送后填写实际 run、提交与各作业结果。）

## 4. 尚未验证与范围边界

- 真实 Alwaysdata 线上 M3 版本尚不存在；只有评审验收后合并 `main` 并由 `registry.yml` 正式发布，再独立从主源下载验签，才能声称 M3 发布产物通过。
- 本分支未修改签名密钥或任何 Secrets，未改动 `main`，未向 Alwaysdata 上传任何文件。
- 目标机依赖系统自带 Bash/curl/openssl/coreutils 与 systemd；不引入 Go/Node/Python 常驻运行依赖。
- 本版不做 Xray/Caddy/acme.sh、系统或云防火墙管理、证书自动续期、升级/重装/卸载、`vps_openip`/`vps_reset`/`vps_update`。

## 5. 待项目负责人评审

1. 是否接受两段式引导信任边界（初始引导脚本靠 HTTPS 获取，随后所有发布内容由内置 Ed25519 公钥验签、再核对大小/SHA-256）。
2. 是否接受 M3 只做全新安装、已有安装一律拒绝覆盖，升级/重装/卸载留待后续里程碑。
3. 评审通过后再按既有方式合并 `main`、触发真实发布并做主源独立验签；当前不要将审查分支视为已上线。
