# D1 交付报告：登录后界面外壳与首页只读仪表盘

> **视觉已被取代（2026-12-17 19:15，D1-02）**：老板反馈首版米白/松绿、大标题、长解释不符合要求，已按新任务书重做为 GitHub 风格深色简洁界面。本文仅保留首版功能、安全与历史证据；新版视觉、截图与测试见 [D1_UI_REVISION_REPORT.md](D1_UI_REVISION_REPORT.md) 和 `docs/d1-screenshots/d1-02-dark/`。首版浅色截图 `docs/d1-screenshots/*.png` 仅作旧版历史，不再作为验收目标。

**结论：代码与本地验收完成，待评审；只开 Draft PR，不合并、不发布。**

## 1. 交付边界

- 分支：`d1-dashboard-readonly`；基线：`origin/main` = `54d3486c132406853a9062e9835d53cbda437b8f`。在独立工作树 `2027vpshub-d1` 开发，未触碰 M5 工作树的未提交改动。
- 改动目录：`web/src/**`（主布局、首页、登录安全页、格式化与文案）、`internal/app/**`（只读概览 API 与测试，未改入口程序）、新包 `internal/sysinfo/**`（只读采集与测试）、`docs/adr/0006-d1-readonly-overview.md`、本报告与截图。
- 未改：`cmd/**`、`internal/installer/**`、`scripts/**`、`.github/workflows/**`、`README.md`、`keys/**`、`internal/registry/**`、`go.mod`、`go.sum`、安装模板；无新 Go/前端依赖，无生产密钥或发布产物提交。

## 2. 首页实际可用的数据与来源

登录后进入默认首页，显示四张只读卡片：

| 卡片 | 首页内容 | 真实来源 |
| --- | --- | --- |
| CPU | 使用率、逻辑核心数、1/5/15 分钟负载、已运行时间、架构 | `runtime.NumCPU()`、`sysinfo(2)`；使用率优先 `/proc/stat`，受限时回退主机可见 cgroup v2 `cpu.stat` |
| 内存 | 已用/总量/百分比/仍可使用、Swap 状态、黄色提示 | `/proc/meminfo` 优先；否则 `sysinfo(2)` + cgroup v2 `memory.current - inactive_file` 工作集；Swap 来自 meminfo/sysinfo |
| 硬盘 | 根分区已用/总量/可用/百分比；容量偏紧/不足黄色或红色提示 | `statfs(2)` 读取 `/`；API 为 `disks` 列表，留好后续追加磁盘的布局 |
| 网络 | 下载/上传速度（含单位）、采样时间；公网 IP 占位 | `/sys/class/net` 只读计数两次采样的字节差 ÷ 时间；公网 IP 本轮不探测，显示“未知（暂不探测）” |

阈值/降级：CPU≥90% 黄色；内存严格 >85% 或 Swap 缺失/不可用黄色，提示均含“可在后续版本配置 Swap”；磁盘剩余 <20% 提示偏紧、<10% 标红。首次进入、计数器回绕/重置、接口变化或基线超过 30 秒时，CPU/网络显示“正在采样…”，以当前值重建基线；字段级失败显示“暂不可用”。公网 IP 不发任何第三方请求。

界面：保留原有“当前安全状态”、修改密码、TOTP 绑定/恢复码/关闭 2FA、退出登录，归入“系统设置 › 登录安全”；其余六个一级入口和系统设置的其他分类为 `disabled`，明确标“后续开放”，没有空白页或可点击死链。无外部字体、CDN、统计或遥测。

## 3. 当前沙箱下启用与需要权限调整的项

- 现有单元（仅查看，未改）：`ProcSubset=pid`、`ProtectSystem=strict`、`ProtectKernelTunables=true`、`ProtectControlGroups=true`、`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`。
- 预期在现有单元不改权限即可取得：CPU 使用率（cgroup v2 回退）、核心/负载/运行时间/架构、内存/Swap、根分区、网络速率。实现不读取被隐藏的 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev`；只用 `sysinfo(2)`、`statfs(2)`、只读 `/sys` 与主机可见的 cgroup v2 根统计。
- 安全保护：cgroup 回退前先检查 `/proc/self/cgroup` 为非根主机路径；若未来单元使用私有 cgroup 命名空间，不会把“面板服务自身”的用量误报成整机。当前 `ProtectControlGroups=true` 按 systemd 语义保持主机 cgroup 视图只读，不需要也不建议为 D1 放开 `/proc`、Capability 或写权限。若未来改成 `strict/private`，可先接受字段降级，或由 M5 评估保持 `ProtectControlGroups=true` 的当前只读设置。
- 实测限制：开发机是 Windows，本机真实服务上 CPU/内存/磁盘/网络均按设计降级为“暂不可用”（首页截图即此状态，非 Linux 数据）。**尚未在已安装的 Linux 单元中实测首页数值**；Linux 侧现有证据为注入数据源的 Go 单测、Linux amd64/arm64 测试编译/交叉编译、Draft PR 的 Linux 测试与 RSS 门禁。建议 M5/负责人在 Linux 安装后登录首页或带管理员 Cookie 请求 `/<entry>/api/overview` 做一次实机确认。公网 IP 本轮按隐私决定关闭。

## 4. 验证与结果

| 检查 | 结果 |
| --- | --- |
| `vue-tsc --noEmit` / `vite build` | **通过**；按需导入 Element Plus，无新增前端包 |
| `gofmt -l cmd internal keys web/embed.go` | 空（全部已格式化） |
| `go vet ./...` | **通过** |
| `go test -count=1 ./...` | **全部通过**；`internal/app` 覆盖率 85.1%，`internal/sysinfo` 92.6% |
| 新采集层重点单测 | 通过：解析/百分比/0 总量/超大值饱和/比例溢出安全、CPU/内存/磁盘阈值精确边界、无 Swap 与未知 Swap、两次网络采样、计数器回绕/重置、来源/接口切换、采集失败逐字段降级、缓存合并/不缓存错误/调用方篡改隔离、并发安全 |
| 新 API 重点测试 | 通过：未认证 GET/POST 等全部 401 且不调用采集器；已登录缺 CSRF 仍 403；带合法 CSRF 的非 GET 为 405 + `Allow: GET`；错误/未知路径 404；200/401/403/405/500 均有 `Cache-Control: no-store`；采集器报错只返回通用中文错误；不泄露入口/令牌/内部路径；退出后旧会话不可再读 |
| 真实 Edge CDP 浏览器流程 | **62 项全部通过**；走真实后端、真实 Cookie、真实嵌入生产前端；覆盖登录错误提示→密码登录→首页真实降级状态→轮询 5 秒/手动刷新一次→系统设置→2FA 错误码不启用/正确码启用/10 个恢复码→退出后只读 API 401→恢复码登录→新动态码登录→390/320 宽无横向溢出且“后续开放”标记仍显示→手机登录安全→最终退出；0 个未捕获 JS 错误、0 个 HTTP 5xx |
| 有数据/黄色预警布局 | 另用浏览器仅拦截 `/api/overview` 注入排版样例，核对数值、单位、>85% 内存 + 无 Swap、磁盘偏紧、桌面与手机布局；**仅视觉校验，不是实测数据，样例截图不入库** |
| 本地内存 | Windows 验收服务工作集 58.2 MiB（私有提交内存 92.5 MiB，仅参考）；Linux RSS≤80 MiB 门禁由 Draft PR CI 执行 |
| 竞态检测 | 本机无 C 编译器；由 Draft PR 的只读 CI 运行 `go test -race ./...` |

前端未压缩构建体积：JS 172,772 → **198,406 B**（约 +25.6 KiB；gzip 69.76 KiB），CSS 58,984 → **75,054 B**（约 +16.1 KiB；gzip 12.65 KiB）。嵌入后端后的 Linux 静态二进制（`CGO_ENABLED=0`，`-trimpath -buildvcs=false -ldflags="-s -w"`）：

| 产物 | 基线 54d3486 | D1 | 增量 |
| --- | ---: | ---: | ---: |
| Linux amd64 | 12,648,608 B（12.06 MiB） | **12,746,912 B（12.16 MiB）** | +98,304 B |
| Linux arm64 | 11,862,176 B（11.31 MiB） | **11,993,248 B（11.44 MiB）** | +131,072 B |

### 真实浏览器截图（Windows 本地服务，指标诚实降级）

![Windows 本地真实服务首页（桌面）](d1-screenshots/home-desktop-windows.png)

桌面首页：六个后续开放入口不可点击；Windows 非 Linux 环境下资源指标显示“暂不可用”，不伪造数据。

![Windows 本地真实服务首页（手机）](d1-screenshots/home-mobile-windows.png)

手机首页（390 宽，无横向溢出）。

![登录安全页（开启 2FA 后）](d1-screenshots/security-desktop.png)

登录安全页（桌面，测试环境开启 2FA 后；未展示二维码/密钥/恢复码）。

![登录安全页（手机）](d1-screenshots/security-mobile.png)

登录安全页（手机，390 宽；保留现有修改密码与 2FA 操作）。

## 5. 与 M5 集成/合并注意

1. 先由负责人评审并合并 M5；不要让 M5 直接基于本分支开发。D1 与 M5 都从 `54d3486` 分出，D1 未改安装器/单元/发布工作流。
2. M5 合并后，将 `d1-dashboard-readonly` rebase 到最新 `main`；预计无代码冲突（本分支外壳/API/采集包与安装器路径分离）。若 `internal/app/handler.go` 被 M5 改动，保留 `NewHandler` 对外签名不变（本分支只在内部增加私有数据源参数）。
3. rebase 后重新执行前端构建，让新 `web/dist` 嵌入 Go，再跑 `go test ./...`、`go vet ./...`、Linux 交叉编译与现有只读 CI；不要用旧 `web/dist` 打最终二进制。
4. 实机单元若未来强化 `ProtectControlGroups=strict/private`，首页 CPU/内存 cgroup 回退会被自动停用并显示不可用；先决定是否接受，再评估保留当前 `ProtectControlGroups=true` 只读主机视图，而不是放松 `/proc` 或添加权限。公网 IP、额外磁盘与写操作（Swap/BBR/流量保护）属于后续范围。
