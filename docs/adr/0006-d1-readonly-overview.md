# ADR 0006：登录后界面外壳与首页只读概览

- 状态：已实现，待项目负责人评审；未合并、未发布
- 分支：`d1-dashboard-readonly`，基线 `54d3486c132406853a9062e9835d53cbda437b8f`
- 范围：`web/src/**`、`internal/app/**` 的新只读路由与测试、新包 `internal/sysinfo/**`、D1 文档
- 明确未改：`cmd/**`、`internal/installer/**`、`scripts/**`、`.github/workflows/**`、`go.mod`、`go.sum`、安装模板、密钥或发布产物

## 背景

原有登录后页面只展示最小安全概览。本轮在不影响并行 M5 工作、不改变 M2 会话/2FA/CSRF 语义、不削弱 systemd 沙箱的前提下，补齐面向非技术用户的中文主导航外壳和首页真实只读监控。

约束是低配 VPS、Go 单二进制、无新依赖、无外部字体/CDN/遥测。已安装的 `vpshub.service` 使用 `ProcSubset=pid`、`ProtectSystem=strict`、`ProtectKernelTunables=true`、`ProtectControlGroups=true`、`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`；`/proc/stat`、`/proc/meminfo`、`/proc/net/dev` 不能假定可读。

## 决定

### 1. 界面外壳

- 登录后使用左侧导航主布局，八个一级入口按 v2.0 §4.0 顺序固定为：首页、软件商城、网站与证书、代理与分流、网盘与下载、自动保活、备份与还原、系统设置。
- 当前只有“首页”和“系统设置 › 登录安全”可用。其余六个入口是原生 `disabled` 按钮，显示“后续开放”徽标，不是链接，也没有空白占位页；系统设置内的账号与入口、防火墙、邮件通知同样只显示禁用的“后续开放”标签。
- 不引入 `vue-router` 或图标包：登录后的两个视图由组件内状态切换，图标使用内联 SVG；Element Plus 继续按需导入组件及对应样式。全部用户文案放在 `web/src/locales/zh-CN.ts`（数字/单位格式化在 `format.ts`）。
- 首页每 5 秒自动刷新，只有首页挂载且标签页可见时才有定时器；切到系统设置即卸载首页视图，后台标签页暂停，返回后立即取新数据。自动轮询不重置空闲计时；手动刷新、切换导航等用户操作沿用现有活动计时语义。
- 原始“当前安全状态”、修改密码、TOTP 绑定/恢复码/关闭 2FA、退出登录均保留在“系统设置 › 登录安全”或顶栏。

### 2. 只读概览 API

- 新路由：`GET /<entry>/api/overview`，响应 `application/json; charset=utf-8` 且 `Cache-Control: no-store`。
- 走现有 `serveAPI`：公开白名单不增加；先验证服务端会话，再匹配路由。未登录返回 401；已登录后非 GET 仍先经 M2 的 CSRF/同源校验（缺令牌为 403），方法检查再返回 405 + `Allow: GET`。不改变任何既有登录、2FA、CSRF 或 Cookie 语义。
- 只返回固定 DTO：生成时间、刷新间隔、CPU、内存/Swap、磁盘列表、网络、系统架构/运行时间、公网 IP 占位。不返回入口路径、主机名、进程、网卡名、挂载之外的路径或内部错误。
- 采集错误复用 `writeServiceError`，客户端只得到通用中文“服务暂时不可用，请稍后重试”；内部细节只在服务端日志中。字段级不可用用 `state: "unavailable"` 降级，不使整页报错。
- 前端契约在 `web/src/types.ts`：可选数值为 `null`，状态为 `ok | warning | danger | sampling | unavailable`；Swap 另有 `missing`，公网 IP 预留 `disabled | ok | unavailable`。

### 3. 低资源采集与阈值

`internal/sysinfo.Collector` 在进程内按请求采样，带互斥锁与 1 秒小缓存；只保留最新 CPU/网络基线，不保留历史、不起后台 goroutine、不常驻轮询。缓存返回独立副本，避免调用方共享可变指针或切片。

| 指标 | 数据来源与计算 | 备注 |
| --- | --- | --- |
| CPU 使用率 | 优先 `/proc/stat` 聚合计数；不可读时回退 `/sys/fs/cgroup/cpu.stat` 的 `usage_usec` 差值 ÷ 经过时间 ÷ 逻辑核心数 | cgroup 回退只在 `/proc/self/cgroup` 显示非根主机路径时启用；否则视为私有 cgroup 命名空间，诚实显示不可用，避免把服务自身用量误报成整机 |
| 逻辑核心、负载、运行时间、架构 | `runtime.NumCPU()`、`sysinfo(2)`、`runtime.GOARCH` | 均为只读，不读取主机名 |
| 内存与 Swap | 优先 `/proc/meminfo`；否则 `sysinfo(2)` 总内存加上主机可见 cgroup v2 的 `memory.current - inactive_file` 估算工作集；最后回退 `总内存 - 空闲 - 缓冲` | Swap 来自 meminfo 或 `sysinfo(2)`；总量 0 为 `missing`，读取失败为 `unavailable` |
| 磁盘 | 对 `/` 调用 `statfs(2)`，总量 = `Blocks × Bsize`，可用 = `Bavail × Bsize`，已用 = 总量 - 可用 | API 是 `disks` 列表，当前只有根分区；以后追加站点/备份盘不破坏页面形状 |
| 网络上下行 | `/sys/class/net/<接口>/statistics/{rx,tx}_bytes` 两次采样差值 ÷ 经过秒数 | 只考虑 `type=1` 且 `operstate` 为 `up/unknown` 的以太网接口；有物理接口（存在 `device`）时只汇总物理口，避免 bridge/veth 重复计数；无物理口时选最忙的一个虚拟口 |
| 当前公网 IP | 不探测；API 返回 `{"state":"disabled","address":null}` | 本轮不发任何第三方请求；保留 DTO 字段和状态，以后若接入只应使用用户明确选择、可关闭、带超时缓存的探测源 |

阈值统一由 Go 端计算，前端只负责展示和颜色：

- CPU `>= 90%` 为 `warning`；内存使用率严格 `> 85%` 为 `high_usage`；内存高或 Swap 缺失/不可用会使内存卡片整体为 `warning`，文案都包含“可在后续版本配置 Swap”。
- 磁盘剩余严格 `< 10%` 为 `danger`，`< 20%` 为 `warning`；恰好 85% 内存、10% 剩余等边界按上述严格性处理。
- 百分比、单位换算和有限性检查防止 0 总量、负数、`NaN/Inf`；比例阈值用 `math/bits` 做溢出安全比较；计数器重置/回绕、接口集合变化、来源切换、间隔为 0 或基线超过 30 秒时丢弃该次差值，返回 `sampling` 并以当前值重建基线。CPU 计数总时间增量为 0 也视为采样中。

### 4. 现有沙箱下的行为与权限

- `ProcSubset=pid` 会隐藏 `/proc/stat`、`/proc/meminfo` 等全局 proc 文件；实现不依赖它们，隐藏时按设计回退，不会报错成片。
- `sysinfo(2)`、`statfs(2)` 属于现有 `@system-service` 允许的只读系统调用；`/sys` 在 `ProtectKernelTunables=true`/`ProtectControlGroups=true` 下是只读可读，因此 `/sys/class/net` 与主机可见的 cgroup v2 根统计仍可用。
- 当前单元是 `ProtectControlGroups=true`（不是 `strict/private`），按照 systemd 语义不会创建私有 cgroup 命名空间，服务看到的主机根 `cpu.stat`/`memory.current`/`memory.stat` 为只读。统一 cgroup v2 是 Debian 12+、Ubuntu 24.04+ 默认；若这些文件不存在、控制器未启用或读取失败，字段独立降级。
- **本轮不要求修改安装单元，也不请求任何新权限。** 若后续 M5 将单元加强为 `ProtectControlGroups=strict/private` 或迁移到非统一 cgroup，代码的根路径守卫会自动停用 cgroup 回退；届时应先决定接受降级，还是让 M5 评估保持 `ProtectControlGroups=true` 的只读主机视图，而不是放开 `/proc`、添加 Capability 或写权限。
- 沙箱内预期可用：CPU 使用率（cgroup v2 回退）、核心/负载/运行时间/架构、内存/Swap（cgroup 工作集）、根分区、网络速率；公网 IP 按隐私决定不探测。实际 Linux 已安装单元的实机数值未在本机测得（开发机为 Windows，见报告“未完成/限制”）；测试以注入数据源与 Linux 交叉编译覆盖。

## 被否决的方案

- 通过读取或放宽 `/proc`、关闭 `ProcSubset` 来做仪表盘：削弱安全边界，明确拒绝。
- 通过 netlink 取网口计数：单元 `RestrictAddressFamilies` 不含 `AF_NETLINK`，改用只读 sysfs。
- 默认调用 ipify 等第三方面：增加隐私暴露和超时/可用性风险，收益小；本轮关闭并保留契约。
- 用后台常驻轮询维护历史/可视图表：违背低资源目标；只用请求驱动的 1 秒缓存和单份短期基线。
- 为四个卡片引入图表库/图标库/路由库：增加包体和维护面，无必要。

## 后果

- 新前端代码约 +26 KiB JS、+16 KiB CSS（未压缩，见报告），Linux 双架构静态二进制约 +96～128 KiB；无新增依赖、无 CGO、无额外常驻进程。
- 新 API 的失败域与既有认证解耦：单指标不可用仍返回 200 快照；只有整个采样器报错才走通用 500，前端保留上次成功数据并提示。
- 后续工作：项目负责人先审 M5，再让本分支 rebase 到最新 `main`，重新构建嵌入前端并跑检查；公网 IP、更多磁盘、BBR/Swap 一键操作、流量保护等留给后续阶段。
