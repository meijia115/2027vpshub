package installer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	xrayServiceName = "xray"
	xrayUnitName    = "xray.service"
	xrayUnitPath    = unitDir + "/" + xrayUnitName
	xrayPackageDir  = programDir + "/xray"
	xrayBinaryPath  = xrayPackageDir + "/xray"
	xrayConfigDir   = etcDir + "/xray"
	xrayConfigPath  = xrayConfigDir + "/placeholder.json"

	caddyServiceName = "caddy"
	caddyUnitName    = "caddy.service"
	caddyUnitPath    = unitDir + "/" + caddyUnitName
	caddyPackageDir  = programDir + "/caddy"
	caddyBinaryPath  = caddyPackageDir + "/caddy"
	caddyConfigDir   = etcDir + "/caddy"
	caddyConfigPath  = caddyConfigDir + "/placeholder.json"
)

// xrayPlaceholderConfig deliberately contains no proxy node. The "tunnel"
// inbound (the protocol officially documented as the former dokodemo-door) is
// only a fixed TCP socket at the public placeholder port. Its sole outbound is
// blackhole, so every accepted connection is discarded and nothing is dialed.
// It has no UUID, REALITY/X25519 key, ShortID, SNI/serverNames, flow, client
// credential, routing rule, DNS, API or usable proxy inbound.
const xrayPlaceholderConfig = `{
  "log": {
    "loglevel": "none"
  },
  "inbounds": [
    {
      "tag": "reserved-tcp-443",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "tunnel",
      "settings": {
        "allowedNetwork": "tcp",
        "rewriteAddress": "127.0.0.1",
        "rewritePort": 1,
        "followRedirect": false
      }
    }
  ],
  "outbounds": [
    {
      "tag": "discard",
      "protocol": "blackhole",
      "settings": {}
    }
  ]
}
`

// caddyPlaceholderConfig is native JSON for official Caddy v2.11.x. The empty
// route list has no site or host matcher. automatic_https.disable=true is the
// exact JSON emitted by official `caddy adapt` for `auto_https off`; there is
// no TLS app, certificate loader, reverse proxy, ACME or website defined.
// It listens only on IPv4 loopback and returns a plain HTTP 200 empty body.
const caddyPlaceholderConfig = `{
  "admin": {
    "disabled": true
  },
  "logging": {
    "logs": {
      "default": {
        "level": "ERROR"
      }
    }
  },
  "apps": {
    "http": {
      "servers": {
        "reserved-loopback-8443": {
          "listen": ["127.0.0.1:8443"],
          "automatic_https": {
            "disable": true
          },
          "routes": []
        }
      }
    }
  }
}
`

type runtimeState struct {
	userCreated       bool
	packageDirCreated bool
	installedFiles    []string
	configDirCreated  bool
	configInstalled   bool
	unitInstalled     bool
	unitEnabled       bool
	serviceStarted    bool
}

type stagedRuntime struct {
	root  string
	xray  map[string]stagedFile
	caddy map[string]stagedFile
}

type runtimeLayout struct {
	serviceName string
	packageDir  string
	configDir   string
	configPath  string
	unitName    string
	unitPath    string
	config      string
	binaryName  string
}

func runtimeLayoutFor(kind archiveKind) runtimeLayout {
	if kind == archiveCaddy {
		return runtimeLayout{
			serviceName: caddyServiceName, packageDir: caddyPackageDir, configDir: caddyConfigDir,
			configPath: caddyConfigPath, unitName: caddyUnitName, unitPath: caddyUnitPath,
			config: caddyPlaceholderConfig, binaryName: "caddy",
		}
	}
	return runtimeLayout{
		serviceName: xrayServiceName, packageDir: xrayPackageDir, configDir: xrayConfigDir,
		configPath: xrayConfigPath, unitName: xrayUnitName, unitPath: xrayUnitPath,
		config: xrayPlaceholderConfig, binaryName: "xray",
	}
}

func runtimeFileOrder(kind archiveKind) []string {
	if kind == archiveCaddy {
		return []string{"caddy", "LICENSE"}
	}
	return []string{"xray", "geoip.dat", "geosite.dat", "LICENSE"}
}

// stageRuntimeArchives makes private copies, verifies both against installer
// inputs, safely extracts only official members, and checks the official
// binaries' reported versions before any runtime final path is populated.
func (i *Installer) stageRuntimeArchives(ctx context.Context) (*stagedRuntime, error) {
	arch := i.ops.GOARCH()
	xraySpec, err := newArchiveSpec(archiveXray, i.opts.XrayArchivePath, i.opts.XrayFilename, i.opts.XrayVersion, i.opts.XraySHA256, arch, i.opts.XraySize)
	if err != nil {
		return nil, err
	}
	caddySpec, err := newArchiveSpec(archiveCaddy, i.opts.CaddyArchivePath, i.opts.CaddyFilename, i.opts.CaddyVersion, i.opts.CaddySHA256, arch, i.opts.CaddySize)
	if err != nil {
		return nil, err
	}
	root, err := os.MkdirTemp(i.hostPath(programDir), ".runtime-stage-*")
	if err != nil {
		return nil, fmt.Errorf("无法创建 Xray/Caddy 私有暂存目录：%v", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.RemoveAll(root)
		return nil, fmt.Errorf("无法保护 Xray/Caddy 私有暂存目录：%v", err)
	}
	cleanup := func() { _ = os.RemoveAll(root) }
	xrayCopy := filepath.Join(root, "xray.archive")
	if err := stageArchiveCopy(xraySpec, xrayCopy); err != nil {
		cleanup()
		return nil, err
	}
	xrayFiles, err := extractRuntimeArchive(archiveXray, xrayCopy, filepath.Join(root, "xray-files"))
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := i.verifyRuntimeBinaryVersion(ctx, archiveXray, xrayFiles["xray"].path, xraySpec.version); err != nil {
		cleanup()
		return nil, err
	}
	caddyCopy := filepath.Join(root, "caddy.archive")
	if err := stageArchiveCopy(caddySpec, caddyCopy); err != nil {
		cleanup()
		return nil, err
	}
	caddyFiles, err := extractRuntimeArchive(archiveCaddy, caddyCopy, filepath.Join(root, "caddy-files"))
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := i.verifyRuntimeBinaryVersion(ctx, archiveCaddy, caddyFiles["caddy"].path, caddySpec.version); err != nil {
		cleanup()
		return nil, err
	}
	return &stagedRuntime{root: root, xray: xrayFiles, caddy: caddyFiles}, nil
}

func normalizeUpstreamVersion(version string) string {
	return strings.TrimPrefix(strings.TrimSpace(version), "v")
}

func (i *Installer) verifyRuntimeBinaryVersion(ctx context.Context, kind archiveKind, binary, expected string) error {
	result, err := i.runner.Run(ctx, "", binary, "version")
	if err != nil {
		return fmt.Errorf("检查已解包的 %s 可执行文件版本失败：%s", kind.label(), commandDetail(result, err))
	}
	firstLine := strings.SplitN(strings.TrimSpace(result.Stdout), "\n", 2)[0]
	fields := strings.Fields(firstLine)
	actual := ""
	switch kind {
	case archiveXray:
		if len(fields) >= 2 && fields[0] == "Xray" {
			actual = fields[1]
		}
	case archiveCaddy:
		if len(fields) >= 1 {
			actual = fields[0]
		}
	}
	if actual == "" || normalizeUpstreamVersion(actual) != normalizeUpstreamVersion(expected) {
		if actual == "" {
			actual = "<无法识别>"
		}
		return fmt.Errorf("%s 二进制版本不一致：受签清单期望 %s，实际为 %q", kind.label(), expected, actual)
	}
	return nil
}

func (i *Installer) createRuntimeUser(ctx context.Context, name string, created *bool) (int, error) {
	result, err := i.runner.Run(ctx, "", "useradd",
		"--system", "--user-group", "--no-create-home",
		"--home-dir", "/nonexistent", "--shell", i.ops.NologinPath(), name)
	if err != nil {
		return 0, fmt.Errorf("创建专用无登录系统用户 %s 失败：%s", name, commandDetail(result, err))
	}
	*created = true
	_, _, exists, err := i.ops.LookupUser(name)
	if err != nil || !exists {
		return 0, fmt.Errorf("创建系统用户后无法确认 %s 的 UID/GID：%v", name, err)
	}
	groupGID, groupExists, err := i.ops.LookupGroup(name)
	if err != nil || !groupExists {
		return 0, fmt.Errorf("创建系统用户后无法确认 %s 的专用用户组：%v", name, err)
	}
	return groupGID, nil
}

func (i *Installer) installRuntimeFiles(kind archiveKind, staged map[string]stagedFile, groupGID int, state *runtimeState) error {
	layout := runtimeLayoutFor(kind)
	dir := i.hostPath(layout.packageDir)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("创建 %s 只读程序目录 %s 失败：%v", kind.label(), layout.packageDir, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		_ = os.Remove(dir)
		return fmt.Errorf("设置 %s 程序目录权限失败：%v", kind.label(), err)
	}
	state.packageDirCreated = true
	if err := i.ops.Chown(dir, 0, 0); err != nil {
		return fmt.Errorf("设置 %s 程序目录归属失败：%v", kind.label(), err)
	}
	for _, name := range runtimeFileOrder(kind) {
		file, ok := staged[name]
		if !ok {
			return fmt.Errorf("%s 解包结果缺少必需成员 %s", kind.label(), name)
		}
		mode := os.FileMode(0o644)
		if name == layout.binaryName {
			mode = 0o755
		}
		finalPath := filepath.Join(dir, name)
		if err := i.publishStagedRuntimeFile(file, finalPath, mode); err != nil {
			return fmt.Errorf("落位 %s 官方成员 %s 失败：%w", kind.label(), name, err)
		}
		state.installedFiles = append(state.installedFiles, finalPath)
		if err := i.ops.Chown(finalPath, 0, 0); err != nil {
			return fmt.Errorf("设置 %s 归属失败：%v", finalPath, err)
		}
	}
	return nil
}

func (i *Installer) publishStagedRuntimeFile(source stagedFile, finalPath string, mode os.FileMode) error {
	dir := filepath.Dir(finalPath)
	temp, err := os.CreateTemp(dir, ".vpshub-runtime-*")
	if err != nil {
		return fmt.Errorf("创建临时文件失败：%w", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	input, err := os.Open(source.path)
	if err != nil {
		_ = temp.Close()
		return fmt.Errorf("打开私有暂存成员失败：%w", err)
	}
	defer input.Close()
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(temp, hasher), io.LimitReader(input, source.size+1))
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		return errors.New("复制官方成员失败")
	}
	if written != source.size || hex.EncodeToString(hasher.Sum(nil)) != source.sha256 {
		return errors.New("落位后的官方成员校验和不一致")
	}
	if err := os.Chmod(tempName, mode); err != nil {
		return fmt.Errorf("设置权限失败：%w", err)
	}
	// Hard-link publication refuses to overwrite an unexpectedly existing file.
	if err := os.Link(tempName, finalPath); err != nil {
		return fmt.Errorf("发布文件失败（不会覆盖已有文件）：%w", err)
	}
	return nil
}

func (i *Installer) installRuntimeConfig(kind archiveKind, groupGID int, state *runtimeState) error {
	layout := runtimeLayoutFor(kind)
	dir := i.hostPath(layout.configDir)
	if err := os.Mkdir(dir, 0o750); err != nil {
		return fmt.Errorf("创建 %s 配置目录 %s 失败：%v", kind.label(), layout.configDir, err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		_ = os.Remove(dir)
		return fmt.Errorf("设置 %s 配置目录权限失败：%v", kind.label(), err)
	}
	state.configDirCreated = true
	if err := i.ops.Chown(dir, 0, groupGID); err != nil {
		return fmt.Errorf("设置 %s 配置目录属组失败：%v", kind.label(), err)
	}
	temp, err := os.CreateTemp(dir, ".placeholder-*")
	if err != nil {
		return fmt.Errorf("创建 %s 最小占位配置临时文件失败：%v", kind.label(), err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if _, err := io.WriteString(temp, layout.config); err != nil {
		_ = temp.Close()
		return fmt.Errorf("写入 %s 最小占位配置失败", kind.label())
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("同步 %s 最小占位配置失败", kind.label())
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("关闭 %s 最小占位配置临时文件失败", kind.label())
	}
	if err := os.Chmod(tempName, 0o640); err != nil {
		return fmt.Errorf("设置 %s 配置权限失败", kind.label())
	}
	final := i.hostPath(layout.configPath)
	if err := os.Link(tempName, final); err != nil {
		return fmt.Errorf("发布 %s 最小占位配置失败（不会覆盖已有文件）：%v", kind.label(), err)
	}
	state.configInstalled = true
	if err := i.ops.Chown(final, 0, groupGID); err != nil {
		return fmt.Errorf("设置 %s 配置属组失败：%v", kind.label(), err)
	}
	return nil
}

func (i *Installer) installManagedUnit(ctx context.Context, name, path, content string, installed, enabled *bool) error {
	dir := i.hostPath(unitDir)
	temp, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return fmt.Errorf("创建 systemd 单元临时文件失败：%v", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if _, err := io.WriteString(temp, content); err != nil {
		_ = temp.Close()
		return errors.New("写入 systemd 单元失败")
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return errors.New("同步 systemd 单元失败")
	}
	if err := temp.Close(); err != nil {
		return errors.New("关闭 systemd 单元临时文件失败")
	}
	if err := os.Chmod(tempName, 0o644); err != nil {
		return errors.New("设置 systemd 单元权限失败")
	}
	// Hard-link publication refuses to replace a unit that appeared concurrently.
	if err := os.Link(tempName, i.hostPath(path)); err != nil {
		return fmt.Errorf("发布 systemd 单元失败（不会覆盖已有文件）：%v", err)
	}
	*installed = true
	if result, err := i.runner.Run(ctx, "", "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemd 重新加载失败：%s", commandDetail(result, err))
	}
	if result, err := i.runner.Run(ctx, "", "systemctl", "enable", name); err != nil {
		return fmt.Errorf("设置 %s 开机自启失败：%s", name, commandDetail(result, err))
	}
	*enabled = true
	return nil
}

func (i *Installer) installRuntimePackage(ctx context.Context, kind archiveKind, staged map[string]stagedFile, groupGID int, state *runtimeState) error {
	layout := runtimeLayoutFor(kind)
	if err := i.installRuntimeFiles(kind, staged, groupGID, state); err != nil {
		return err
	}
	if err := i.installRuntimeConfig(kind, groupGID, state); err != nil {
		return err
	}
	return i.installManagedUnit(ctx, layout.unitName, layout.unitPath, runtimeUnitContent(kind), &state.unitInstalled, &state.unitEnabled)
}

func (i *Installer) startAndVerifyRuntime(ctx context.Context, kind archiveKind, state *runtimeState) error {
	layout := runtimeLayoutFor(kind)
	if result, err := i.runner.Run(ctx, "", "systemctl", "start", layout.unitName); err != nil {
		return fmt.Errorf("启动 %s 服务失败：%s", kind.label(), commandDetail(result, err))
	}
	state.serviceStarted = true
	startTime, err := i.ops.Now()
	if err != nil {
		return fmt.Errorf("无法取得当前时间以验收 %s 服务", kind.label())
	}
	deadline := startTime + healthTimeoutSeconds
	var lastErr error
	for attempt := 1; attempt <= 60; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("等待 %s 服务端口验收时安装被取消", kind.label())
		}
		if result, activeErr := i.runner.Run(ctx, "", "systemctl", "is-active", "--quiet", layout.unitName); activeErr != nil {
			lastErr = fmt.Errorf("systemd 报告未处于 active：%s", strings.TrimSpace(result.Stderr))
		} else if result, enabledErr := i.runner.Run(ctx, "", "systemctl", "is-enabled", "--quiet", layout.unitName); enabledErr != nil {
			lastErr = fmt.Errorf("systemd 报告未处于 enabled：%s", strings.TrimSpace(result.Stderr))
		} else if listeners, listenerErr := i.ops.ServiceListeners(ctx, layout.unitName); listenerErr != nil {
			lastErr = listenerErr
		} else if err := verifyRuntimeListeners(kind, listeners); err != nil {
			lastErr = err
		} else {
			return nil
		}
		now, nowErr := i.ops.Now()
		if nowErr != nil || now >= deadline {
			break
		}
		if err := i.ops.Sleep(ctx, healthPollSeconds); err != nil {
			return fmt.Errorf("等待 %s 服务端口验收时安装被取消", kind.label())
		}
	}
	if lastErr == nil {
		lastErr = errors.New("服务未就绪")
	}
	return fmt.Errorf("%s 服务未能在 30 秒内 active/enabled 并确认实际监听，已停止安装并回滚（%v）", kind.label(), lastErr)
}

func listenerString(listeners []SocketListener) string {
	if len(listeners) == 0 {
		return "无监听"
	}
	parts := make([]string, 0, len(listeners))
	for _, listener := range listeners {
		parts = append(parts, fmt.Sprintf("%s %s:%d", listener.Network, listener.Address, listener.Port))
	}
	return strings.Join(parts, "、")
}

func isWildcardAddress(address string) bool {
	return address == "0.0.0.0" || address == "::"
}

func verifyPanelListeners(listeners []SocketListener, port int) error {
	if len(listeners) == 0 {
		return errors.New("面板进程没有已确认的 TCP 监听")
	}
	for _, listener := range listeners {
		if listener.Network != "tcp" || listener.Port != port || !isWildcardAddress(listener.Address) {
			return fmt.Errorf("面板进程监听超出预期：%s（期望仅 TCP 0.0.0.0:%d）", listenerString(listeners), port)
		}
	}
	return nil
}

func verifyRuntimeListeners(kind archiveKind, listeners []SocketListener) error {
	if len(listeners) == 0 {
		return fmt.Errorf("%s 进程没有已确认的 TCP 监听", kind.label())
	}
	if kind == archiveCaddy {
		for _, listener := range listeners {
			if listener.Network != "tcp" || listener.Address != "127.0.0.1" || listener.Port != 8443 {
				return fmt.Errorf("Caddy 实际监听超出唯一允许的回环端口：%s（期望仅 TCP 127.0.0.1:8443）", listenerString(listeners))
			}
		}
		return nil
	}
	for _, listener := range listeners {
		if listener.Network != "tcp" || listener.Port != 443 || !isWildcardAddress(listener.Address) {
			return fmt.Errorf("Xray 实际监听超出预期：%s（期望仅 TCP 0.0.0.0 或双栈通配的 443）", listenerString(listeners))
		}
	}
	return nil
}

func runtimeUnitContent(kind archiveKind) string {
	if kind == archiveCaddy {
		return caddyUnitContent()
	}
	return xrayUnitContent()
}

func xrayUnitContent() string {
	return `# Generated by VPS Hub M5 first-install v2. TCP 443 placeholder only; no proxy node is configured.
[Unit]
Description=VPS Hub Xray（TCP 443 待配置，无代理节点）
Documentation=https://github.com/meijia115/2027vpshub
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=xray
Group=xray
WorkingDirectory=/opt/vpshub/xray
ExecStart=/opt/vpshub/xray/xray run -config /etc/vpshub/xray/placeholder.json
Restart=on-failure
RestartSec=3s
TimeoutStopSec=10s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=vpshub-xray
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100

# The dedicated non-root user receives only CAP_NET_BIND_SERVICE, required by
# the kernel to bind privileged TCP 443. No other capability or writable path.
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
UMask=0077
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictRealtime=true
RestrictSUIDSGID=true
RemoveIPC=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ReadOnlyPaths=/opt/vpshub/xray /etc/vpshub/xray

# Bounded resource use for a small VPS while idle RSS stays well below MemoryHigh.
OOMScoreAdjust=-300
MemoryHigh=48M
MemoryMax=96M
TasksMax=64
LimitNOFILE=1024

[Install]
WantedBy=multi-user.target
`
}

func caddyUnitContent() string {
	return `# Generated by VPS Hub M5 first-install v2. Loopback placeholder only; no site, proxy, or certificate is configured.
[Unit]
Description=VPS Hub Caddy（仅本机 8443 待配置，无网站与证书）
Documentation=https://github.com/meijia115/2027vpshub
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=caddy
Group=caddy
WorkingDirectory=/opt/vpshub/caddy
Environment=HOME=/tmp/vpshub-caddy
Environment=XDG_CONFIG_HOME=/tmp/vpshub-caddy/.config
Environment=XDG_DATA_HOME=/tmp/vpshub-caddy/.local/share
ExecStart=/opt/vpshub/caddy/caddy run --config /etc/vpshub/caddy/placeholder.json
Restart=on-failure
RestartSec=3s
TimeoutStopSec=10s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=vpshub-caddy
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100

# No capabilities or persistent writable paths. Caddy may create autosave/lock
# bookkeeping only in PrivateTmp, which is discarded on every stop.
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictRealtime=true
RestrictSUIDSGID=true
RemoveIPC=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ReadOnlyPaths=/opt/vpshub/caddy /etc/vpshub/caddy

# Bounded resource use for a small VPS while idle RSS stays well below MemoryHigh.
OOMScoreAdjust=-300
MemoryHigh=80M
MemoryMax=128M
TasksMax=64
LimitNOFILE=1024

[Install]
WantedBy=multi-user.target
`
}
