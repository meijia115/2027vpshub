package installer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const m5InstallInput = "23456\nmy-panel-entry\nadmin\nStrongPass!2026\nStrongPass!2026\n"

var uuidPattern = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

func assertNoNodeMaterial(t *testing.T, label, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, forbidden := range []string{
		"vless://", "vmess://", "trojan://", "reality", "x25519", "privatekey",
		"private_key", "shortid", "shortids", "servername", "servernames",
		`"flow"`, `"clients"`, `"users"`, `"password"`, `"uuid"`, "节点已可用",
	} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("%s contains forbidden node material %q", label, forbidden)
		}
	}
	if uuidPattern.MatchString(text) {
		t.Errorf("%s contains a UUID-shaped proxy credential", label)
	}
}

func TestPlaceholderConfigsAreInertAndContainNoNodeMaterial(t *testing.T) {
	for label, text := range map[string]string{
		"Xray placeholder":  xrayPlaceholderConfig,
		"Caddy placeholder": caddyPlaceholderConfig,
	} {
		assertNoNodeMaterial(t, label, text)
	}

	var xray map[string]any
	if err := json.Unmarshal([]byte(xrayPlaceholderConfig), &xray); err != nil {
		t.Fatalf("Xray placeholder is not valid JSON: %v", err)
	}
	for key := range xray {
		if key != "log" && key != "inbounds" && key != "outbounds" {
			t.Errorf("Xray placeholder has unexpected top-level field %q", key)
		}
	}
	inbounds, ok := xray["inbounds"].([]any)
	if !ok || len(inbounds) != 1 {
		t.Fatalf("Xray placeholder inbounds = %#v, want exactly one inert port holder", xray["inbounds"])
	}
	inbound, _ := inbounds[0].(map[string]any)
	if inbound["protocol"] != "tunnel" || inbound["listen"] != "0.0.0.0" || inbound["port"] != float64(443) {
		t.Errorf("Xray placeholder inbound is not the minimal TCP 443 tunnel holder: %#v", inbound)
	}
	for key := range inbound {
		if key != "tag" && key != "listen" && key != "port" && key != "protocol" && key != "settings" {
			t.Errorf("Xray placeholder inbound has unexpected field %q", key)
		}
	}
	settings, _ := inbound["settings"].(map[string]any)
	if len(settings) != 4 || settings["allowedNetwork"] != "tcp" ||
		settings["rewriteAddress"] != "127.0.0.1" || settings["rewritePort"] != float64(1) ||
		settings["followRedirect"] != false {
		t.Errorf("Xray placeholder settings are not the fixed non-redirecting sink: %#v", settings)
	}
	outbounds, ok := xray["outbounds"].([]any)
	if !ok || len(outbounds) != 1 {
		t.Fatalf("Xray placeholder outbounds = %#v, want exactly one blackhole", xray["outbounds"])
	}
	outbound, _ := outbounds[0].(map[string]any)
	if outbound["protocol"] != "blackhole" {
		t.Errorf("Xray placeholder only outbound must be blackhole: %#v", outbound)
	}

	var caddy map[string]any
	if err := json.Unmarshal([]byte(caddyPlaceholderConfig), &caddy); err != nil {
		t.Fatalf("Caddy placeholder is not valid JSON: %v", err)
	}
	for key := range caddy {
		if key != "admin" && key != "logging" && key != "apps" {
			t.Errorf("Caddy placeholder has unexpected top-level field %q", key)
		}
	}
	admin, _ := caddy["admin"].(map[string]any)
	if admin["disabled"] != true {
		t.Error("Caddy placeholder must disable the admin API")
	}
	apps, _ := caddy["apps"].(map[string]any)
	if len(apps) != 1 {
		t.Errorf("Caddy placeholder apps = %#v, want only http", apps)
	}
	httpApp, _ := apps["http"].(map[string]any)
	if len(httpApp) != 1 {
		t.Errorf("Caddy placeholder http app has unexpected fields: %#v", httpApp)
	}
	servers, _ := httpApp["servers"].(map[string]any)
	if len(servers) != 1 {
		t.Fatalf("Caddy placeholder servers = %#v, want exactly one", servers)
	}
	server, _ := servers["reserved-loopback-8443"].(map[string]any)
	listen, _ := server["listen"].([]any)
	if len(listen) != 1 || listen[0] != "127.0.0.1:8443" {
		t.Errorf("Caddy placeholder listen = %#v, want only 127.0.0.1:8443", listen)
	}
	automatic, _ := server["automatic_https"].(map[string]any)
	if automatic["disable"] != true {
		t.Error("Caddy placeholder must explicitly disable automatic HTTPS")
	}
	routes, ok := server["routes"].([]any)
	if !ok || len(routes) != 0 {
		t.Errorf("Caddy placeholder routes = %#v, want empty", server["routes"])
	}
	for key := range server {
		if key != "listen" && key != "automatic_https" && key != "routes" {
			t.Errorf("Caddy placeholder server has unexpected field %q", key)
		}
	}
}

func TestM5SuccessfulInstallLayoutPermissionsLicensesAndCard(t *testing.T) {
	h := newHarness(t)
	source, digest := makeSourceBinary(t, "verified-panel-binary-payload")
	var out bytes.Buffer
	if err := h.installer(source, digest, m5InstallInput, &out).Install(context.Background()); err != nil {
		t.Fatalf("Install: %v\noutput:\n%s", err, out.String())
	}
	expectedFiles := map[string]string{
		xrayBinaryPath:                  "fake official xray binary bytes\n",
		xrayPackageDir + "/geoip.dat":   "fake geoip database\n",
		xrayPackageDir + "/geosite.dat": "fake geosite database\n",
		xrayPackageDir + "/LICENSE":     "fake Xray MPL-2.0 license fixture\n",
		caddyBinaryPath:                 "fake official caddy binary bytes\n",
		caddyPackageDir + "/LICENSE":    "fake Caddy Apache-2.0 license fixture\n",
		xrayConfigPath:                  xrayPlaceholderConfig,
		caddyConfigPath:                 caddyPlaceholderConfig,
	}
	for name, want := range expectedFiles {
		if got := mustReadFile(t, h.rootPath(name)); got != want {
			t.Errorf("installed %s differs from exact fixture bytes (got %d bytes, want %d)", name, len(got), len(want))
		}
	}
	for _, ignored := range []string{xrayPackageDir + "/README.md", caddyPackageDir + "/README.md"} {
		if _, err := os.Lstat(h.rootPath(ignored)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("README must be allowed but ignored, found %s: %v", ignored, err)
		}
	}
	unitXray := mustReadFile(t, h.rootPath(xrayUnitPath))
	for _, want := range []string{
		"User=xray", "Group=xray", "ExecStart=/opt/vpshub/xray/xray run -config /etc/vpshub/xray/placeholder.json",
		"Restart=on-failure", "RestartSec=3s", "StartLimitIntervalSec=300", "StartLimitBurst=5",
		"NoNewPrivileges=true", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n", "AmbientCapabilities=CAP_NET_BIND_SERVICE\n", "ProtectSystem=strict",
		"ProtectHome=true", "PrivateTmp=true", "PrivateDevices=true", "ProtectProc=invisible", "ProcSubset=pid",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "RestrictNamespaces=true", "LockPersonality=true",
		"MemoryDenyWriteExecute=true", "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM",
		"ReadOnlyPaths=/opt/vpshub/xray /etc/vpshub/xray", "OOMScoreAdjust=-300", "MemoryHigh=48M",
		"MemoryMax=96M", "TasksMax=64", "LimitNOFILE=1024", "LogRateLimitIntervalSec=30s", "LogRateLimitBurst=100",
		"[Install]\nWantedBy=multi-user.target",
	} {
		if !strings.Contains(unitXray, want) {
			t.Errorf("xray.service missing %q:\n%s", want, unitXray)
		}
	}
	if strings.Contains(unitXray, "ReadWritePaths=") {
		t.Error("xray.service should have no persistent writable path")
	}
	unitCaddy := mustReadFile(t, h.rootPath(caddyUnitPath))
	for _, want := range []string{
		"User=caddy", "Group=caddy", "ExecStart=/opt/vpshub/caddy/caddy run --config /etc/vpshub/caddy/placeholder.json",
		"Environment=HOME=/tmp/vpshub-caddy", "Environment=XDG_CONFIG_HOME=/tmp/vpshub-caddy/.config",
		"Environment=XDG_DATA_HOME=/tmp/vpshub-caddy/.local/share", "Restart=on-failure", "RestartSec=3s",
		"NoNewPrivileges=true", "CapabilityBoundingSet=\n", "ProtectSystem=strict", "ProtectHome=true",
		"PrivateTmp=true", "ProtectProc=invisible", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
		"MemoryDenyWriteExecute=true", "SystemCallFilter=@system-service", "ReadOnlyPaths=/opt/vpshub/caddy /etc/vpshub/caddy",
		"OOMScoreAdjust=-300", "MemoryHigh=80M", "MemoryMax=128M", "TasksMax=64", "LimitNOFILE=1024",
		"LogRateLimitIntervalSec=30s", "LogRateLimitBurst=100", "[Install]\nWantedBy=multi-user.target",
	} {
		if !strings.Contains(unitCaddy, want) {
			t.Errorf("caddy.service missing %q:\n%s", want, unitCaddy)
		}
	}
	if strings.Contains(unitCaddy, "ReadWritePaths=") {
		t.Error("caddy.service should not grant any persistent writable path")
	}

	if runtime.GOOS == "linux" {
		for path, mode := range map[string]os.FileMode{
			xrayPackageDir: 0o755, xrayBinaryPath: 0o755, xrayPackageDir + "/geoip.dat": 0o644,
			xrayPackageDir + "/geosite.dat": 0o644, xrayPackageDir + "/LICENSE": 0o644,
			xrayConfigDir: 0o750, xrayConfigPath: 0o640, xrayUnitPath: 0o644,
			caddyPackageDir: 0o755, caddyBinaryPath: 0o755, caddyPackageDir + "/LICENSE": 0o644,
			caddyConfigDir: 0o750, caddyConfigPath: 0o640, caddyUnitPath: 0o644,
		} {
			assertMode(t, h.rootPath(path), mode)
		}
	}
	hasChown := func(path string, uid, gid int) bool {
		for _, record := range h.chowns {
			if record.path == h.rootPath(path) && record.uid == uid && record.gid == gid {
				return true
			}
		}
		return false
	}
	for _, kind := range []archiveKind{archiveXray, archiveCaddy} {
		layout := runtimeLayoutFor(kind)
		gid := h.groups[layout.serviceName]
		if gid == 0 || !hasChown(layout.configDir, 0, gid) || !hasChown(layout.configPath, 0, gid) {
			t.Errorf("%s config dir/file not root:%d (gid=%d, chowns=%+v)", kind.label(), gid, gid, h.chowns)
		}
		if !hasChown(layout.packageDir, 0, 0) {
			t.Errorf("%s package dir not root:root", kind.label())
		}
		for _, name := range runtimeFileOrder(kind) {
			if !hasChown(layout.packageDir+"/"+name, 0, 0) {
				t.Errorf("%s installed file not root:root", name)
			}
		}
		foundAccount := false
		for _, call := range h.calls {
			if filepath.Base(call.name) != "useradd" || len(call.args) == 0 || call.args[len(call.args)-1] != layout.serviceName {
				continue
			}
			foundAccount = true
			joined := strings.Join(call.args, " ")
			for _, want := range []string{"--system", "--user-group", "--no-create-home", "--home-dir /nonexistent", "--shell " + h.opsNologin(), layout.serviceName} {
				if !strings.Contains(joined, want) {
					t.Errorf("%s useradd missing %q: %s", layout.serviceName, want, joined)
				}
			}
		}
		if !foundAccount {
			t.Errorf("no useradd call for %s", layout.serviceName)
		}
	}
	joinedCalls := make([]string, 0, len(h.calls))
	for _, call := range h.calls {
		joinedCalls = append(joinedCalls, filepath.Base(call.name)+" "+strings.Join(call.args, " "))
	}
	for _, want := range []string{
		"systemctl enable xray.service", "systemctl enable caddy.service",
		"systemctl start xray.service", "systemctl start caddy.service",
		"systemctl is-active --quiet xray.service", "systemctl is-active --quiet caddy.service",
		"systemctl is-enabled --quiet xray.service", "systemctl is-enabled --quiet caddy.service",
	} {
		found := false
		for _, call := range joinedCalls {
			if strings.Contains(call, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing command %q in %v", want, joinedCalls)
		}
	}
	if stages, _ := filepath.Glob(h.rootPath(programDir) + "/.runtime-stage-*"); len(stages) != 0 {
		t.Errorf("private staging directories left after success: %v", stages)
	}
	card := out.String()
	for _, want := range []string{
		"已安装并运行", "Xray v26.11.9：监听 TCP 443，待配置", "Caddy v2.11.9：仅监听本机回环 127.0.0.1:8443，待配置",
		"已关闭自动 HTTPS，未配置网站、反向代理或证书", "尚未配置任何代理节点",
		"入站放行 TCP 23456 和 TCP 443", "Caddy 的 127.0.0.1:8443 仅本机回环使用，无需对外放行",
		"安装器不监听 TCP 80", "公网是否可访问尚未验证", "sudo systemctl status xray.service",
		"sudo systemctl status caddy.service", "没有配置任何代理节点",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("M5 card missing %q:\n%s", want, card)
		}
	}
	assertNoNodeMaterial(t, "installer card", card)
	assertNoNodeMaterial(t, "installed Xray config", mustReadFile(t, h.rootPath(xrayConfigPath)))
	assertNoNodeMaterial(t, "installed Caddy config", mustReadFile(t, h.rootPath(caddyConfigPath)))
	if strings.Count(card, "StrongPass!2026") != 1 {
		t.Errorf("password must appear exactly once in success output, got %d", strings.Count(card, "StrongPass!2026"))
	}
}

func (h *fakeHost) opsNologin() string { return (&fakeOps{h: h}).NologinPath() }

func TestM5RejectsBadUpstreamBindingsAndVersionsAndRollsBack(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*testing.T, *fakeHost, *Installer)
		want   string
	}{
		{"xray-sha-mismatch", func(_ *testing.T, _ *fakeHost, inst *Installer) { inst.opts.XraySHA256 = strings.Repeat("0", 64) }, "SHA-256"},
		{"xray-size-mismatch", func(_ *testing.T, _ *fakeHost, inst *Installer) { inst.opts.XraySize++ }, "大小"},
		{"xray-filename-mismatch", func(_ *testing.T, _ *fakeHost, inst *Installer) { inst.opts.XrayFilename = "xray-unexpected.zip" }, "文件名"},
		{"xray-version-mismatch", func(_ *testing.T, h *fakeHost, _ *Installer) {
			h.xrayVersionOutput = "Xray 99.0.0 (fake mismatch)\n"
		}, "Xray 二进制版本不一致"},
		{"caddy-sha-mismatch", func(_ *testing.T, _ *fakeHost, inst *Installer) { inst.opts.CaddySHA256 = strings.Repeat("0", 64) }, "SHA-256"},
		{"caddy-size-mismatch", func(_ *testing.T, _ *fakeHost, inst *Installer) { inst.opts.CaddySize-- }, "大小"},
		{"caddy-version-mismatch", func(_ *testing.T, h *fakeHost, _ *Installer) {
			h.caddyVersionOutput = "v9.9.9 h1:fake\n"
		}, "Caddy 二进制版本不一致"},
		{"xray-corrupt-zip", func(t *testing.T, h *fakeHost, inst *Installer) {
			data := []byte("this is not a zip archive")
			if err := os.WriteFile(h.xrayArchivePath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(data)
			inst.opts.XraySHA256 = hex.EncodeToString(digest[:])
			inst.opts.XraySize = int64(len(data))
		}, "zip 归档结构无效"},
		{"caddy-corrupt-targz", func(t *testing.T, h *fakeHost, inst *Installer) {
			data := []byte("this is not a gzip tar archive")
			if err := os.WriteFile(h.caddyArchivePath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(data)
			inst.opts.CaddySHA256 = hex.EncodeToString(digest[:])
			inst.opts.CaddySize = int64(len(data))
		}, "tar.gz 压缩流无效"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			source, digest := makeSourceBinary(t, "panel")
			var out bytes.Buffer
			inst := h.installer(source, digest, m5InstallInput, &out)
			tc.mutate(t, h, inst)
			err := inst.Install(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Install error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "回滚也有问题") {
				t.Errorf("unexpected rollback cleanup failure: %v", err)
			}
			h.assertNoManagedState(t)
			if strings.Contains(out.String(), "StrongPass!2026") {
				t.Error("failed M5 install printed the admin password")
			}
		})
	}
}

func TestM5SecondServiceStartAndPortVerificationFailuresRollbackEverything(t *testing.T) {
	cases := []struct {
		name      string
		configure func(*fakeHost)
		want      string
	}{
		{"xray-start-fails", func(h *fakeHost) { h.fail["systemctl start xray.service"] = errors.New("xray start failed") }, "启动 Xray 服务失败"},
		{"caddy-start-fails-after-xray", func(h *fakeHost) { h.fail["systemctl start caddy.service"] = errors.New("caddy start failed") }, "启动 Caddy 服务失败"},
		{"xray-loopback-listener-rejected", func(h *fakeHost) {
			h.listeners[xrayUnitName] = []SocketListener{{Network: "tcp", Address: "127.0.0.1", Port: 443}}
		}, "Xray 实际监听超出预期"},
		{"xray-wrong-port-rejected", func(h *fakeHost) {
			h.listeners[xrayUnitName] = []SocketListener{{Network: "tcp", Address: "0.0.0.0", Port: 8443}}
		}, "Xray 实际监听超出预期"},
		{"caddy-public-listener-rejected", func(h *fakeHost) {
			h.listeners[caddyUnitName] = []SocketListener{{Network: "tcp", Address: "0.0.0.0", Port: 8443}}
		}, "Caddy 实际监听超出唯一允许的回环端口"},
		{"caddy-extra-reserved-listener-rejected", func(h *fakeHost) {
			h.listeners[caddyUnitName] = []SocketListener{{Network: "tcp", Address: "127.0.0.1", Port: 8443}, {Network: "tcp", Address: "::", Port: 443}}
		}, "Caddy 实际监听超出唯一允许的回环端口"},
		{"caddy-no-listener-rejected", func(h *fakeHost) { h.listeners[caddyUnitName] = []SocketListener{} }, "Caddy 进程没有已确认的 TCP 监听"},
		{"xray-enabled-check-fails", func(h *fakeHost) {
			h.fail["systemctl is-enabled --quiet xray.service"] = errors.New("disabled")
		}, "Xray 服务未能在 30 秒内 active/enabled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.configure(h)
			source, digest := makeSourceBinary(t, "panel")
			var out bytes.Buffer
			err := h.installer(source, digest, m5InstallInput, &out).Install(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Install error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "回滚也有问题") {
				t.Errorf("unexpected rollback cleanup failure: %v", err)
			}
			h.assertNoManagedState(t)
			for _, service := range []string{caddyUnitName, xrayUnitName, unitName} {
				found := false
				for _, call := range h.calls {
					if filepath.Base(call.name) == "systemctl" && len(call.args) == 3 &&
						call.args[0] == "disable" && call.args[1] == "--now" && call.args[2] == service {
						found = true
					}
				}
				if !found {
					t.Errorf("rollback did not disable --now %s; calls=%+v", service, h.calls)
				}
			}
			if strings.Contains(out.String(), "StrongPass!2026") {
				t.Error("failed M5 install printed the admin password")
			}
		})
	}
}

func TestM5RollbackCleanupProblemsAreReported(t *testing.T) {
	h := newHarness(t)
	h.fail["systemctl start caddy.service"] = errors.New("caddy start failed")
	h.fail["systemctl disable --now caddy.service"] = errors.New("disable failed")
	source, digest := makeSourceBinary(t, "panel")
	err := h.installer(source, digest, m5InstallInput, &bytes.Buffer{}).Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "启动 Caddy 服务失败") ||
		!strings.Contains(err.Error(), "回滚也有问题") || !strings.Contains(err.Error(), "停止并禁用服务 caddy.service") {
		t.Fatalf("cleanup failure not reported clearly: %v", err)
	}
	for _, name := range []string{xrayBinaryPath, caddyBinaryPath, xrayConfigPath, caddyConfigPath} {
		if _, statErr := os.Lstat(h.rootPath(name)); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("rollback should still remove %s even when one cleanup action fails: %v", name, statErr)
		}
	}
}

func TestServiceListenerVerificationRules(t *testing.T) {
	panelOK := []SocketListener{{Network: "tcp", Address: "0.0.0.0", Port: 23456}}
	if err := verifyPanelListeners(panelOK, 23456); err != nil {
		t.Errorf("panel wildcard listener rejected: %v", err)
	}
	if err := verifyPanelListeners([]SocketListener{{Network: "tcp", Address: "::", Port: 23456}}, 23456); err != nil {
		t.Errorf("panel dual-stack wildcard listener rejected: %v", err)
	}
	for _, listener := range []SocketListener{
		{Network: "tcp", Address: "127.0.0.1", Port: 23456},
		{Network: "tcp", Address: "0.0.0.0", Port: 443},
		{Network: "udp", Address: "0.0.0.0", Port: 23456},
	} {
		if err := verifyPanelListeners([]SocketListener{listener}, 23456); err == nil {
			t.Errorf("panel bad listener %+v was accepted", listener)
		}
	}
	if err := verifyRuntimeListeners(archiveXray, []SocketListener{{Network: "tcp", Address: "0.0.0.0", Port: 443}}); err != nil {
		t.Errorf("Xray wildcard 443 rejected: %v", err)
	}
	if err := verifyRuntimeListeners(archiveXray, []SocketListener{{Network: "tcp", Address: "::", Port: 443}}); err != nil {
		t.Errorf("Xray dual-stack wildcard 443 rejected: %v", err)
	}
	for _, listener := range []SocketListener{
		{Network: "tcp", Address: "127.0.0.1", Port: 443},
		{Network: "tcp", Address: "0.0.0.0", Port: 8443},
		{Network: "udp", Address: "0.0.0.0", Port: 443},
	} {
		if err := verifyRuntimeListeners(archiveXray, []SocketListener{listener}); err == nil {
			t.Errorf("Xray bad listener %+v was accepted", listener)
		}
	}
	if err := verifyRuntimeListeners(archiveCaddy, []SocketListener{{Network: "tcp", Address: "127.0.0.1", Port: 8443}}); err != nil {
		t.Errorf("Caddy loopback 8443 rejected: %v", err)
	}
	for _, listener := range []SocketListener{
		{Network: "tcp", Address: "0.0.0.0", Port: 8443},
		{Network: "tcp", Address: "::", Port: 8443},
		{Network: "tcp", Address: "::1", Port: 8443},
		{Network: "tcp", Address: "127.0.0.1", Port: 443},
		{Network: "udp", Address: "127.0.0.1", Port: 8443},
	} {
		if err := verifyRuntimeListeners(archiveCaddy, []SocketListener{listener}); err == nil {
			t.Errorf("Caddy bad listener %+v was accepted", listener)
		}
	}
	for _, kind := range []archiveKind{archiveXray, archiveCaddy} {
		if err := verifyRuntimeListeners(kind, nil); err == nil {
			t.Errorf("%s empty listener set was accepted", kind.label())
		}
	}
}

func TestProcNetListenerParserUsesInodeAddressAndPort(t *testing.T) {
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0
   1: 0100007F:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0000000000000000 100 0 0 10 0
   2: 00000000:01BB 0100007F:9999 01 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000000000000000 100 0 0 10 0
`
	found, err := parseProcNetListeners(tcp, map[string]struct{}{"4242": {}}, "tcp", true)
	if err != nil || len(found) != 1 || found[0] != (SocketListener{Network: "tcp", Address: "0.0.0.0", Port: 443}) {
		t.Errorf("parse tcp inode 4242 = %+v, %v; want only 0.0.0.0:443 LISTEN", found, err)
	}
	found, err = parseProcNetListeners(tcp, map[string]struct{}{"5555": {}}, "tcp", true)
	if err != nil || len(found) != 1 || found[0] != (SocketListener{Network: "tcp", Address: "127.0.0.1", Port: 8443}) {
		t.Errorf("parse tcp inode 5555 = %+v, %v; want only 127.0.0.1:8443 LISTEN", found, err)
	}
	tcp6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 7777 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 8888 1 0000000000000000 100 0 0 10 0
`
	found, err = parseProcNetListeners(tcp6, map[string]struct{}{"7777": {}, "8888": {}}, "tcp", true)
	if err != nil || len(found) != 2 {
		t.Fatalf("parse tcp6 = %+v, %v; want wildcard :: and ::1 listeners", found, err)
	}
	addresses := map[string]bool{}
	for _, listener := range found {
		addresses[listener.Address] = true
	}
	if !addresses["::"] || !addresses["::1"] {
		t.Errorf("tcp6 decoded addresses = %+v, want :: and ::1", found)
	}
	udp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 0100007F:20FB 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 9999 2 0000000000000000 0
   1: 0100007F:20FB 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 9999 2 0000000000000000 0
`
	found, err = parseProcNetListeners(udp, map[string]struct{}{"9999": {}}, "udp", false)
	if err != nil || len(found) != 1 || found[0].Network != "udp" || found[0].Address != "127.0.0.1" || found[0].Port != 8443 {
		t.Errorf("parse udp listener = %+v, %v; want only bound 127.0.0.1:8443", found, err)
	}
}
