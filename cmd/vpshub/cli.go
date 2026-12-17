package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/buildinfo"
	"github.com/meijia115/2027vpshub/internal/ctl"
	"github.com/meijia115/2027vpshub/internal/notify"
	"github.com/meijia115/2027vpshub/internal/registry"
	"github.com/meijia115/2027vpshub/internal/sysinfo"
)

const (
	defaultDataDir      = "/var/lib/vpshub"
	defaultBinaryPath   = "/opt/vpshub/vpshub"
	defaultCertPath     = "/etc/vpshub/tls/server.crt"
	defaultPanelUnit    = "/etc/systemd/system/vpshub.service"
	defaultPrimaryBase  = "https://guitu.alwaysdata.net"
	defaultFallbackBase = "https://github.com/meijia115/2027vpshub/releases/download/registry-v1"
)

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		printCLIUsage(stdout)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	sub := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(args[0])), "vps_")
	rest := args[1:]
	switch sub {
	case "info":
		return cliInfo(rest, stdout, stderr)
	case "restart":
		return cliRestart(rest, stdin, stdout, stderr)
	case "reset":
		return cliReset(rest, stdin, stdout, stderr)
	case "update":
		return cliUpdate(rest, stdin, stdout, stderr)
	case "uninstall":
		return cliUninstall(rest, stdin, stdout, stderr)
	case "openip":
		return cliOpenIP(rest, stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "vpshub cli: 未知快捷命令 %q\n", args[0])
		printCLIUsage(stderr)
		return 2
	}
}

func printCLIUsage(w io.Writer) {
	fmt.Fprintln(w, "VPS Hub 快捷运维命令：")
	fmt.Fprintln(w, "  vps_info       查看面板状态、访问地址与系统资源摘要")
	fmt.Fprintln(w, "  vps_restart    重启 VPS Hub 面板服务（可选同步重启 Xray/Caddy）")
	fmt.Fprintln(w, "  vps_reset      重置管理员账号/密码/端口/入口，或紧急关闭 2FA/人机验证")
	fmt.Fprintln(w, "  vps_update     从主源（或经同意切兜底源）验签并升级面板（失败自动回滚）")
	fmt.Fprintln(w, "  vps_uninstall  安全卸载向导（可选保留数据或彻底清理）")
	fmt.Fprintln(w, "  vps_openip     临时开放原 IP + 端口 + 入口路径访问面板（默认 30 分钟）")
}

func cliInfo(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("vps_info", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dataDir := flags.String("data-dir", defaultDataDir, "面板数据目录")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	ctx := context.Background()
	svc, err := openReadOnlyAuth(ctx, *dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "vps_info: 无法读取面板数据（%s）：%v\n", *dataDir, err)
		return 1
	}
	defer svc.Close()

	username, _ := svc.AdminUsername(ctx)
	entry := svc.EntryPath()
	boundDomain, _ := svc.GetSetting(ctx, "panel.bound_domain")
	ipMode, _ := svc.GetSetting(ctx, "panel.ip_direct_mode")
	if ipMode == "" {
		ipMode = "open"
	}
	port := ctl.ReadPanelListenPort()
	if port == 0 {
		if pStr, _ := svc.GetSetting(ctx, "panel.listen_port"); pStr != "" {
			port, _ = strconv.Atoi(pStr)
		}
	}

	col := sysinfo.NewCollector()
	host, gauges := col.Snapshot(ctx)

	fmt.Fprintln(stdout, "========================================")
	fmt.Fprintln(stdout, "  VPS Hub 运行状态与访问信息")
	fmt.Fprintln(stdout, "========================================")
	fmt.Fprintf(stdout, "面板版本：%s\n", buildinfo.Version)
	fmt.Fprintf(stdout, "管理员账号：%s\n", username)
	ipDisplay := host.IP
	if ipDisplay == "" {
		ipDisplay = "<服务器公网IP>"
	}
	if port > 0 && entry != "" {
		fmt.Fprintf(stdout, "IP 访问地址：https://%s:%d/%s/\n", ipDisplay, port, entry)
	}
	if boundDomain != "" && entry != "" {
		fmt.Fprintf(stdout, "域名访问地址：https://%s/%s/\n", boundDomain, entry)
	}
	if ipMode == "closed" {
		if st, ok := sysinfo.ReadActiveOpenIP(sysinfo.OpenIPStatePath, time.Now()); ok {
			rem := int((st.ExpiresAt - time.Now().Unix() + 59) / 60)
			if rem < 1 {
				rem = 1
			}
			exp := time.Unix(st.ExpiresAt, 0).Local().Format("2006-01-02 15:04:05")
			fmt.Fprintf(stdout, "临时 IP 入口：开放中，剩余 %d 分钟（到期：%s）\n", rem, exp)
		} else {
			fmt.Fprintln(stdout, "临时 IP 入口：未开放（当前为仅域名访问）")
		}
	} else {
		fmt.Fprintln(stdout, "临时 IP 入口：永久开放中（未启用仅域名模式）")
	}

	fmt.Fprintln(stdout, "----------------------------------------")
	for _, unit := range []string{"vpshub.service", "xray.service", "caddy.service"} {
		state := systemdActiveState(unit)
		fmt.Fprintf(stdout, "服务 %-15s：%s\n", unit, state)
	}
	fmt.Fprintln(stdout, "----------------------------------------")
	fmt.Fprintf(stdout, "系统：%s (%s) · 负载 %.2f / %.2f / %.2f\n", host.OS, host.Arch, gauges.Load.Avg1, gauges.Load.Avg5, gauges.Load.Avg15)
	fmt.Fprintf(stdout, "内存：%d / %d MB (%d%%) · Swap：%d / %d MB\n",
		gauges.Mem.UsedMB, gauges.Mem.TotalMB, gauges.Mem.Pct, gauges.Swap.UsedMB, gauges.Swap.TotalMB)
	fmt.Fprintf(stdout, "磁盘 (/)：%.1f / %.1f GB (%d%% · 可用 %.1f GB)\n",
		gauges.Disk.UsedGB, gauges.Disk.TotalGB, gauges.Disk.Pct, gauges.Disk.FreeGB)
	return 0
}

func cliRestart(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("vps_restart", flag.ContinueOnError)
	flags.SetOutput(stderr)
	all := flags.Bool("all", false, "同时重启 Xray 与 Caddy 服务")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "vps_restart: 请使用 sudo vps_restart 执行")
		return 1
	}
	restartAll := *all
	if !restartAll && isTTY(stdin) {
		fmt.Fprint(stdout, "是否同时重启 Xray 与 Caddy？[y/N]：")
		ans := readSimpleLine(stdin)
		if isYes(ans) {
			restartAll = true
		}
	}
	if out, err := execSystemctl("restart", "vpshub.service"); err != nil {
		fmt.Fprintf(stderr, "vps_restart: 重启 vpshub.service 失败：%s\n", out)
		return 1
	}
	fmt.Fprintln(stdout, "已重启 vpshub.service（当前状态："+systemdActiveState("vpshub.service")+"）")
	if restartAll {
		for _, unit := range []string{"xray.service", "caddy.service"} {
			if out, err := execSystemctl("restart", unit); err != nil {
				fmt.Fprintf(stderr, "vps_restart: 重启 %s 失败：%s\n", unit, out)
				return 1
			}
			fmt.Fprintf(stdout, "已重启 %s（当前状态：%s）\n", unit, systemdActiveState(unit))
		}
	}
	return 0
}

func cliReset(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("vps_reset", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dataDir := flags.String("data-dir", defaultDataDir, "面板数据目录")
	disable2FA := flags.Bool("disable-2fa", false, "非交互紧急关闭 2FA 与人机验证")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "vps_reset: 请使用 sudo vps_reset 执行")
		return 1
	}

	ctx := context.Background()
	svc, err := openReadOnlyAuth(ctx, *dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "vps_reset: 无法打开面板数据库：%v\n", err)
		return 1
	}
	defer func() {
		_ = svc.Close()
		fixDataDirOwnership(*dataDir)
	}()

	if *disable2FA {
		if err := svc.EmergencyReset(ctx, auth.EmergencyResetOptions{DisableTOTP: true, DisableCaptcha: true}); err != nil {
			printCLIError(stderr, "vps_reset", err)
			return 1
		}
		fmt.Fprintln(stdout, "已紧急关闭 2FA 二次验证与人机验证，并清理登录失败锁定。")
		_, _ = execSystemctl("restart", "vpshub.service")
		return 0
	}

	fmt.Fprintln(stdout, "VPS Hub 紧急重置向导：")
	fmt.Fprintln(stdout, "  1) 重置管理员密码")
	fmt.Fprintln(stdout, "  2) 修改管理员用户名")
	fmt.Fprintln(stdout, "  3) 修改面板入口路径")
	fmt.Fprintln(stdout, "  4) 紧急关闭 2FA 二次验证与人机验证")
	fmt.Fprintln(stdout, "  5) 修改面板监听端口")
	fmt.Fprintln(stdout, "  0) 退出")
	fmt.Fprint(stdout, "请选择操作 [0-5]：")
	choice := strings.TrimSpace(readSimpleLine(stdin))
	switch choice {
	case "1":
		pw, err := readInitPassword(stdin, stderr, !isTTY(stdin))
		if err != nil {
			fmt.Fprintf(stderr, "vps_reset: %v\n", err)
			return 1
		}
		if err := svc.EmergencyReset(ctx, auth.EmergencyResetOptions{NewPassword: pw}); err != nil {
			printCLIError(stderr, "vps_reset", err)
			return 1
		}
		fmt.Fprintln(stdout, "管理员密码已重置，所有旧会话已注销。")
	case "2":
		fmt.Fprint(stdout, "请输入新用户名：")
		u := strings.TrimSpace(readSimpleLine(stdin))
		if err := svc.EmergencyReset(ctx, auth.EmergencyResetOptions{NewUsername: u}); err != nil {
			printCLIError(stderr, "vps_reset", err)
			return 1
		}
		fmt.Fprintf(stdout, "管理员用户名已更新为：%s\n", u)
	case "3":
		fmt.Fprint(stdout, "请输入新入口路径（留空则随机生成）：")
		e := strings.TrimSpace(readSimpleLine(stdin))
		if e == "" {
			gen, err := auth.GenerateEntryPath()
			if err != nil {
				fmt.Fprintf(stderr, "vps_reset: 生成随机入口失败：%v\n", err)
				return 1
			}
			e = gen
		}
		if err := svc.EmergencyReset(ctx, auth.EmergencyResetOptions{NewEntryPath: e}); err != nil {
			printCLIError(stderr, "vps_reset", err)
			return 1
		}
		_, _ = execSystemctl("restart", "vpshub.service")
		fmt.Fprintf(stdout, "面板入口路径已切换为：/%s/\n", e)
	case "4":
		if err := svc.EmergencyReset(ctx, auth.EmergencyResetOptions{DisableTOTP: true, DisableCaptcha: true}); err != nil {
			printCLIError(stderr, "vps_reset", err)
			return 1
		}
		fmt.Fprintln(stdout, "已关闭 2FA 二次验证与人机验证，并清理登录锁定。")
	case "5":
		fmt.Fprint(stdout, "请输入新的监听端口（10000–65535，不可为 80/443/8443）：")
		pStr := strings.TrimSpace(readSimpleLine(stdin))
		port, err := strconv.Atoi(pStr)
		if err != nil || port < 10000 || port > 65535 || port == 80 || port == 443 || port == 8443 {
			fmt.Fprintln(stderr, "vps_reset: 端口无效")
			return 1
		}
		_, _, err = ctl.NewRealExecutor().Execute(ctx, "panel.endpoint", mustJSON(ctl.PanelEndpointParams{ListenPort: port, Restart: false}))
		if err != nil {
			fmt.Fprintf(stderr, "vps_reset: 更新端口失败：%v\n", err)
			return 1
		}
		_ = svc.PutSetting(ctx, "panel.listen_port", strconv.Itoa(port))
		_, _ = execSystemctl("restart", "vpshub.service")
		fmt.Fprintf(stdout, "面板监听端口已更新为 %d 并已重启服务。\n", port)
	default:
		fmt.Fprintln(stdout, "已退出，未做任何修改。")
	}
	return 0
}

type manifestDoc struct {
	SchemaVersion int               `json:"schema_version"`
	Version       string            `json:"version"`
	Packages      []manifestPackage `json:"packages"`
}

type manifestPackage struct {
	Slug    string                   `json:"slug"`
	Version string                   `json:"version"`
	Upgrade bool                     `json:"upgrade"`
	Assets  map[string]manifestAsset `json:"assets"`
}

type manifestAsset struct {
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

func cliUpdate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("vps_update", flag.ContinueOnError)
	flags.SetOutput(stderr)
	primaryBase := flags.String("primary-base", defaultPrimaryBase, "主源基地址")
	fallbackBase := flags.String("fallback-base", defaultFallbackBase, "兜底源基地址")
	binaryPath := flags.String("binary-path", defaultBinaryPath, "目标面板二进制路径")
	certPath := flags.String("cert-path", defaultCertPath, "面板 TLS 证书路径")
	fallbackConsented := flags.Bool("fallback-consented", false, "主源网络失败时已明确同意切换兜底源")
	yes := flags.Bool("yes", false, "发现新版本时自动确认升级")
	skipRestart := flags.Bool("skip-restart", false, "仅测试验签与替换文件，不执行 systemctl 重启")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "vps_update: 请使用 sudo vps_update 执行")
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 90 * time.Second}

	baseURL := strings.TrimRight(*primaryBase, "/")
	fmt.Fprintf(stdout, "正在从 Alwaysdata 主源检查更新：%s ...\n", baseURL)
	manifestBytes, err := httpGetBytes(ctx, client, baseURL+"/deps-manifest.json", 2<<20)
	if err != nil {
		fmt.Fprintf(stderr, "主源下载清单失败（网络超时、DNS、证书或站点不可用：%v）。\n", err)
		if !*fallbackConsented {
			fmt.Fprint(stdout, "是否明确同意改用 GitHub 兜底源？[y/N]（只有 y/yes 才同意）：")
			if !isYes(readSimpleLine(stdin)) {
				fmt.Fprintln(stderr, "你未同意切换兜底源，已安全退出。")
				return 1
			}
		}
		baseURL = strings.TrimRight(*fallbackBase, "/")
		fmt.Fprintf(stdout, "正在从兜底源检查更新：%s ...\n", baseURL)
		manifestBytes, err = httpGetBytes(ctx, client, baseURL+"/deps-manifest.json", 2<<20)
		if err != nil {
			fmt.Fprintf(stderr, "兜底源也下载失败：%v\n", err)
			return 1
		}
	}

	sigBytes, err := httpGetBytes(ctx, client, baseURL+"/deps-manifest.sig", 4096)
	if err != nil {
		fmt.Fprintf(stderr, "下载清单签名失败（中止，不会切换来源）：%v\n", err)
		return 1
	}
	if err := registry.VerifyManifest(manifestBytes, sigBytes); err != nil {
		fmt.Fprintf(stderr, "安全校验失败：清单 Ed25519 签名无效（已立即中止，绝不切换来源）：%v\n", err)
		return 1
	}

	var doc manifestDoc
	if err := json.Unmarshal(manifestBytes, &doc); err != nil {
		fmt.Fprintf(stderr, "解析已验签清单失败：%v\n", err)
		return 1
	}
	var panelPkg *manifestPackage
	for i := range doc.Packages {
		if doc.Packages[i].Slug == "vpshub" {
			panelPkg = &doc.Packages[i]
			break
		}
	}
	if panelPkg == nil {
		fmt.Fprintln(stderr, "清单中缺少 vpshub 软件包声明")
		return 1
	}
	asset, ok := panelPkg.Assets[runtime.GOARCH]
	if !ok || asset.Filename == "" || asset.Size <= 0 || len(asset.SHA256) != 64 {
		fmt.Fprintf(stderr, "清单中缺少架构 %s 的有效面板资产\n", runtime.GOARCH)
		return 1
	}

	fmt.Fprintf(stdout, "当前版本：%s；线上受签版本：%s\n", buildinfo.Version, panelPkg.Version)
	if panelPkg.Version == buildinfo.Version {
		fmt.Fprintln(stdout, "当前已是最新版本，无需升级。")
		return 0
	}
	if !*yes && isTTY(stdin) {
		fmt.Fprintf(stdout, "确认升级到 %s？[y/N]：", panelPkg.Version)
		if !isYes(readSimpleLine(stdin)) {
			fmt.Fprintln(stdout, "已取消升级。")
			return 0
		}
	}

	stageDir, err := os.MkdirTemp(filepath.Dir(*binaryPath), ".vpshub-update-*")
	if err != nil {
		fmt.Fprintf(stderr, "创建升级暂存目录失败：%v\n", err)
		return 1
	}
	defer os.RemoveAll(stageDir)

	newBin := filepath.Join(stageDir, "vpshub.new")
	if err := downloadAndVerifyAsset(ctx, client, baseURL+"/"+asset.Filename, newBin, asset.Size, asset.SHA256); err != nil {
		fmt.Fprintf(stderr, "安全校验失败（已中止，未改动现有程序）：%v\n", err)
		return 1
	}
	if err := os.Chmod(newBin, 0o755); err != nil {
		fmt.Fprintf(stderr, "设置新程序权限失败：%v\n", err)
		return 1
	}
	out, err := exec.CommandContext(ctx, newBin, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), panelPkg.Version) {
		fmt.Fprintf(stderr, "新程序自检版本失败（期望 %s，输出 %q）：%v\n", panelPkg.Version, strings.TrimSpace(string(out)), err)
		return 1
	}

	backupBin := *binaryPath + ".bak"
	if err := copyFileExact(*binaryPath, backupBin, 0o755); err != nil {
		fmt.Fprintf(stderr, "备份当前程序失败：%v\n", err)
		return 1
	}
	if err := os.Rename(newBin, *binaryPath); err != nil {
		_ = os.Remove(backupBin)
		fmt.Fprintf(stderr, "替换面板程序失败：%v\n", err)
		return 1
	}

	if !*skipRestart {
		if restartOut, restartErr := execSystemctl("restart", "vpshub.service"); restartErr != nil {
			_ = os.Rename(backupBin, *binaryPath)
			_, _ = execSystemctl("restart", "vpshub.service")
			fmt.Fprintf(stderr, "重启服务失败，已自动回滚到旧版本：%s\n", restartOut)
			return 1
		}
		port := ctl.ReadPanelListenPort()
		if port > 0 {
			if err := verifyLocalHealthTLS(ctx, port, *certPath); err != nil {
				_ = os.Rename(backupBin, *binaryPath)
				_, _ = execSystemctl("restart", "vpshub.service")
				fmt.Fprintf(stderr, "新版本健康检查未通过，已自动回滚到旧版本：%v\n", err)
				return 1
			}
		}
	}
	_ = os.Remove(backupBin)
	fmt.Fprintf(stdout, "升级成功：VPS Hub 已更新至 %s 并通过健康校验。\n", panelPkg.Version)
	return 0
}

func cliUninstall(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("vps_uninstall", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "vps_uninstall: 请使用 sudo vps_uninstall 执行")
		return 1
	}
	fmt.Fprintln(stdout, "VPS Hub 安全卸载向导：")
	fmt.Fprintln(stdout, "  1) 仅卸载面板程序与控制单元（保留 /var/lib/vpshub 数据及 Xray/Caddy）")
	fmt.Fprintln(stdout, "  2) 彻底清理全部组件、配置、数据与专用系统用户")
	fmt.Fprintln(stdout, "  0) 取消")
	fmt.Fprint(stdout, "请选择 [0-2]：")
	mode := strings.TrimSpace(readSimpleLine(stdin))
	if mode != "1" && mode != "2" {
		fmt.Fprintln(stdout, "已取消卸载。")
		return 0
	}
	fmt.Fprint(stdout, "请再次输入 YES 确认执行卸载：")
	if strings.TrimSpace(readSimpleLine(stdin)) != "YES" {
		fmt.Fprintln(stdout, "未确认 YES，已取消卸载。")
		return 0
	}

	units := []string{"vpshub-ctl.socket", "vpshub-ctl.service", "vpshub.service"}
	if mode == "2" {
		units = append(units, "xray.service", "caddy.service")
	}
	for _, u := range units {
		_, _ = execSystemctl("disable", "--now", u)
		_ = os.Remove("/etc/systemd/system/" + u)
	}
	_, _ = execSystemctl("daemon-reload")
	for _, name := range []string{"vps_info", "vps_restart", "vps_reset", "vps_update", "vps_uninstall", "vps_openip"} {
		_ = os.Remove("/usr/local/bin/" + name)
	}
	_ = os.RemoveAll("/run/vpshub")
	if mode == "1" {
		_ = os.Remove(defaultBinaryPath)
		fmt.Fprintln(stdout, "已完成面板卸载，数据目录 /var/lib/vpshub 与网站/底座组件已保留。")
		return 0
	}
	_ = os.RemoveAll("/opt/vpshub")
	_ = os.RemoveAll("/etc/vpshub")
	_ = os.RemoveAll("/var/lib/vpshub")
	for _, usr := range []string{"vpshub", "xray", "caddy"} {
		_ = exec.Command("userdel", usr).Run()
		_ = exec.Command("groupdel", usr).Run()
	}
	fmt.Fprintln(stdout, "已完成 VPS Hub 全部组件与数据的彻底清理。")
	return 0
}

func cliOpenIP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "--help" || a == "-h" || a == "help" {
			printOpenIPHelp(stdout)
			return 0
		}
	}
	flags := flag.NewFlagSet("vps_openip", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dataDir := flags.String("data-dir", defaultDataDir, "面板数据目录")
	stateFile := flags.String("state-file", sysinfo.OpenIPStatePath, "临时状态文件路径")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "vps_openip: 仅 root 或 sudo 用户可执行；请使用 sudo vps_openip")
		return 1
	}

	ctx := context.Background()
	svc, err := openReadOnlyAuth(ctx, *dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "vps_openip: 无法读取面板数据库（%s）：%v\n", *dataDir, err)
		return 1
	}
	defer func() {
		_ = svc.Close()
		fixDataDirOwnership(*dataDir)
	}()

	ipMode, _ := svc.GetSetting(ctx, "panel.ip_direct_mode")
	if ipMode == "" {
		ipMode = "open"
	}
	entry := svc.EntryPath()
	port := ctl.ReadPanelListenPort()
	if port == 0 {
		if pStr, _ := svc.GetSetting(ctx, "panel.listen_port"); pStr != "" {
			port, _ = strconv.Atoi(pStr)
		}
	}
	if port == 0 {
		port = 23456
	}
	col := sysinfo.NewCollector()
	host, _ := col.Snapshot(ctx)
	ipDisplay := host.IP
	if ipDisplay == "" {
		ipDisplay = "<公网IP>"
	}
	accessURL := fmt.Sprintf("https://%s:%d/%s/", ipDisplay, port, entry)

	pos := flags.Args()
	if len(pos) > 1 {
		fmt.Fprintln(stderr, "vps_openip: 参数过多；请使用 sudo vps_openip --help 查看用法")
		return 2
	}

	if len(pos) == 1 && strings.EqualFold(pos[0], "status") {
		if ipMode != "closed" {
			fmt.Fprintln(stdout, "当前状态：永久开放（未在网页端关闭 IP 直连）")
			fmt.Fprintf(stdout, "访问地址：%s\n", accessURL)
			return 0
		}
		if st, ok := sysinfo.ReadActiveOpenIP(*stateFile, time.Now()); ok {
			rem := int((st.ExpiresAt - time.Now().Unix() + 59) / 60)
			exp := time.Unix(st.ExpiresAt, 0).Local().Format("2006-01-02 15:04:05")
			fmt.Fprintf(stdout, "当前状态：临时开放中（剩余 %d 分钟，到期时间：%s）\n", rem, exp)
			fmt.Fprintf(stdout, "访问地址：%s\n", accessURL)
			return 0
		}
		fmt.Fprintln(stdout, "当前状态：已关闭（仅域名访问）")
		return 0
	}

	if len(pos) == 1 && strings.EqualFold(pos[0], "off") {
		if err := sysinfo.RemoveOpenIPState(*stateFile); err != nil {
			fmt.Fprintf(stderr, "vps_openip: 关闭临时入口失败：%v\n", err)
			return 1
		}
		if ipMode != "closed" {
			fmt.Fprintln(stdout, "当前为永久开放模式，临时状态已清理（未改动永久开关）。")
			return 0
		}
		svc.RecordExternalAudit(ctx, auth.EventOpenIPDisabled, "127.0.0.1", map[string]any{"source": "vps_openip_off"})
		_ = notify.NewService(svc, nil).SendAlert(ctx, "[VPS Hub] 临时 IP 直连入口已提前关闭", "管理员已在服务器终端提前关闭临时 IP 直连，面板恢复仅域名访问。")
		fmt.Fprintln(stdout, "已立即关闭临时 IP 入口，恢复“仅域名访问”。")
		return 0
	}

	if ipMode != "closed" {
		fmt.Fprintln(stdout, "当前已开放，无需临时开启。")
		fmt.Fprintf(stdout, "访问地址：%s\n", accessURL)
		return 0
	}

	minutes := 0
	if len(pos) == 1 {
		m, err := strconv.Atoi(pos[0])
		if err != nil || m < 1 || m > 1440 {
			fmt.Fprintln(stderr, "vps_openip: 开放时长必须是 1 到 1440 分钟之间的整数（上限 24 小时）")
			return 1
		}
		minutes = m
	} else {
		fmt.Fprintln(stdout, "\nVPS Hub 临时 IP 直连入口")
		fmt.Fprintln(stdout, "当前状态：已关闭（仅域名访问）")
		fmt.Fprintln(stdout, "\n请选择开放时长：")
		fmt.Fprintln(stdout, "  1) 10 分钟")
		fmt.Fprintln(stdout, "  2) 30 分钟（直接回车默认）")
		fmt.Fprintln(stdout, "  3) 1 小时")
		fmt.Fprintln(stdout, "  4) 自定义（1–1440 分钟）")
		fmt.Fprintln(stdout, "  0) 取消")
		fmt.Fprint(stdout, "请选择 [2]：")
		sel := strings.TrimSpace(readSimpleLine(stdin))
		switch sel {
		case "", "2":
			minutes = 30
		case "1":
			minutes = 10
		case "3":
			minutes = 60
		case "4":
			fmt.Fprint(stdout, "请输入分钟数（1–1440）：")
			m, err := strconv.Atoi(strings.TrimSpace(readSimpleLine(stdin)))
			if err != nil || m < 1 || m > 1440 {
				fmt.Fprintln(stderr, "vps_openip: 时长无效，已取消（如需永久开放请在网页端设置）")
				return 1
			}
			minutes = m
		case "0":
			fmt.Fprintln(stdout, "已取消。")
			return 0
		default:
			fmt.Fprintln(stderr, "vps_openip: 无效选项，已取消")
			return 1
		}
	}

	now := time.Now()
	st := sysinfo.OpenIPState{
		BootID:    sysinfo.ReadBootID(),
		OpenedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Duration(minutes) * time.Minute).Unix(),
		Minutes:   minutes,
	}
	if err := sysinfo.WriteOpenIPState(*stateFile, st); err != nil {
		fmt.Fprintf(stderr, "vps_openip: 写入临时状态失败：%v\n", err)
		return 1
	}

	svc.RecordExternalAudit(ctx, auth.EventOpenIPEnabled, "127.0.0.1", map[string]any{"minutes": minutes})
	_ = notify.NewService(svc, nil).SendAlert(ctx,
		"[VPS Hub] 临时 IP 直连入口已开放",
		fmt.Sprintf("管理员在服务器终端临时开放了 IP 直连入口，时长 %d 分钟，到期时间 %s。", minutes, time.Unix(st.ExpiresAt, 0).Local().Format("2006-01-02 15:04:05")),
	)

	fmt.Fprintf(stdout, "\n临时入口已开放，剩余 %d 分钟\n", minutes)
	fmt.Fprintf(stdout, "访问地址：%s\n", accessURL)
	fmt.Fprintf(stdout, "到期时间：%s\n", time.Unix(st.ExpiresAt, 0).Local().Format("2006-01-02 15:04:05"))
	fmt.Fprintln(stdout, "提前关闭：sudo vps_openip off")
	if stUnit := systemdActiveState("vpshub.service"); stUnit != "active" && stUnit != "unknown" {
		fmt.Fprintln(stdout, "提示：面板服务当前未运行，请先执行 sudo vps_restart")
	}
	return 0
}

func printOpenIPHelp(w io.Writer) {
	fmt.Fprintln(w, "用法：")
	fmt.Fprintln(w, "  sudo vps_openip          交互式选择开放时长（默认 30 分钟）")
	fmt.Fprintln(w, "  sudo vps_openip 30       直接临时开放 30 分钟（范围 1–1440 分钟）")
	fmt.Fprintln(w, "  sudo vps_openip status   查看当前状态与剩余时间")
	fmt.Fprintln(w, "  sudo vps_openip off      立即关闭临时入口，恢复仅域名访问")
}

func openReadOnlyAuth(ctx context.Context, dataDir string) (*auth.Service, error) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return auth.Open(ctx, auth.OpenOptions{DataDir: dataDir, Logger: logger})
}

func fixDataDirOwnership(dataDir string) {
	u, err := user.Lookup("vpshub")
	if err != nil {
		return
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return
	}
	_ = filepath.WalkDir(dataDir, func(path string, d os.DirEntry, err error) error {
		if err == nil {
			_ = os.Chown(path, uid, gid)
		}
		return nil
	})
}

func systemdActiveState(unit string) string {
	out, err := exec.Command("systemctl", "is-active", unit).Output()
	if err != nil && len(out) == 0 {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func execSystemctl(args ...string) (string, error) {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func isTTY(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func readSimpleLine(r io.Reader) string {
	reader := bufio.NewReader(r)
	line, _ := reader.ReadString('\n')
	return strings.TrimSpace(line)
}

func isYes(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes", "是":
		return true
	default:
		return false
	}
}

func httpGetBytes(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

func downloadAndVerifyAsset(ctx context.Context, client *http.Client, rawURL, dest string, expectedSize int64, expectedSHA string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载失败 HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, expectedSize+1))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		return errors.New("写入升级文件失败")
	}
	if n != expectedSize {
		return fmt.Errorf("文件大小不匹配：期望 %d 字节，实际 %d 字节", expectedSize, n)
	}
	if hex.EncodeToString(h.Sum(nil)) != strings.ToLower(expectedSHA) {
		return errors.New("文件 SHA-256 校验失败")
	}
	return nil
}

func copyFileExact(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func verifyLocalHealthTLS(ctx context.Context, port int, certPath string) error {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("解析本地证书失败")
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		},
	}
	url := "https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + "/healthz"
	for i := 0; i < 30; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("等待 /healthz 就绪超时")
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
