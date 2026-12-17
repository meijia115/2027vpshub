//go:build linux

package ctl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/meijia115/2027vpshub/internal/sysinfo"
)

const (
	panelUnitPath = "/etc/systemd/system/vpshub.service"
	bbrSysctlPath = "/etc/sysctl.d/99-vpshub-bbr.conf"
	swapFilePath  = "/swapfile"
	fstabPath     = "/etc/fstab"
)

// RealExecutor implements allowlisted Linux root operations for vpshub ctl-rpc.
type RealExecutor struct{}

func NewRealExecutor() *RealExecutor {
	return &RealExecutor{}
}

func (e *RealExecutor) Execute(ctx context.Context, verb string, params json.RawMessage) (any, func(), error) {
	switch verb {
	case "bbr.status":
		st, err := e.bbrStatus()
		return st, nil, err
	case "bbr.set":
		var p BBRSetParams
		if err := decodeParams(params, &p); err != nil {
			return nil, nil, err
		}
		st, err := e.setBBR(ctx, p.Enabled)
		return st, nil, err
	case "swap.status":
		st, err := e.swapStatus()
		return st, nil, err
	case "swap.set":
		var p SwapSetParams
		if err := decodeParams(params, &p); err != nil {
			return nil, nil, err
		}
		st, err := e.setSwap(ctx, p)
		return st, nil, err
	case "service.status":
		var p ServiceStatusParams
		if err := decodeParams(params, &p); err != nil {
			return nil, nil, err
		}
		st, err := e.serviceStatus(ctx, p.Slug)
		return st, nil, err
	case "service.action":
		var p ServiceActionParams
		if err := decodeParams(params, &p); err != nil {
			return nil, nil, err
		}
		return e.serviceAction(ctx, p)
	case "service.logs":
		var p ServiceLogsParams
		if err := decodeParams(params, &p); err != nil {
			return nil, nil, err
		}
		res, err := e.serviceLogs(ctx, p)
		return res, nil, err
	case "fw.status":
		st, err := e.fwStatus(ctx)
		return st, nil, err
	case "fw.apply":
		var p FirewallApplyParams
		if err := decodeParams(params, &p); err != nil {
			return nil, nil, err
		}
		st, err := e.fwApply(ctx, p)
		return st, nil, err
	case "panel.endpoint":
		var p PanelEndpointParams
		if err := decodeParams(params, &p); err != nil {
			return nil, nil, err
		}
		return e.setPanelEndpoint(ctx, p)
	case "openip.status":
		return e.openipStatus(), nil, nil
	case "openip.set":
		var p OpenIPSetParams
		if err := decodeParams(params, &p); err != nil {
			return nil, nil, err
		}
		st, err := e.setOpenIP(p)
		return st, nil, err
	default:
		return nil, nil, fmt.Errorf("未授权的控制指令：%s", verb)
	}
}

func decodeParams(raw json.RawMessage, out any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("缺少请求参数")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("控制参数格式无效：%w", err)
	}
	return nil
}

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_PAGER=cat", "PAGER=cat")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (e *RealExecutor) bbrStatus() (BBRStatus, error) {
	algoBytes, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err != nil {
		return BBRStatus{}, fmt.Errorf("读取拥塞控制算法失败：%w", err)
	}
	algo := strings.TrimSpace(string(algoBytes))
	var avail []string
	if availBytes, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control"); err == nil {
		avail = strings.Fields(string(availBytes))
	}
	return BBRStatus{
		Enabled:        algo == "bbr",
		Algo:           algo,
		AvailableAlgos: avail,
	}, nil
}

func (e *RealExecutor) setBBR(ctx context.Context, enabled bool) (BBRStatus, error) {
	if enabled {
		_, _ = runCmd(ctx, "modprobe", "tcp_bbr")
		content := "# Managed by VPS Hub\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n"
		if err := atomicWriteFile(bbrSysctlPath, []byte(content), 0o644); err != nil {
			return BBRStatus{}, fmt.Errorf("写入 BBR 持久化配置失败：%w", err)
		}
		if out, err := runCmd(ctx, "sysctl", "-p", bbrSysctlPath); err != nil {
			_ = os.Remove(bbrSysctlPath)
			_, _ = runCmd(ctx, "sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic")
			return BBRStatus{}, fmt.Errorf("应用 BBR 内核参数失败（当前内核可能不支持 BBR）：%s", out)
		}
	} else {
		_ = os.Remove(bbrSysctlPath)
		if out, err := runCmd(ctx, "sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"); err != nil {
			return BBRStatus{}, fmt.Errorf("关闭 BBR 失败：%s", out)
		}
	}
	return e.bbrStatus()
}

func (e *RealExecutor) swapStatus() (SwapStatus, error) {
	_, _, swapTotal, swapUsed := readMemSwap()
	pct := 0
	if swapTotal > 0 {
		pct = int(swapUsed * 100 / swapTotal)
	}
	var swapfileMB int64
	active := false
	if raw, err := os.ReadFile("/proc/swaps"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == swapFilePath {
				active = true
				if kb, err := strconv.ParseInt(fields[2], 10, 64); err == nil {
					swapfileMB = kb / 1024
				}
			}
		}
	}
	return SwapStatus{
		TotalMB:    swapTotal,
		UsedMB:     swapUsed,
		UsedPct:    pct,
		SwapfileMB: swapfileMB,
		Active:     active || swapTotal > 0,
	}, nil
}

func (e *RealExecutor) setSwap(ctx context.Context, p SwapSetParams) (SwapStatus, error) {
	sizeMB, err := resolveSwapPreset(p.Preset, p.SizeMB)
	if err != nil {
		return SwapStatus{}, err
	}
	if sizeMB == 0 {
		if isSwapFileActive() {
			if out, err := runCmd(ctx, "swapoff", swapFilePath); err != nil {
				return SwapStatus{}, fmt.Errorf("停用 Swap 失败（内存可能不足以容纳回迁数据）：%s", out)
			}
		}
		if err := os.Remove(swapFilePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return SwapStatus{}, fmt.Errorf("删除 %s 失败：%w", swapFilePath, err)
		}
		if err := updateFstabSwap(false); err != nil {
			return SwapStatus{}, fmt.Errorf("更新 /etc/fstab 失败：%w", err)
		}
		return e.swapStatus()
	}

	// Check free root disk space (require sizeMB + 256 MB headroom).
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		return SwapStatus{}, fmt.Errorf("检查根目录磁盘可用空间失败：%w", err)
	}
	freeMB := int64((st.Bavail * uint64(st.Bsize)) / (1024 * 1024))
	// Account for existing /swapfile size if we're replacing it.
	if info, err := os.Stat(swapFilePath); err == nil {
		freeMB += info.Size() / (1024 * 1024)
	}
	if freeMB < sizeMB+256 {
		return SwapStatus{}, fmt.Errorf("磁盘可用空间不足：当前可用约 %d MB，创建 %d MB Swap 需保留至少 256 MB 安全余量", freeMB, sizeMB)
	}

	if isSwapFileActive() {
		if out, err := runCmd(ctx, "swapoff", swapFilePath); err != nil {
			return SwapStatus{}, fmt.Errorf("调整前停用旧 Swap 失败：%s", out)
		}
	}
	tmpPath := swapFilePath + ".tmp"
	_ = os.Remove(tmpPath)
	if out, err := runCmd(ctx, "fallocate", "-l", fmt.Sprintf("%dM", sizeMB), tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		if ddOut, ddErr := runCmd(ctx, "dd", "if=/dev/zero", "of="+tmpPath, "bs=1M", fmt.Sprintf("count=%d", sizeMB), "status=none"); ddErr != nil {
			_ = os.Remove(tmpPath)
			return SwapStatus{}, fmt.Errorf("分配 Swap 文件空间失败：%s / %s", out, ddOut)
		}
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return SwapStatus{}, fmt.Errorf("设置 Swap 文件权限失败：%w", err)
	}
	if out, err := runCmd(ctx, "mkswap", tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return SwapStatus{}, fmt.Errorf("格式化 Swap 失败：%s", out)
	}
	if err := os.Rename(tmpPath, swapFilePath); err != nil {
		_ = os.Remove(tmpPath)
		return SwapStatus{}, fmt.Errorf("启用 Swap 文件落位失败：%w", err)
	}
	if out, err := runCmd(ctx, "swapon", swapFilePath); err != nil {
		return SwapStatus{}, fmt.Errorf("激活 Swap 失败：%s", out)
	}
	if err := updateFstabSwap(true); err != nil {
		return SwapStatus{}, fmt.Errorf("写入 /etc/fstab 开机自动挂载失败：%w", err)
	}
	return e.swapStatus()
}

func resolveSwapPreset(preset string, customMB int64) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "1g", "1gb":
		return 1024, nil
	case "2g", "2gb":
		return 2048, nil
	case "4g", "4gb":
		return 4096, nil
	case "off", "0", "disable":
		return 0, nil
	case "custom":
		if customMB < 128 || customMB > 16384 {
			return 0, errors.New("自定义 Swap 大小必须在 128 MB 到 16384 MB（16 GB）之间")
		}
		return customMB, nil
	default:
		return 0, fmt.Errorf("不支持的 Swap 档位：%s", preset)
	}
}

func isSwapFileActive() bool {
	raw, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == swapFilePath {
			return true
		}
	}
	return false
}

func updateFstabSwap(enable bool) error {
	raw, err := os.ReadFile(fstabPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		fields := strings.Fields(trimmed)
		if len(fields) > 0 && fields[0] == swapFilePath {
			continue
		}
		kept = append(kept, line)
	}
	for len(kept) > 0 && kept[len(kept)-1] == "" {
		kept = kept[:len(kept)-1]
	}
	if enable {
		kept = append(kept, swapFilePath+" none swap sw 0 0")
	}
	out := strings.Join(kept, "\n") + "\n"
	return atomicWriteFile(fstabPath, []byte(out), 0o644)
}

func readMemSwap() (int64, int64, int64, int64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, 0
	}
	var memTotal, memAvail, swapTotal, swapFree int64
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			memTotal = v / 1024
		case "MemAvailable:":
			memAvail = v / 1024
		case "SwapTotal:":
			swapTotal = v / 1024
		case "SwapFree:":
			swapFree = v / 1024
		}
	}
	return memTotal, memTotal - memAvail, swapTotal, swapTotal - swapFree
}

func allowlistedServiceUnit(slug string) (string, string, int, error) {
	switch strings.ToLower(strings.TrimSpace(slug)) {
	case "vpshub":
		return "vpshub.service", "VPS Hub 面板", ReadPanelListenPort(), nil
	case "xray":
		return "xray.service", "Xray-core", 443, nil
	case "caddy":
		return "caddy.service", "Caddy", 8443, nil
	default:
		return "", "", 0, fmt.Errorf("未受管的服务标识：%s", slug)
	}
}

func (e *RealExecutor) serviceStatus(ctx context.Context, slug string) (ServiceStatus, error) {
	unit, displayName, port, err := allowlistedServiceUnit(slug)
	if err != nil {
		return ServiceStatus{}, err
	}
	out, err := runCmd(ctx, "systemctl", "show", "--property=ActiveState,SubState,UnitFileState,MainPID", unit)
	if err != nil {
		return ServiceStatus{Slug: slug, Name: displayName, Status: "stopped", Port: port, Detail: out}, nil
	}
	props := parseKeyValues(out)
	activeState := props["ActiveState"]
	unitState := props["UnitFileState"]
	pid, _ := strconv.Atoi(props["MainPID"])
	active := activeState == "active"
	enabled := unitState == "enabled"
	status := "stopped"
	if active {
		status = "running"
	} else if activeState == "failed" {
		status = "error"
	}
	rssMB := readPIDRSSMB(pid)
	version := readBinaryVersion(ctx, slug)
	detail := ""
	switch slug {
	case "xray":
		if active {
			status = "unconfigured"
			detail = "TCP 443 占端口待配置（尚未配置代理节点）"
		}
	case "caddy":
		detail = "127.0.0.1:8443（自动 HTTPS 已关闭）"
	case "vpshub":
		detail = fmt.Sprintf("HTTPS :%d", port)
	}
	return ServiceStatus{
		Slug:    slug,
		Name:    displayName,
		Version: version,
		Status:  status,
		Active:  active,
		Enabled: enabled,
		Port:    port,
		RSSMB:   rssMB,
		Detail:  detail,
	}, nil
}

func (e *RealExecutor) serviceAction(ctx context.Context, p ServiceActionParams) (ServiceStatus, func(), error) {
	unit, _, _, err := allowlistedServiceUnit(p.Slug)
	if err != nil {
		return ServiceStatus{}, nil, err
	}
	action := strings.ToLower(strings.TrimSpace(p.Action))
	switch action {
	case "start", "stop", "restart":
	default:
		return ServiceStatus{}, nil, fmt.Errorf("不支持的服务操作：%s", p.Action)
	}
	if p.Slug == "vpshub" && action == "stop" {
		return ServiceStatus{}, nil, errors.New("禁止从网页停止面板自身服务，以免无法恢复连接")
	}
	if p.Slug == "vpshub" && action == "restart" {
		st, _ := e.serviceStatus(ctx, p.Slug)
		hook := func() {
			time.Sleep(250 * time.Millisecond)
			c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, _ = runCmd(c, "systemctl", "restart", unit)
		}
		return st, hook, nil
	}
	if out, err := runCmd(ctx, "systemctl", action, unit); err != nil {
		return ServiceStatus{}, nil, fmt.Errorf("执行 systemctl %s %s 失败：%s", action, unit, out)
	}
	st, err := e.serviceStatus(ctx, p.Slug)
	return st, nil, err
}

func (e *RealExecutor) serviceLogs(ctx context.Context, p ServiceLogsParams) (ServiceLogsResult, error) {
	unit, _, _, err := allowlistedServiceUnit(p.Slug)
	if err != nil {
		return ServiceLogsResult{}, err
	}
	lines := p.Lines
	if lines <= 0 {
		lines = 200
	}
	if lines > 500 {
		lines = 500
	}
	out, err := runCmd(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
	if err != nil && out == "" {
		return ServiceLogsResult{}, fmt.Errorf("读取 %s 日志失败：%w", unit, err)
	}
	var result []string
	if out != "" {
		result = strings.Split(out, "\n")
	}
	return ServiceLogsResult{Slug: p.Slug, Lines: result}, nil
}

func readBinaryVersion(ctx context.Context, slug string) string {
	var bin string
	switch slug {
	case "vpshub":
		bin = "/opt/vpshub/vpshub"
	case "xray":
		bin = "/opt/vpshub/xray/xray"
	case "caddy":
		bin = "/opt/vpshub/caddy/caddy"
	default:
		return ""
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := runCmd(c, bin, "version")
	if err != nil || out == "" {
		return ""
	}
	first := strings.SplitN(out, "\n", 2)[0]
	fields := strings.Fields(first)
	switch slug {
	case "vpshub":
		if len(fields) >= 2 {
			return fields[1]
		}
	case "xray":
		if len(fields) >= 2 && fields[0] == "Xray" {
			return "v" + strings.TrimPrefix(fields[1], "v")
		}
	case "caddy":
		if len(fields) >= 1 {
			return fields[0]
		}
	}
	return ""
}

func readPIDRSSMB(pid int) float64 {
	if pid <= 0 {
		return 0
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseFloat(fields[1], 64)
				if err == nil {
					return float64(int((kb/1024.0)*10+0.5)) / 10
				}
			}
		}
	}
	return 0
}

func parseKeyValues(text string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

var listenPortRe = regexp.MustCompile(`--listen\s+\S+:(\d+)`)

// ReadPanelListenPort reads the panel port from /etc/systemd/system/vpshub.service.
func ReadPanelListenPort() int {
	raw, err := os.ReadFile(panelUnitPath)
	if err != nil {
		return 0
	}
	m := listenPortRe.FindStringSubmatch(string(raw))
	if len(m) == 2 {
		if p, err := strconv.Atoi(m[1]); err == nil {
			return p
		}
	}
	return 0
}

func detectSSHPort() int {
	if raw, err := os.ReadFile("/etc/ssh/sshd_config"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
				if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	return 22
}

func (e *RealExecutor) fwStatus(ctx context.Context) (FirewallStatus, error) {
	sshPort := detectSSHPort()
	panelPort := ReadPanelListenPort()
	st := FirewallStatus{
		Backend:   "none",
		Active:    false,
		SSHPort:   sshPort,
		PanelPort: panelPort,
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		st.Backend = "ufw"
		if out, err := runCmd(ctx, "ufw", "status"); err == nil && strings.Contains(out, "Status: active") {
			st.Active = true
		}
		return st, nil
	}
	if _, err := exec.LookPath("nft"); err == nil {
		st.Backend = "nftables"
		if out, err := runCmd(ctx, "nft", "list", "table", "inet", "vpshub"); err == nil && strings.TrimSpace(out) != "" {
			st.Active = true
		}
		return st, nil
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		st.Backend = "iptables"
		if out, err := runCmd(ctx, "iptables", "-S", "INPUT"); err == nil {
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "-A INPUT ") {
					st.Active = true
					break
				}
			}
		}
	}
	return st, nil
}

func (e *RealExecutor) fwApply(ctx context.Context, p FirewallApplyParams) (FirewallStatus, error) {
	sshPort := p.SSHPort
	if sshPort <= 0 {
		sshPort = detectSSHPort()
	}
	panelPort := p.PanelPort
	if panelPort <= 0 {
		panelPort = ReadPanelListenPort()
	}
	if err := ValidateFirewallRules(p.Rules, sshPort, panelPort); err != nil {
		return FirewallStatus{}, err
	}
	cur, err := e.fwStatus(ctx)
	if err != nil {
		return FirewallStatus{}, err
	}
	switch cur.Backend {
	case "ufw":
		// Ensure SSH and panel port are always explicitly allowed before applying changes.
		for _, mustPort := range uniquePorts(sshPort, panelPort) {
			if out, err := runCmd(ctx, "ufw", "allow", fmt.Sprintf("%d/tcp", mustPort)); err != nil {
				return FirewallStatus{}, fmt.Errorf("放行关键端口 %d 失败：%s", mustPort, out)
			}
		}
		for _, r := range p.Rules {
			if err := applyUFWRule(ctx, r); err != nil {
				return FirewallStatus{}, err
			}
		}
	case "nftables":
		var buf strings.Builder
		buf.WriteString("table inet vpshub {\n  chain input {\n    type filter hook input priority 0; policy accept;\n")
		for _, mustPort := range uniquePorts(sshPort, panelPort) {
			buf.WriteString(fmt.Sprintf("    tcp dport %d accept\n", mustPort))
		}
		for _, r := range p.Rules {
			if line := formatNFTRule(r); line != "" {
				buf.WriteString("    " + line + "\n")
			}
		}
		buf.WriteString("  }\n}\n")
		tmp := "/run/vpshub/nft-vpshub.conf"
		_ = os.MkdirAll(filepath.Dir(tmp), 0o755)
		if err := os.WriteFile(tmp, []byte(buf.String()), 0o600); err != nil {
			return FirewallStatus{}, err
		}
		defer os.Remove(tmp)
		if out, err := runCmd(ctx, "nft", "-c", "-f", tmp); err != nil {
			return FirewallStatus{}, fmt.Errorf("防火墙规则语法检查失败：%s", out)
		}
		_, _ = runCmd(ctx, "nft", "delete", "table", "inet", "vpshub")
		if out, err := runCmd(ctx, "nft", "-f", tmp); err != nil {
			return FirewallStatus{}, fmt.Errorf("应用 nftables 规则失败：%s", out)
		}
	default:
		// No active firewall manager installed; rules remain persisted in SQLite for anti-lockout tracking.
	}
	return e.fwStatus(ctx)
}

func applyUFWRule(ctx context.Context, r FirewallRule) error {
	verb := "allow"
	if r.Action == "deny" {
		verb = "deny"
	}
	protos := []string{r.Proto}
	if r.Proto == "tcp+udp" {
		protos = []string{"tcp", "udp"}
	}
	for _, pr := range protos {
		spec := fmt.Sprintf("%s/%s", strings.ReplaceAll(r.PortRange, "-", ":"), pr)
		if out, err := runCmd(ctx, "ufw", verb, spec); err != nil {
			return fmt.Errorf("ufw %s %s 失败：%s", verb, spec, out)
		}
	}
	return nil
}

func formatNFTRule(r FirewallRule) string {
	act := "accept"
	if r.Action == "deny" {
		act = "drop"
	}
	portExpr := strings.ReplaceAll(r.PortRange, ":", "-")
	switch r.Proto {
	case "tcp":
		return fmt.Sprintf("tcp dport %s %s", portExpr, act)
	case "udp":
		return fmt.Sprintf("udp dport %s %s", portExpr, act)
	case "tcp+udp":
		return fmt.Sprintf("meta l4proto { tcp, udp } th dport %s %s", portExpr, act)
	default:
		return ""
	}
}

func uniquePorts(ports ...int) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range ports {
		if p > 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func (e *RealExecutor) setPanelEndpoint(ctx context.Context, p PanelEndpointParams) (any, func(), error) {
	if p.ListenPort < 10000 || p.ListenPort > 65535 || p.ListenPort == 80 || p.ListenPort == 443 || p.ListenPort == 8443 {
		return nil, nil, errors.New("面板端口必须在 10000–65535 之间，且不能使用 80/443/8443")
	}
	curPort := ReadPanelListenPort()
	if curPort != p.ListenPort {
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", p.ListenPort))
		if err != nil {
			return nil, nil, fmt.Errorf("目标端口 %d 已被占用或不可绑定：%w", p.ListenPort, err)
		}
		_ = ln.Close()
		raw, err := os.ReadFile(panelUnitPath)
		if err != nil {
			return nil, nil, fmt.Errorf("读取 %s 失败：%w", panelUnitPath, err)
		}
		updated := listenPortRe.ReplaceAllString(string(raw), fmt.Sprintf("--listen 0.0.0.0:%d", p.ListenPort))
		if updated == string(raw) {
			return nil, nil, errors.New("无法定位 systemd 单元中的 --listen 参数")
		}
		if err := atomicWriteFile(panelUnitPath, []byte(updated), 0o644); err != nil {
			return nil, nil, fmt.Errorf("更新 systemd 单元失败：%w", err)
		}
		if out, err := runCmd(ctx, "systemctl", "daemon-reload"); err != nil {
			_ = atomicWriteFile(panelUnitPath, raw, 0o644)
			_, _ = runCmd(ctx, "systemctl", "daemon-reload")
			return nil, nil, fmt.Errorf("重载 systemd 失败（已回滚）：%s", out)
		}
		// Allow new port in active ufw if enabled.
		if cur, err := e.fwStatus(ctx); err == nil && cur.Active && cur.Backend == "ufw" {
			_, _ = runCmd(ctx, "ufw", "allow", fmt.Sprintf("%d/tcp", p.ListenPort))
		}
	}
	var hook func()
	if p.Restart || curPort != p.ListenPort {
		hook = func() {
			time.Sleep(1500 * time.Millisecond)
			c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, _ = runCmd(c, "systemctl", "restart", "vpshub.service")
		}
	}
	return map[string]any{"listen_port": p.ListenPort}, hook, nil
}

func (e *RealExecutor) openipStatus() OpenIPStatus {
	st, ok := sysinfo.ReadActiveOpenIP(sysinfo.OpenIPStatePath, time.Now())
	if !ok {
		return OpenIPStatus{Active: false}
	}
	rem := int((st.ExpiresAt - time.Now().Unix() + 59) / 60)
	if rem < 0 {
		rem = 0
	}
	return OpenIPStatus{
		Active:    true,
		BootID:    st.BootID,
		OpenedAt:  st.OpenedAt,
		ExpiresAt: st.ExpiresAt,
		Minutes:   st.Minutes,
		Remaining: rem,
	}
}

func (e *RealExecutor) setOpenIP(p OpenIPSetParams) (OpenIPStatus, error) {
	switch strings.ToLower(strings.TrimSpace(p.Action)) {
	case "off", "disable":
		if err := sysinfo.RemoveOpenIPState(sysinfo.OpenIPStatePath); err != nil {
			return OpenIPStatus{}, err
		}
		return OpenIPStatus{Active: false}, nil
	case "enable", "on":
		mins := p.Minutes
		if mins == 0 {
			mins = 30
		}
		if mins < 1 || mins > 1440 {
			return OpenIPStatus{}, errors.New("临时开放时长必须在 1–1440 分钟之间")
		}
		now := time.Now()
		state := sysinfo.OpenIPState{
			BootID:    sysinfo.ReadBootID(),
			OpenedAt:  now.Unix(),
			ExpiresAt: now.Add(time.Duration(mins) * time.Minute).Unix(),
			Minutes:   mins,
		}
		if err := sysinfo.WriteOpenIPState(sysinfo.OpenIPStatePath, state); err != nil {
			return OpenIPStatus{}, err
		}
		return OpenIPStatus{
			Active:    true,
			BootID:    state.BootID,
			OpenedAt:  state.OpenedAt,
			ExpiresAt: state.ExpiresAt,
			Minutes:   mins,
			Remaining: mins,
		}, nil
	default:
		return OpenIPStatus{}, fmt.Errorf("不支持的 openip 操作：%s", p.Action)
	}
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".vpshub.tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
