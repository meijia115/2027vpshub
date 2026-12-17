package installer

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	healthTimeoutSeconds = 30.0
	healthPollSeconds    = 0.5
)

type realRunner struct{}

func (realRunner) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

func (realRunner) Run(ctx context.Context, stdin string, name string, args ...string) (CommandResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_PAGER=cat", "PAGER=cat")
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	result := CommandResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
		} else {
			result.ExitCode = -1
		}
	}
	return result, err
}

type realOps struct {
	runner Runner
}

func newRealOps(runner Runner) Ops {
	return &realOps{runner: runner}
}

func (o *realOps) GOOS() string   { return runtime.GOOS }
func (o *realOps) GOARCH() string { return runtime.GOARCH }
func (o *realOps) EUID() int      { return os.Geteuid() }

func (o *realOps) SystemdAvailable() bool {
	info, err := os.Stat("/run/systemd/system")
	return err == nil && info.IsDir()
}

func (o *realOps) PortAvailable(port int) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	return listener.Close()
}

// PortOwner inspects /proc/net/tcp* and /proc/<pid>/fd to identify the process
// holding a listening socket on port (e.g. "apache2 (PID 1234)").
func (o *realOps) PortOwner(port int) string {
	targetHex := fmt.Sprintf(":%04X", port)
	inodes := make(map[string]struct{})
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(table)
		if err != nil {
			continue
		}
		for idx, line := range strings.Split(string(raw), "\n") {
			if idx == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "0A" {
				continue
			}
			if strings.HasSuffix(strings.ToUpper(fields[1]), targetHex) {
				inodes[fields[9]] = struct{}{}
			}
		}
	}
	if len(inodes) == 0 {
		return ""
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(fdDir + "/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if _, ok := inodes[inode]; ok {
				commBytes, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
				comm := strings.TrimSpace(string(commBytes))
				if comm == "" {
					comm = "unknown"
				}
				return fmt.Sprintf("%s (PID %d)", comm, pid)
			}
		}
	}
	return ""
}

func (o *realOps) LookupUser(name string) (int, int, bool, error) {
	entry, err := user.Lookup(name)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return 0, 0, false, nil
		}
		return 0, 0, false, err
	}
	uid, err := strconv.Atoi(entry.Uid)
	if err != nil {
		return 0, 0, false, fmt.Errorf("解析用户 %s 的 UID 失败", name)
	}
	gid, err := strconv.Atoi(entry.Gid)
	if err != nil {
		return 0, 0, false, fmt.Errorf("解析用户 %s 的 GID 失败", name)
	}
	return uid, gid, true, nil
}

func (o *realOps) LookupGroup(name string) (int, bool, error) {
	entry, err := user.LookupGroup(name)
	if err != nil {
		var unknown user.UnknownGroupError
		if errors.As(err, &unknown) {
			return 0, false, nil
		}
		return 0, false, err
	}
	gid, err := strconv.Atoi(entry.Gid)
	if err != nil {
		return 0, false, fmt.Errorf("解析用户组 %s 的 GID 失败", name)
	}
	return gid, true, nil
}

func (o *realOps) Chown(path string, uid int, gid int) error {
	return os.Chown(path, uid, gid)
}

func (o *realOps) CheckHealth(ctx context.Context, port int, certPEM []byte) error {
	cert, err := parseSingleCertificate(certPEM)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   2 * time.Second,
			KeepAlive: -1,
		}).DialContext,
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	url := "https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + "/healthz"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("健康检查返回 HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	if err != nil {
		return err
	}
	var health struct {
		Status  string `json:"status"`
		Service string `json:"service"`
	}
	if err := json.Unmarshal(body, &health); err != nil {
		return fmt.Errorf("健康检查响应不是预期 JSON")
	}
	if health.Status != "ok" || health.Service != "vpshub" {
		return fmt.Errorf("健康检查响应未确认 VPS Hub 就绪")
	}
	return nil
}

// ServiceListeners proves which sockets the unit's real MainPID holds by
// joining /proc/<pid>/fd socket inodes with the kernel TCP/UDP tables. Parsing
// systemctl or ss text would be weaker: it can name another process or miss a
// wildcard binding. Tests cover the parser directly and fake only this Ops edge.
func (o *realOps) ServiceListeners(ctx context.Context, unit string) ([]SocketListener, error) {
	result, err := o.runner.Run(ctx, "", "systemctl", "show", "--property=MainPID", "--value", unit)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 的 MainPID 失败：%s", unit, commandDetail(result, err))
	}
	pid, err := strconv.Atoi(strings.TrimSpace(result.Stdout))
	if err != nil || pid <= 0 {
		return nil, fmt.Errorf("%s 没有正在运行的主进程", unit)
	}
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 的套接字失败：%v", unit, err)
	}
	inodes := make(map[string]struct{})
	for _, entry := range fds {
		link, err := os.Readlink(fdDir + "/" + entry.Name())
		if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
			continue
		}
		inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = struct{}{}
	}
	if len(inodes) == 0 {
		return nil, fmt.Errorf("%s 的主进程没有持有套接字", unit)
	}
	var listeners []SocketListener
	for _, table := range []struct {
		path    string
		network string
		tcp     bool
	}{
		{"/proc/net/tcp", "tcp", true},
		{"/proc/net/tcp6", "tcp", true},
		{"/proc/net/udp", "udp", false},
		{"/proc/net/udp6", "udp", false},
	} {
		raw, err := os.ReadFile(table.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("读取内核套接字表 %s 失败：%v", table.path, err)
		}
		found, err := parseProcNetListeners(string(raw), inodes, table.network, table.tcp)
		if err != nil {
			return nil, fmt.Errorf("解析 %s 失败：%v", table.path, err)
		}
		listeners = append(listeners, found...)
	}
	sort.Slice(listeners, func(a, b int) bool {
		if listeners[a].Network != listeners[b].Network {
			return listeners[a].Network < listeners[b].Network
		}
		if listeners[a].Port != listeners[b].Port {
			return listeners[a].Port < listeners[b].Port
		}
		return listeners[a].Address < listeners[b].Address
	})
	return listeners, nil
}

// parseProcNetListeners returns only bound LISTEN sockets (or bound UDP
// endpoints) whose inode belongs to the process under inspection.
func parseProcNetListeners(table string, inodes map[string]struct{}, network string, tcp bool) ([]SocketListener, error) {
	var listeners []SocketListener
	seen := make(map[string]struct{})
	lines := strings.Split(table, "\n")
	for index, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || (index == 0 && strings.HasPrefix(line, "sl")) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return nil, fmt.Errorf("套接字表行字段不足")
		}
		if _, owned := inodes[fields[9]]; !owned {
			continue
		}
		if tcp && fields[3] != "0A" {
			continue
		}
		if !tcp {
			if fields[3] == "01" { // TCP_ESTABLISHED-style connected UDP socket, not a listener
				continue
			}
			remoteParts := strings.Split(fields[2], ":")
			if len(remoteParts) != 2 || strings.Trim(remoteParts[1], "0") != "" {
				continue
			}
		}
		localParts := strings.Split(fields[1], ":")
		if len(localParts) != 2 {
			return nil, fmt.Errorf("无效的本地套接字地址")
		}
		address, err := decodeProcAddress(localParts[0])
		if err != nil {
			return nil, err
		}
		portValue, err := strconv.ParseUint(localParts[1], 16, 16)
		if err != nil {
			return nil, fmt.Errorf("无效的本地端口：%w", err)
		}
		listener := SocketListener{Network: network, Address: address, Port: int(portValue)}
		key := fmt.Sprintf("%s|%s|%d", listener.Network, listener.Address, listener.Port)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func decodeProcAddress(raw string) (string, error) {
	bytesValue, err := hex.DecodeString(raw)
	if err != nil {
		return "", fmt.Errorf("无效的十六进制地址：%w", err)
	}
	switch len(bytesValue) {
	case 4:
		for left, right := 0, 3; left < right; left, right = left+1, right-1 {
			bytesValue[left], bytesValue[right] = bytesValue[right], bytesValue[left]
		}
		return net.IP(bytesValue).String(), nil
	case 16:
		// /proc/net/tcp6 stores each 32-bit word in host byte order.
		for offset := 0; offset < 16; offset += 4 {
			bytesValue[offset], bytesValue[offset+3] = bytesValue[offset+3], bytesValue[offset]
			bytesValue[offset+1], bytesValue[offset+2] = bytesValue[offset+2], bytesValue[offset+1]
		}
		return net.IP(bytesValue).String(), nil
	default:
		return "", fmt.Errorf("不支持的套接字地址长度 %d", len(bytesValue))
	}
}

func parseSingleCertificate(certPEM []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("证书文件不是 PEM 证书")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("证书文件包含多余内容")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析证书失败：%w", err)
	}
	return cert, nil
}

func (o *realOps) ProbePublicIP(ctx context.Context) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 2 * time.Second, KeepAlive: -1}
	transport := &http.Transport{
		Proxy:             nil,
		DialContext:       dialer.DialContext,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(probeCtx, http.MethodGet, "https://api.ipify.org", nil)
	if err != nil {
		return "", err
	}
	response, err := (&http.Client{Transport: transport, Timeout: 4 * time.Second}).Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("公网 IP 探测服务返回 HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64))
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(raw))
	ip := net.ParseIP(text).To4()
	if ip == nil || text != ip.String() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() {
		return "", errors.New("公网 IP 探测结果无效")
	}
	return text, nil
}

func (o *realOps) LocalIPs() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var ips []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				continue
			}
			text := ip.String()
			if _, exists := seen[text]; exists {
				continue
			}
			seen[text] = struct{}{}
			ips = append(ips, text)
		}
	}
	sort.Strings(ips)
	return ips
}

func (o *realOps) FirewallHints(ctx context.Context) []string {
	var hints []string
	probe := func(name string, args ...string) (string, bool) {
		if _, err := o.runner.LookPath(name); err != nil {
			return "", false
		}
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		result, err := o.runner.Run(callCtx, "", name, args...)
		return result.Stdout + "\n" + result.Stderr, err == nil
	}
	if out, ok := probe("ufw", "status"); ok && strings.Contains(out, "Status: active") {
		hints = append(hints, "ufw")
	}
	if out, ok := probe("firewall-cmd", "--state"); ok && strings.TrimSpace(out) == "running" {
		hints = append(hints, "firewalld")
	}
	if out, ok := probe("iptables", "-S", "INPUT"); ok {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "-A INPUT ") {
				hints = append(hints, "iptables/nftables")
				break
			}
		}
	}
	return hints
}

func (o *realOps) NologinPath() string {
	for _, path := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return "/bin/false"
}

func (o *realOps) Now() (float64, error) {
	return float64(time.Now().UnixNano()) / 1e9, nil
}

func (o *realOps) Sleep(ctx context.Context, seconds float64) error {
	delay := time.Duration(seconds * float64(time.Second))
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (o *realOps) Random() io.Reader {
	return cryptorand.Reader
}
