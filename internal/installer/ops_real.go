package installer

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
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
