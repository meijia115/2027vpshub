package installer

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
)

const (
	testReleaseVersion = "0.5.0-m5.7"
	testXrayVersion    = "v26.11.9"
	testCaddyVersion   = "v2.11.9"
)

type recordedCall struct {
	name  string
	args  []string
	stdin string
}

type chownRecord struct {
	path string
	uid  int
	gid  int
}

type fakeHost struct {
	root                string
	releaseVersion      string
	goos                string
	goarch              string
	euid                int
	systemd             bool
	occupied            map[int]bool
	users               map[string]int
	groups              map[string]int
	nextID              int
	chowns              []chownRecord
	healthFailures      int
	alwaysFailHealth    bool
	healthCalls         int
	healthPEM           []byte
	checkedPort         int
	listeners           map[string][]SocketListener
	listenerErrors      map[string]error
	publicIP            string
	publicIPErr         error
	localIPs            []string
	firewall            []string
	now                 float64
	sleeps              []float64
	missingTools        map[string]bool
	fail                map[string]error
	partialInit         bool
	leaveGroupOnUserdel bool
	calls               []recordedCall
	xrayArchivePath     string
	xrayFilename        string
	xraySHA256          string
	xraySize            int64
	xrayVersion         string
	xrayVersionOutput   string
	caddyArchivePath    string
	caddyFilename       string
	caddySHA256         string
	caddySize           int64
	caddyVersion        string
	caddyVersionOutput  string
}

type fakeOps struct{ h *fakeHost }
type fakeRunner struct{ h *fakeHost }

func (h *fakeHost) rootPath(abs string) string {
	return filepath.Join(h.root, filepath.FromSlash(strings.TrimPrefix(abs, "/")))
}

func (h *fakeHost) nowValue() float64 {
	if h.now == 0 {
		h.now = float64(time.Now().UnixNano()) / 1e9
	}
	return h.now
}

func (o *fakeOps) GOOS() string   { return o.h.goos }
func (o *fakeOps) GOARCH() string { return o.h.goarch }
func (o *fakeOps) EUID() int      { return o.h.euid }

func (o *fakeOps) SystemdAvailable() bool { return o.h.systemd }

func (o *fakeOps) PortAvailable(port int) error {
	if o.h.occupied[port] {
		return errors.New("address already in use")
	}
	return nil
}

func (o *fakeOps) PortOwner(port int) string {
	if o.h.occupied[port] {
		return "nginx (PID 4242)"
	}
	return ""
}

func (o *fakeOps) LookupUser(name string) (int, int, bool, error) {
	uid, exists := o.h.users[name]
	if !exists {
		return 0, 0, false, nil
	}
	gid := uid
	if groupID, ok := o.h.groups[name]; ok {
		gid = groupID
	}
	return uid, gid, true, nil
}

func (o *fakeOps) LookupGroup(name string) (int, bool, error) {
	gid, exists := o.h.groups[name]
	return gid, exists, nil
}

func (o *fakeOps) Chown(path string, uid int, gid int) error {
	o.h.chowns = append(o.h.chowns, chownRecord{path: path, uid: uid, gid: gid})
	return nil
}

func (o *fakeOps) CheckHealth(_ context.Context, port int, certPEM []byte) error {
	o.h.healthCalls++
	o.h.checkedPort = port
	o.h.healthPEM = append([]byte(nil), certPEM...)
	if o.h.alwaysFailHealth || o.h.healthCalls <= o.h.healthFailures {
		return errors.New("模拟 /healthz 尚未就绪")
	}
	return nil
}

func (o *fakeOps) ServiceListeners(_ context.Context, unit string) ([]SocketListener, error) {
	if err := o.h.listenerErrors[unit]; err != nil {
		return nil, err
	}
	if listeners, exists := o.h.listeners[unit]; exists {
		return append([]SocketListener(nil), listeners...), nil
	}
	switch unit {
	case unitName:
		if o.h.checkedPort == 0 {
			return nil, errors.New("模拟面板尚未报告监听端口")
		}
		return []SocketListener{{Network: "tcp", Address: "0.0.0.0", Port: o.h.checkedPort}}, nil
	case xrayUnitName:
		return []SocketListener{{Network: "tcp", Address: "0.0.0.0", Port: 443}}, nil
	case caddyUnitName:
		return []SocketListener{{Network: "tcp", Address: "127.0.0.1", Port: 8443}}, nil
	}
	return nil, fmt.Errorf("模拟未知服务 %s", unit)
}

func (o *fakeOps) ProbePublicIP(_ context.Context) (string, error) {
	if o.h.publicIPErr != nil {
		return "", o.h.publicIPErr
	}
	return o.h.publicIP, nil
}

func (o *fakeOps) LocalIPs() []string { return append([]string(nil), o.h.localIPs...) }

func (o *fakeOps) FirewallHints(_ context.Context) []string {
	return append([]string(nil), o.h.firewall...)
}

func (o *fakeOps) NologinPath() string { return "/usr/sbin/nologin" }

func (o *fakeOps) Now() (float64, error) { return o.h.nowValue(), nil }

func (o *fakeOps) Sleep(_ context.Context, seconds float64) error {
	o.h.sleeps = append(o.h.sleeps, seconds)
	o.h.now += seconds
	return nil
}

func (o *fakeOps) Random() io.Reader { return cryptorand.Reader }

func (r *fakeRunner) LookPath(name string) (string, error) {
	if r.h.missingTools[name] {
		return "", errors.New("not found")
	}
	return "/fake/bin/" + name, nil
}

func (r *fakeRunner) Run(_ context.Context, stdin string, name string, args ...string) (CommandResult, error) {
	h := r.h
	h.calls = append(h.calls, recordedCall{name: name, args: append([]string(nil), args...), stdin: stdin})
	fail := func(key string) (CommandResult, error) {
		if err := h.fail[key]; err != nil {
			return CommandResult{Stderr: "模拟失败：" + key, ExitCode: 1}, err
		}
		return CommandResult{}, nil
	}
	base := filepath.Base(name)
	switch base {
	case "useradd":
		if failedErr := h.fail["useradd"]; failedErr != nil {
			return CommandResult{Stderr: "useradd 模拟失败", ExitCode: 1}, failedErr
		}
		username := args[len(args)-1]
		h.nextID++
		h.users[username] = h.nextID
		h.groups[username] = h.nextID
		return CommandResult{}, nil
	case "userdel":
		if failedErr := h.fail["userdel"]; failedErr != nil {
			return CommandResult{Stderr: "userdel 模拟失败", ExitCode: 1}, failedErr
		}
		username := args[len(args)-1]
		delete(h.users, username)
		if !h.leaveGroupOnUserdel {
			delete(h.groups, username)
		}
		return CommandResult{}, nil
	case "groupdel":
		if failedErr := h.fail["groupdel"]; failedErr != nil {
			return CommandResult{Stderr: "groupdel 模拟失败", ExitCode: 1}, failedErr
		}
		delete(h.groups, args[len(args)-1])
		return CommandResult{}, nil
	case "openssl":
		if _, err := fail("openssl"); err != nil {
			return CommandResult{Stderr: "openssl 模拟失败", ExitCode: 1}, err
		}
		if err := writeFakeCertificate(args, time.Unix(int64(h.nowValue()), 0)); err != nil {
			return CommandResult{Stderr: err.Error(), ExitCode: 1}, err
		}
		return CommandResult{}, nil
	case "systemctl":
		action := ""
		if len(args) > 0 {
			action = args[0]
		}
		if _, err := fail("systemctl " + strings.Join(args, " ")); err != nil {
			return CommandResult{Stderr: "模拟失败：systemctl " + strings.Join(args, " "), ExitCode: 1}, err
		}
		if _, err := fail("systemctl " + action); err != nil {
			return CommandResult{Stderr: "systemctl 模拟失败：" + action, ExitCode: 1}, err
		}
		if _, err := fail("systemctl"); err != nil {
			return CommandResult{Stderr: "systemctl 模拟失败", ExitCode: 1}, err
		}
		return CommandResult{}, nil
	}
	if len(args) > 0 && args[0] == "version" {
		if _, err := fail("version"); err != nil {
			return CommandResult{Stderr: "version 模拟失败", ExitCode: 1}, err
		}
		switch filepath.Base(name) {
		case "xray":
			output := h.xrayVersionOutput
			if output == "" {
				output = fmt.Sprintf("Xray %s (test fake, linux/amd64)\nA unified platform for testing.\n", strings.TrimPrefix(h.xrayVersion, "v"))
			}
			return CommandResult{Stdout: output}, nil
		case "caddy":
			output := h.caddyVersionOutput
			if output == "" {
				output = fmt.Sprintf("%s h1:testfake\n", h.caddyVersion)
			}
			return CommandResult{Stdout: output}, nil
		default:
			return CommandResult{Stdout: fmt.Sprintf("vpshub %s (commit test, built test)\n", h.releaseVersion)}, nil
		}
	}
	if len(args) > 0 && args[0] == "init" {
		return h.fakeInit(args, stdin)
	}
	return CommandResult{}, fmt.Errorf("fake runner does not handle %s %v", name, args)
}

func (h *fakeHost) fakeInit(args []string, stdin string) (CommandResult, error) {
	dataRoot := ""
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "--data-dir" {
			dataRoot = h.rootPath(args[index+1])
		}
	}
	if dataRoot == "" {
		return CommandResult{Stderr: "missing --data-dir", ExitCode: 2}, errors.New("missing data dir")
	}
	create := func() error {
		if err := os.Mkdir(dataRoot, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dataRoot, 0o700); err != nil {
			return err
		}
		for _, name := range []string{"panel.db", "master.key"} {
			path := filepath.Join(dataRoot, name)
			if err := os.WriteFile(path, []byte("fake-"+name), 0o600); err != nil {
				return err
			}
			if err := os.Chmod(path, 0o600); err != nil {
				return err
			}
		}
		return nil
	}
	if err := h.fail["init"]; err != nil {
		if h.partialInit {
			_ = create()
		}
		return CommandResult{Stderr: "init 模拟失败", ExitCode: 1}, err
	}
	if err := create(); err != nil {
		return CommandResult{Stderr: err.Error(), ExitCode: 1}, err
	}
	return CommandResult{Stdout: "VPS Hub 管理员初始化完成。\n"}, nil
}

func writeFakeCertificate(args []string, now time.Time) error {
	var keyPath, certPath, san string
	for index := 0; index < len(args); index++ {
		switch args[index] {
		case "-keyout":
			if index+1 < len(args) {
				keyPath = args[index+1]
			}
		case "-out":
			if index+1 < len(args) {
				certPath = args[index+1]
			}
		case "-addext":
			if index+1 < len(args) && strings.HasPrefix(args[index+1], "subjectAltName=") {
				san = strings.TrimPrefix(args[index+1], "subjectAltName=")
			}
		}
	}
	if keyPath == "" || certPath == "" {
		return errors.New("fake openssl: missing keyout/out")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "VPS Hub Panel"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(certificateDays * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	for _, item := range strings.Split(san, ",") {
		if strings.HasPrefix(item, "IP:") {
			ip := net.ParseIP(strings.TrimPrefix(item, "IP:"))
			if ip == nil {
				return fmt.Errorf("fake openssl: bad SAN IP %q", item)
			}
			template.IPAddresses = append(template.IPAddresses, ip)
		} else if strings.HasPrefix(item, "DNS:") {
			template.DNSNames = append(template.DNSNames, strings.TrimPrefix(item, "DNS:"))
		}
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func newHarness(t *testing.T) *fakeHost {
	t.Helper()
	root := t.TempDir()
	h := &fakeHost{
		root:           root,
		releaseVersion: testReleaseVersion,
		goos:           "linux",
		goarch:         "amd64",
		euid:           0,
		systemd:        true,
		occupied:       map[int]bool{},
		users:          map[string]int{},
		groups:         map[string]int{},
		nextID:         999,
		publicIP:       "203.0.113.10",
		localIPs:       []string{"10.0.0.5", "fd00::5"},
		missingTools:   map[string]bool{},
		fail:           map[string]error{},
		listeners:      map[string][]SocketListener{},
		listenerErrors: map[string]error{},
		xrayVersion:    testXrayVersion,
		caddyVersion:   testCaddyVersion,
	}
	for _, dir := range []string{"etc/systemd/system", "etc", "opt", "var/lib", "run/systemd/system"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	h.writeFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n")
	h.writeFile("/keep.txt", "unrelated-preexisting-file")
	h.buildTestRuntimeArchives(t)
	return h
}

func (h *fakeHost) writeFile(rel, content string) {
	path := h.rootPath(rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		panic(err)
	}
}

func makeSourceBinary(t *testing.T, content string) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vpshub-source")
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write source binary: %v", err)
	}
	digest := sha256.Sum256([]byte(content))
	return path, hex.EncodeToString(digest[:])
}

func (h *fakeHost) buildTestRuntimeArchives(t *testing.T) {
	t.Helper()
	dir := h.rootPath("/test-fixtures")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir fixtures: %v", err)
	}
	xrayName := fmt.Sprintf("xray-%s-linux-%s.zip", h.xrayVersion, h.goarch)
	xrayPath := filepath.Join(dir, xrayName)
	h.writeTestZip(t, xrayPath, []testArchiveMember{
		{"xray", 0o755, []byte("fake official xray binary bytes\n")},
		{"geoip.dat", 0o644, []byte("fake geoip database\n")},
		{"geosite.dat", 0o644, []byte("fake geosite database\n")},
		{"LICENSE", 0o644, []byte("fake Xray MPL-2.0 license fixture\n")},
		{"README.md", 0o644, []byte("ignored xray readme fixture\n")},
	})
	h.xrayArchivePath, h.xrayFilename, h.xraySize, h.xraySHA256 = archiveFacts(t, xrayPath)

	caddyName := fmt.Sprintf("caddy-%s-linux-%s.tar.gz", h.caddyVersion, h.goarch)
	caddyPath := filepath.Join(dir, caddyName)
	h.writeTestTarGz(t, caddyPath, []testArchiveMember{
		{"LICENSE", 0o644, []byte("fake Caddy Apache-2.0 license fixture\n")},
		{"README.md", 0o644, []byte("ignored caddy readme fixture\n")},
		{"caddy", 0o755, []byte("fake official caddy binary bytes\n")},
	})
	h.caddyArchivePath, h.caddyFilename, h.caddySize, h.caddySHA256 = archiveFacts(t, caddyPath)
}

type testArchiveMember struct {
	name string
	mode os.FileMode
	data []byte
}

func (h *fakeHost) writeTestZip(t *testing.T, path string, members []testArchiveMember) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create test zip: %v", err)
	}
	writer := zip.NewWriter(file)
	for _, member := range members {
		header := &zip.FileHeader{Name: member.name, Method: zip.Deflate}
		header.SetMode(member.mode)
		entry, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatalf("create zip member: %v", err)
		}
		if _, err := entry.Write(member.data); err != nil {
			t.Fatalf("write zip member: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
}

func (h *fakeHost) writeTestTarGz(t *testing.T, path string, members []testArchiveMember) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create test tar.gz: %v", err)
	}
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	for _, member := range members {
		header := &tar.Header{Name: member.name, Mode: int64(member.mode.Perm()), Size: int64(len(member.data)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write(member.data); err != nil {
			t.Fatalf("write tar member: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close tar.gz: %v", err)
	}
}

func archiveFacts(t *testing.T, path string) (string, string, int64, string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture archive: %v", err)
	}
	digest := sha256.Sum256(data)
	return path, filepath.Base(path), int64(len(data)), hex.EncodeToString(digest[:])
}

func (h *fakeHost) installer(source, digest, input string, out io.Writer) *Installer {
	return New(Options{
		Root:              h.root,
		BinaryPath:        source,
		BinarySHA256:      digest,
		ReleaseVersion:    h.releaseVersion,
		In:                strings.NewReader(input),
		Out:               out,
		Color:             false,
		AllowNonTTYSecret: true,
		Ops:               &fakeOps{h: h},
		Runner:            &fakeRunner{h: h},
		XrayArchivePath:   h.xrayArchivePath,
		XrayFilename:      h.xrayFilename,
		XraySHA256:        h.xraySHA256,
		XraySize:          h.xraySize,
		XrayVersion:       h.xrayVersion,
		CaddyArchivePath:  h.caddyArchivePath,
		CaddyFilename:     h.caddyFilename,
		CaddySHA256:       h.caddySHA256,
		CaddySize:         h.caddySize,
		CaddyVersion:      h.caddyVersion,
	})
}

func (h *fakeHost) managedPaths() []string {
	return []string{
		h.rootPath(programDir), h.rootPath(dataDir), h.rootPath(etcDir),
		h.rootPath(unitPath), h.rootPath(tlsDir),
		h.rootPath(xrayPackageDir), h.rootPath(xrayBinaryPath),
		h.rootPath(xrayPackageDir + "/LICENSE"), h.rootPath(xrayConfigDir), h.rootPath(xrayConfigPath),
		h.rootPath(xrayUnitPath), h.rootPath(caddyPackageDir), h.rootPath(caddyBinaryPath),
		h.rootPath(caddyPackageDir + "/LICENSE"), h.rootPath(caddyConfigDir), h.rootPath(caddyConfigPath),
		h.rootPath(caddyUnitPath),
	}
}

func (h *fakeHost) assertNoManagedState(t *testing.T) {
	t.Helper()
	for _, path := range h.managedPaths() {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("managed path was not removed: %s (err=%v)", path, err)
		}
	}
	for _, name := range []string{serviceUser, xrayServiceName, caddyServiceName} {
		if _, exists := h.users[name]; exists {
			t.Errorf("service user %s still exists after rollback", name)
		}
		if _, exists := h.groups[name]; exists {
			t.Errorf("service group %s still exists after rollback", name)
		}
	}
	keep := h.rootPath("/keep.txt")
	if data, err := os.ReadFile(keep); err != nil || string(data) != "unrelated-preexisting-file" {
		t.Errorf("unrelated pre-existing file was changed or removed: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(h.rootPath(unitDir)); err != nil {
		t.Errorf("shared systemd directory was removed: %v", err)
	}
}

func TestParseOSReleaseAndDistroGate(t *testing.T) {
	id, version, err := parseOSRelease("# comment\nID=ubuntu\nVERSION_ID=\"24.04\"\n")
	if err != nil || id != "ubuntu" || version != "24.04" {
		t.Fatalf("parse ubuntu: id=%q version=%q err=%v", id, version, err)
	}
	id, version, err = parseOSRelease("ID='debian'\nVERSION_ID='12'\n")
	if err != nil || id != "debian" || version != "12" {
		t.Fatalf("parse debian: id=%q version=%q err=%v", id, version, err)
	}
	if _, _, err := parseOSRelease("ID=ubuntu\n"); err == nil {
		t.Fatal("missing VERSION_ID must fail")
	}
	for _, tc := range []struct {
		id, version string
		ok          bool
	}{
		{"debian", "12", true}, {"debian", "13", true}, {"debian", "11", false},
		{"ubuntu", "24.04", true}, {"ubuntu", "24.10", true}, {"ubuntu", "26.04", true},
		{"ubuntu", "22.04", false}, {"ubuntu", "24.03", false}, {"fedora", "40", false},
		{"debian", "bookworm", false},
	} {
		err := checkDistro(tc.id, tc.version)
		if (err == nil) != tc.ok {
			t.Errorf("checkDistro(%q,%q) err=%v, want ok=%v", tc.id, tc.version, err, tc.ok)
		}
	}
}

func TestPreflightRejectsBadEnvironmentAndExistingInstall(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*fakeHost)
		want   string
	}{
		{"non-root", func(h *fakeHost) { h.euid = 1000 }, "root"},
		{"wrong-os", func(h *fakeHost) { h.goos = "windows" }, "Linux"},
		{"wrong-arch", func(h *fakeHost) { h.goarch = "386" }, "架构"},
		{"no-systemd", func(h *fakeHost) { h.systemd = false }, "systemd"},
		{"missing-openssl", func(h *fakeHost) { h.missingTools["openssl"] = true }, "openssl"},
		{"old-distro", func(h *fakeHost) {
			h.writeFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\n")
		}, "不在支持范围"},
		{"existing-data", func(h *fakeHost) { h.writeFile("/var/lib/vpshub/keep.bin", "old") }, "拒绝覆盖"},
		{"existing-user", func(h *fakeHost) { h.users[serviceUser] = 1001; h.groups[serviceUser] = 1001 }, "系统用户"},
		{"existing-xray-unit", func(h *fakeHost) { h.writeFile("/etc/systemd/system/xray.service", "old unit") }, "拒绝覆盖"},
		{"existing-caddy-unit", func(h *fakeHost) { h.writeFile("/etc/systemd/system/caddy.service", "old unit") }, "拒绝覆盖"},
		{"existing-xray-user", func(h *fakeHost) { h.users["xray"] = 1002; h.groups["xray"] = 1002 }, "系统用户"},
		{"occupied-443", func(h *fakeHost) { h.occupied[443] = true }, "端口 443"},
		{"occupied-8443", func(h *fakeHost) { h.occupied[8443] = true }, "端口 8443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.mutate(h)
			source, digest := makeSourceBinary(t, "panel")
			var out bytes.Buffer
			err := h.installer(source, digest, "", &out).Install(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Install error = %v, want substring %q", err, tc.want)
			}
			if len(h.calls) != 0 {
				t.Errorf("preflight failure ran modifying commands: %+v", h.calls)
			}
			if len(h.chowns) != 0 {
				t.Errorf("preflight failure changed ownership: %+v", h.chowns)
			}
			if tc.name == "existing-data" {
				if data, err := os.ReadFile(h.rootPath("/var/lib/vpshub/keep.bin")); err != nil || string(data) != "old" {
					t.Errorf("existing data changed: %q %v", data, err)
				}
			}
			if out.Len() != 0 {
				t.Errorf("prompts should not start after preflight failure; output=%q", out.String())
			}
		})
	}
}

func TestCollectConfigDefaultsAndValidation(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		h := newHarness(t)
		var out bytes.Buffer
		inst := h.installer("unused", "unused", "\n\n\n\n", &out)
		cfg, err := inst.collectConfig(context.Background())
		if err != nil {
			t.Fatalf("collectConfig: %v", err)
		}
		if cfg.port < randomPortMin || cfg.port > randomPortMax || h.occupied[cfg.port] {
			t.Errorf("default port = %d, want free random high port", cfg.port)
		}
		if len(cfg.entry) != 24 || strings.ContainsAny(cfg.entry, "/?# ") {
			t.Errorf("default entry = %q, want 24-character URL-safe random entry", cfg.entry)
		}
		if cfg.username != "admin" {
			t.Errorf("default username = %q, want admin", cfg.username)
		}
		if !cfg.autoPassword || len(cfg.password) != 24 {
			t.Errorf("auto password len=%d generated=%v, want 24 generated", len(cfg.password), cfg.autoPassword)
		}
		if err := auth.ValidatePassword(cfg.password, cfg.username); err != nil {
			t.Errorf("generated password fails M2 password policy: %v", err)
		}
		if strings.Contains(out.String(), cfg.password) {
			t.Error("password was echoed during prompts")
		}
		if !strings.Contains(out.String(), fmt.Sprintf("随机空闲端口 %d", cfg.port)) || !strings.Contains(out.String(), cfg.entry) {
			t.Errorf("default values were not clearly shown: %s", out.String())
		}
	})
	t.Run("manual-validation", func(t *testing.T) {
		h := newHarness(t)
		h.occupied[25000] = true
		input := strings.Join([]string{
			"443", "8443", "abc", "9999", "25000", "23456",
			"bad", "healthz", "/my-panel/",
			"A", "Alice",
			"short",
			"StrongPass!2026", "Different!2027",
			"StrongPass!2026", "StrongPass!2026",
		}, "\n") + "\n"
		var out bytes.Buffer
		inst := h.installer("unused", "unused", input, &out)
		cfg, err := inst.collectConfig(context.Background())
		if err != nil {
			t.Fatalf("collectConfig: %v\n%s", err, out.String())
		}
		if cfg.port != 23456 || cfg.entry != "my-panel" || cfg.username != "alice" ||
			cfg.password != "StrongPass!2026" || cfg.autoPassword {
			t.Errorf("unexpected config: %+v", cfg)
		}
		text := out.String()
		for _, want := range []string{"保留端口", "已被其他程序占用", "入口路径不符合要求", "用户名无效", "密码不符合要求", "两次输入的密码不一致"} {
			if !strings.Contains(text, want) {
				t.Errorf("output missing %q: %s", want, text)
			}
		}
		if strings.Contains(text, "StrongPass!2026") || strings.Contains(text, "Different!2027") {
			t.Error("manual password was echoed in prompts/validation output")
		}
	})
}

func TestInstallSuccessLayoutCardAndNoSecretAtRest(t *testing.T) {
	h := newHarness(t)
	h.firewall = []string{"ufw"}
	source, digest := makeSourceBinary(t, "verified-panel-binary-payload")
	input := "23456\nmy-panel-entry\nadmin\nStrongPass!2026\nStrongPass!2026\n"
	var out bytes.Buffer
	ctx := context.Background()
	if err := h.installer(source, digest, input, &out).Install(ctx); err != nil {
		t.Fatalf("Install: %v\noutput:\n%s", err, out.String())
	}
	if got, want := mustReadFile(t, h.rootPath(binaryPath)), "verified-panel-binary-payload"; got != want {
		t.Errorf("installed binary = %q, want %q", got, want)
	}
	if runtime.GOOS == "linux" {
		assertMode(t, h.rootPath(programDir), 0o755)
		assertMode(t, h.rootPath(binaryPath), 0o755)
		assertMode(t, h.rootPath(dataDir), 0o700)
		assertMode(t, h.rootPath(dataDir+"/panel.db"), 0o600)
		assertMode(t, h.rootPath(dataDir+"/master.key"), 0o600)
		assertMode(t, h.rootPath(etcDir), 0o755)
		assertMode(t, h.rootPath(tlsDir), 0o750)
		assertMode(t, h.rootPath(certPath), 0o644)
		assertMode(t, h.rootPath(keyPath), 0o640)
		assertMode(t, h.rootPath(unitPath), 0o644)
	}
	unit := mustReadFile(t, h.rootPath(unitPath))
	for _, want := range []string{
		"User=vpshub", "Group=vpshub", "Restart=on-failure", "RestartSec=5s",
		"StartLimitIntervalSec=300", "StartLimitBurst=5", "NoNewPrivileges=true",
		"ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true", "PrivateDevices=true",
		"CapabilityBoundingSet=\n", "AmbientCapabilities=\n", "UMask=0077",
		"ReadWritePaths=/var/lib/vpshub", "ReadOnlyPaths=/opt/vpshub /etc/vpshub",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "SystemCallFilter=@system-service",
		"MemoryMax=192M", "TasksMax=64", "LogRateLimitIntervalSec=30s", "LogRateLimitBurst=100",
		"[Install]\nWantedBy=multi-user.target",
		"ExecStart=/opt/vpshub/vpshub serve --data-dir /var/lib/vpshub --listen 0.0.0.0:23456 --tls-cert /etc/vpshub/tls/server.crt --tls-key /etc/vpshub/tls/server.key --shutdown-timeout 10s",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q:\n%s", want, unit)
		}
	}
	for _, want := range []string{
		"https://203.0.113.10:23456/my-panel-entry/",
		"管理员用户名： admin", "StrongPass!2026", "自签证书说明", "继续前往",
		"sudo systemctl status vpshub.service", "sudo systemctl restart vpshub.service",
		"sudo journalctl -u vpshub.service -n 50 --no-pager",
		"检测到可能启用了本机防火墙：ufw", "入站放行 TCP 23456",
		"公网是否可访问尚未验证", "curl -k https://<你的公网IP>:23456/healthz",
		"密码只显示一次", "安装器已退出，不会常驻运行",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("login card missing %q:\n%s", want, out.String())
		}
	}
	if strings.Count(out.String(), "StrongPass!2026") != 1 {
		t.Errorf("password should appear exactly once in the terminal output, got %d", strings.Count(out.String(), "StrongPass!2026"))
	}
	if h.healthCalls == 0 || !bytes.Equal(h.healthPEM, mustReadBytes(t, h.rootPath(certPath))) {
		t.Errorf("health check was not performed with the installed certificate (calls=%d)", h.healthCalls)
	}
	for _, record := range h.chowns {
		if record.path == h.rootPath(keyPath) || record.path == h.rootPath(tlsDir) {
			if record.uid != 0 || record.gid != h.groups[serviceUser] {
				t.Errorf("TLS ownership = %s uid=%d gid=%d, want root:%d", record.path, record.uid, record.gid, h.groups[serviceUser])
			}
		}
	}
	hasChown := func(path string, uid, gid int) bool {
		for _, record := range h.chowns {
			if record.path == path && record.uid == uid && record.gid == gid {
				return true
			}
		}
		return false
	}
	uid, gid := h.users[serviceUser], h.groups[serviceUser]
	for _, path := range []string{dataDir, dataDir + "/panel.db", dataDir + "/master.key"} {
		if !hasChown(h.rootPath(path), uid, gid) {
			t.Errorf("data path %s was not chowned to %d:%d", path, uid, gid)
		}
	}
	if !hasChown(h.rootPath(keyPath), 0, gid) || !hasChown(h.rootPath(tlsDir), 0, gid) {
		t.Errorf("TLS key/dir were not chowned to root:%d: %+v", gid, h.chowns)
	}
	seenCommands := make([]string, 0, len(h.calls))
	for _, call := range h.calls {
		joined := strings.Join(call.args, " ")
		if strings.Contains(joined, "StrongPass!2026") {
			t.Errorf("password leaked into a command argument: %s %s", call.name, joined)
		}
		seenCommands = append(seenCommands, strings.TrimSuffix(filepath.Base(call.name), ".exe")+" "+strings.Join(call.args, " "))
	}
	for _, want := range []string{"daemon-reload", "enable vpshub.service", "start vpshub.service", "is-active --quiet vpshub.service"} {
		found := false
		for _, call := range seenCommands {
			if strings.Contains(call, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing systemctl command %q in %v", want, seenCommands)
		}
	}
	initFound := false
	for _, call := range h.calls {
		if strings.HasSuffix(call.name, "vpshub") && len(call.args) > 0 && call.args[0] == "init" {
			initFound = true
			if call.stdin != "StrongPass!2026\n" {
				t.Errorf("init password was not passed exactly over stdin (len=%d)", len(call.stdin))
			}
			joined := strings.Join(call.args, " ")
			if strings.Contains(joined, "StrongPass!2026") || strings.Contains(joined, "--password ") {
				t.Errorf("init arguments contain a password: %s", joined)
			}
		}
	}
	if !initFound {
		t.Error("vpshub init was not invoked")
	}
	if err := filepath.WalkDir(h.root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte("StrongPass!2026")) {
			t.Errorf("plaintext password was written to %s", path)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk installed files: %v", err)
	}
}

func TestPublicIPFailureIsWarnedButInstallSucceeds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		localIPs []string
		wantURL  string
		wantNote string
	}{
		{"local-fallback", []string{"192.168.50.8"}, "https://192.168.50.8:", "未能自动确认公网 IP"},
		{"placeholder-fallback", nil, "https://<你的服务器公网IP>:", "未能自动确认公网 IP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.publicIPErr = errors.New("probe timeout")
			h.localIPs = tc.localIPs
			h.healthFailures = 2
			source, digest := makeSourceBinary(t, "panel")
			var out bytes.Buffer
			if err := h.installer(source, digest, "\n\n\n\n", &out).Install(context.Background()); err != nil {
				t.Fatalf("Install: %v\n%s", err, out.String())
			}
			if !strings.Contains(out.String(), tc.wantURL) || !strings.Contains(out.String(), tc.wantNote) {
				t.Errorf("login card did not use friendly IP fallback:\n%s", out.String())
			}
			if !strings.Contains(out.String(), "公网是否可访问尚未验证") || h.healthCalls < 3 {
				t.Errorf("health/public-network boundary warning missing (healthCalls=%d)", h.healthCalls)
			}
			if len(h.sleeps) == 0 {
				t.Error("health check did not retry after transient failures")
			}
			if _, err := os.Stat(h.rootPath(unitPath)); err != nil {
				t.Errorf("service unit missing after successful install: %v", err)
			}
		})
	}
}

func TestExistingDataRefusesWithoutTouchingIt(t *testing.T) {
	h := newHarness(t)
	h.writeFile("/var/lib/vpshub/panel.db", "existing-precious-db")
	h.writeFile("/var/lib/vpshub/master.key", "existing-precious-key")
	source, digest := makeSourceBinary(t, "panel")
	var out bytes.Buffer
	err := h.installer(source, digest, "23456\nmy-panel-entry\nadmin\nStrongPass!2026\nStrongPass!2026\n", &out).Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "拒绝覆盖") {
		t.Fatalf("Install err=%v, want refusal", err)
	}
	if len(h.calls) != 0 || len(h.chowns) != 0 {
		t.Errorf("existing install triggered modifying operations: calls=%+v chowns=%+v", h.calls, h.chowns)
	}
	if got := mustReadFile(t, h.rootPath("/var/lib/vpshub/panel.db")); got != "existing-precious-db" {
		t.Errorf("existing panel.db was changed: %q", got)
	}
	if got := mustReadFile(t, h.rootPath("/var/lib/vpshub/master.key")); got != "existing-precious-key" {
		t.Errorf("existing master.key was changed: %q", got)
	}
	if out.Len() != 0 {
		t.Errorf("should refuse before interactive prompts; output=%q", out.String())
	}
}

func TestRollbackOnFailures(t *testing.T) {
	cases := []struct {
		name       string
		configure  func(*fakeHost)
		want       string
		minDisable bool
	}{
		{"useradd-fails", func(h *fakeHost) { h.fail["useradd"] = errors.New("useradd failed") }, "创建专用无登录系统用户", false},
		{"openssl-fails", func(h *fakeHost) { h.fail["openssl"] = errors.New("openssl failed") }, "生成自签 HTTPS 证书失败", false},
		{"init-fails", func(h *fakeHost) { h.fail["init"] = errors.New("init failed") }, "初始化管理员与数据目录失败", false},
		{"init-leaves-partial-data", func(h *fakeHost) { h.fail["init"] = errors.New("init failed"); h.partialInit = true }, "初始化管理员与数据目录失败", false},
		{"start-fails", func(h *fakeHost) { h.fail["systemctl start"] = errors.New("start failed") }, "启动 VPS Hub 服务失败", true},
		{"health-times-out", func(h *fakeHost) { h.alwaysFailHealth = true }, "健康检查", true},
		{"is-active-fails", func(h *fakeHost) { h.fail["systemctl is-active"] = errors.New("inactive") }, "健康检查", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tc.configure(h)
			source, digest := makeSourceBinary(t, "panel")
			var out bytes.Buffer
			err := h.installer(source, digest, "23456\nmy-panel-entry\nadmin\nStrongPass!2026\nStrongPass!2026\n", &out).Install(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Install error = %v, want %q\noutput:\n%s", err, tc.want, out.String())
			}
			if strings.Contains(err.Error(), "回滚也有问题") {
				t.Errorf("rollback reported cleanup problems: %v", err)
			}
			h.assertNoManagedState(t)
			if tc.minDisable {
				found := false
				for _, call := range h.calls {
					if filepath.Base(call.name) == "systemctl" && len(call.args) >= 3 && call.args[0] == "disable" && call.args[1] == "--now" {
						found = true
					}
				}
				if !found {
					t.Errorf("rollback did not disable/stop the service; calls: %+v", h.calls)
				}
			}
			if tc.name == "start-fails" || tc.name == "health-times-out" || tc.name == "is-active-fails" {
				if tc.name == "health-times-out" && len(h.sleeps) == 0 {
					t.Error("health timeout did not poll with a delay")
				}
			}
			if strings.Contains(out.String(), "StrongPass!2026") {
				t.Error("failed install printed the password before a successful login card")
			}
		})
	}
}

func TestRollbackRemovesGroupAndReportsCleanupFailure(t *testing.T) {
	t.Run("group-left-by-userdel", func(t *testing.T) {
		h := newHarness(t)
		h.fail["openssl"] = errors.New("openssl failed")
		h.leaveGroupOnUserdel = true
		source, digest := makeSourceBinary(t, "panel")
		if err := h.installer(source, digest, "\n\n\n\n", &bytes.Buffer{}).Install(context.Background()); err == nil {
			t.Fatal("expected failure")
		}
		h.assertNoManagedState(t)
		foundGroupdel := false
		for _, call := range h.calls {
			if filepath.Base(call.name) == "groupdel" && len(call.args) == 1 && call.args[0] == serviceUser {
				foundGroupdel = true
			}
		}
		if !foundGroupdel {
			t.Error("rollback did not remove the dedicated group left by userdel")
		}
	})
	t.Run("cleanup-error-is-reported", func(t *testing.T) {
		h := newHarness(t)
		h.fail["openssl"] = errors.New("openssl failed")
		h.fail["userdel"] = errors.New("userdel failed")
		source, digest := makeSourceBinary(t, "panel")
		err := h.installer(source, digest, "\n\n\n\n", &bytes.Buffer{}).Install(context.Background())
		if err == nil || !strings.Contains(err.Error(), "回滚也有问题") || !strings.Contains(err.Error(), "userdel 模拟失败") {
			t.Fatalf("cleanup failure was not reported clearly: %v", err)
		}
	})
}

func TestBinaryVerificationRejectsMismatchBeforeChanges(t *testing.T) {
	for _, tc := range []struct {
		name    string
		digest  func(string) string
		version string
		want    string
	}{
		{"wrong-sha", func(string) string { return strings.Repeat("0", 64) }, testReleaseVersion, "SHA-256"},
		{"bad-sha-format", func(string) string { return "not-a-sha" }, testReleaseVersion, "SHA-256 格式"},
		{"wrong-version", func(actual string) string { return actual }, "0.3.0-m3.8", "版本不一致"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			source, digest := makeSourceBinary(t, "panel")
			var out bytes.Buffer
			inst := h.installer(source, tc.digest(digest), "\n\n\n\n", &out)
			inst.opts.ReleaseVersion = tc.version
			err := inst.Install(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Install error = %v, want %q", err, tc.want)
			}
			if len(h.users) != 0 || len(h.groups) != 0 || len(h.chowns) != 0 {
				t.Errorf("mismatched binary changed host state: users=%v groups=%v chowns=%v", h.users, h.groups, h.chowns)
			}
			for _, path := range h.managedPaths() {
				if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("mismatched binary created managed path %s", path)
				}
			}
		})
	}
}

func TestGeneratePasswordPolicy(t *testing.T) {
	seen := make(map[string]bool)
	for index := 0; index < 100; index++ {
		password, err := generatePassword(cryptorand.Reader)
		if err != nil {
			t.Fatalf("generatePassword: %v", err)
		}
		if len(password) != 24 {
			t.Fatalf("password len=%d, want 24", len(password))
		}
		if err := auth.ValidatePassword(password, "admin"); err != nil {
			t.Fatalf("generated password rejected by shared M2 policy: %v", err)
		}
		seen[password] = true
	}
	if len(seen) != 100 {
		t.Errorf("generated passwords were not unique: %d/100", len(seen))
	}
}

func TestPortValidationAndRandomSelection(t *testing.T) {
	for _, input := range []string{"80", "443", "8443", "9999", "65536", "0", "-1", "23456x", " 23456 "} {
		port, err := validatePortText(input)
		if input == " 23456 " {
			if err != nil || port != 23456 {
				t.Errorf("validatePortText(%q) = %d,%v", input, port, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("validatePortText(%q) unexpectedly accepted port %d", input, port)
		}
	}
	h := newHarness(t)
	for port := randomPortMin; port <= randomPortMax; port++ {
		if port%7 != 0 {
			h.occupied[port] = true
		}
	}
	inst := h.installer("unused", "unused", "", &bytes.Buffer{})
	for index := 0; index < 20; index++ {
		port, err := inst.randomFreePort()
		if err != nil {
			t.Fatalf("randomFreePort: %v", err)
		}
		if port < randomPortMin || port > randomPortMax || h.occupied[port] {
			t.Errorf("randomFreePort returned unavailable/out-of-range port %d", port)
		}
	}
	for port := randomPortMin; port <= randomPortMax; port++ {
		h.occupied[port] = true
	}
	if _, err := inst.randomFreePort(); err == nil {
		t.Error("randomFreePort should fail when all candidates are occupied")
	}
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	return string(mustReadBytes(t, path))
}

func mustReadBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Mode().Perm() != want {
		t.Errorf("mode %s = %04o, want %04o", path, info.Mode().Perm(), want)
	}
}
