package installer

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/meijia115/2027vpshub/internal/auth"
)

const (
	programDir  = "/opt/vpshub"
	binaryPath  = programDir + "/vpshub"
	dataDir     = "/var/lib/vpshub"
	etcDir      = "/etc/vpshub"
	tlsDir      = etcDir + "/tls"
	certPath    = tlsDir + "/server.crt"
	keyPath     = tlsDir + "/server.key"
	unitDir     = "/etc/systemd/system"
	unitName    = "vpshub.service"
	unitPath    = unitDir + "/" + unitName
	serviceUser = "vpshub"
	serviceName = "vpshub"

	minPort         = 10000
	maxPort         = 65535
	randomPortMin   = 20000
	randomPortMax   = 60999
	certificateDays = 365
	maxInputBytes   = 4096
)

// Installer owns one first-install attempt. All mutable state is local to a
// call; the only file writes are below the configured root.
type Installer struct {
	root   string
	opts   Options
	ops    Ops
	runner Runner
	rand   io.Reader
}

type userConfig struct {
	port         int
	entry        string
	username     string
	password     string
	autoPassword bool
}

type installState struct {
	userCreated         bool
	optDirCreated       bool
	binaryInstalled     bool
	etcDirCreated       bool
	tlsDirCreated       bool
	dataDirCreated      bool
	runDirCreated       bool
	unitInstalled       bool
	unitEnabled         bool
	serviceStarted      bool
	ctlUnitInstalled    bool
	ctlSocketInstalled  bool
	ctlServiceInstalled bool
	ctlSocketEnabled    bool
	ctlSocketStarted    bool
	cliInstalled        []string
	xray                runtimeState
	caddy               runtimeState
}

type installResult struct {
	cfg            userConfig
	publicIP       string
	fallbackHost   string
	firewallHints  []string
	certificatePEM []byte
	xrayVersion    string
	caddyVersion   string
}

// New returns an installer with real Linux operations by default.
func New(opts Options) *Installer {
	if opts.Root == "" {
		opts.Root = "/"
	}
	if opts.In == nil {
		opts.In = strings.NewReader("")
	}
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	runner := opts.Runner
	if runner == nil {
		runner = realRunner{}
	}
	ops := opts.Ops
	if ops == nil {
		ops = newRealOps(runner)
	}
	random := ops.Random()
	if random == nil {
		random = cryptorand.Reader
	}
	return &Installer{
		root:   filepath.Clean(opts.Root),
		opts:   opts,
		ops:    ops,
		runner: runner,
		rand:   random,
	}
}

func (i *Installer) hostPath(abs string) string {
	clean := filepath.Clean("/" + abs)
	if i.root == string(filepath.Separator) {
		return clean
	}
	return filepath.Join(i.root, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
}

// Install performs preflight checks, Chinese prompts, deployment, verified
// local HTTPS health checking and the one-time login card. Any failure before
// commit triggers rollback of resources created by this call.
func (i *Installer) Install(ctx context.Context) (err error) {
	if ctx == nil {
		return errors.New("安装上下文无效")
	}
	if err := i.preflightEnv(ctx); err != nil {
		return err
	}
	handled, err := i.handleExistingInstall(ctx)
	if err != nil {
		return err
	}
	if handled {
		return nil
	}
	if err := i.preflightPorts(); err != nil {
		return err
	}
	cfg, err := i.collectConfig(ctx)
	if err != nil {
		return err
	}
	publicIP, _ := i.ops.ProbePublicIP(ctx)
	if ip := net.ParseIP(publicIP); ip == nil || ip.To4() == nil {
		publicIP = ""
	}
	localIPs := sanitizeIPs(i.ops.LocalIPs())
	fallbackHost := firstIPv4(localIPs)
	hints := i.ops.FirewallHints(ctx)
	i.printFirewallNotice(cfg.port, hints)
	expectedBinarySHA, err := i.verifyAndPrepareBinary(ctx)
	if err != nil {
		return err
	}

	state := &installState{}
	committed := false
	defer func() {
		if committed {
			return
		}
		if rollbackErr := i.rollback(state); rollbackErr != nil {
			if err != nil {
				err = fmt.Errorf("%v；回滚也有问题：%v", err, rollbackErr)
			} else {
				err = fmt.Errorf("安装失败，且回滚也有问题：%v", rollbackErr)
			}
		}
	}()
	var staged *stagedRuntime

	uid, gid, err := i.createServiceUser(ctx, state)
	if err != nil {
		return err
	}
	if err := i.installBinary(ctx, expectedBinarySHA, state); err != nil {
		return err
	}
	staged, err = i.stageRuntimeArchives(ctx)
	if err != nil {
		return err
	}
	// LIFO: this removes only our private staging tree before rollback tries
	// to remove /opt/vpshub, while the committed success path has already
	// removed it explicitly below.
	defer func() {
		if staged == nil {
			return
		}
		if cleanupErr := os.RemoveAll(staged.root); cleanupErr != nil {
			if err != nil {
				err = fmt.Errorf("%v；清理 Xray/Caddy 私有暂存目录也有问题：%v", err, cleanupErr)
			} else {
				err = fmt.Errorf("清理 Xray/Caddy 私有暂存目录失败：%v", cleanupErr)
			}
		}
	}()
	sanIPs := mergeIPs(publicIP, localIPs)
	certPEM, err := i.installCertificate(ctx, gid, sanIPs, state)
	if err != nil {
		return err
	}
	if err := i.initializeData(ctx, cfg, uid, gid, state); err != nil {
		return err
	}
	if err := i.installUnit(ctx, cfg.port, state); err != nil {
		return err
	}
	if err := i.installCtlUnits(ctx, state); err != nil {
		return err
	}
	if err := i.installCLIWrappers(state); err != nil {
		return err
	}
	xrayGID, err := i.createRuntimeUser(ctx, xrayServiceName, &state.xray.userCreated)
	if err != nil {
		return err
	}
	if err := i.installRuntimePackage(ctx, archiveXray, staged.xray, xrayGID, &state.xray); err != nil {
		return err
	}
	caddyGID, err := i.createRuntimeUser(ctx, caddyServiceName, &state.caddy.userCreated)
	if err != nil {
		return err
	}
	if err := i.installRuntimePackage(ctx, archiveCaddy, staged.caddy, caddyGID, &state.caddy); err != nil {
		return err
	}
	if err := i.startAndWaitHealthy(ctx, cfg.port, certPEM, state); err != nil {
		return err
	}
	if err := i.startCtlSocket(ctx, state); err != nil {
		return err
	}
	if err := i.startAndVerifyRuntime(ctx, archiveXray, &state.xray); err != nil {
		return err
	}
	if err := i.startAndVerifyRuntime(ctx, archiveCaddy, &state.caddy); err != nil {
		return err
	}
	if result, activeErr := i.runner.Run(ctx, "", "systemctl", "is-active", "--quiet", unitName); activeErr != nil {
		return fmt.Errorf("底座启动后复核面板服务失败：%s", commandDetail(result, activeErr))
	}
	if err := os.RemoveAll(staged.root); err != nil {
		return fmt.Errorf("清理 Xray/Caddy 私有暂存目录失败：%v", err)
	}
	committed = true
	i.printLoginCard(&installResult{
		cfg:            cfg,
		publicIP:       publicIP,
		fallbackHost:   fallbackHost,
		firewallHints:  hints,
		certificatePEM: certPEM,
		xrayVersion:    i.opts.XrayVersion,
		caddyVersion:   i.opts.CaddyVersion,
	})
	return nil
}

func (i *Installer) preflightEnv(ctx context.Context) error {
	if i.ops.GOOS() != "linux" {
		return errors.New("仅支持 Linux 目标机；当前系统不是 Linux，安装已中止")
	}
	if i.ops.EUID() != 0 {
		return errors.New("需要 root 权限才能安装系统服务；请使用 README 中带 sudo 的官方一条命令重新运行")
	}
	if i.ops.GOARCH() != "amd64" && i.ops.GOARCH() != "arm64" {
		return fmt.Errorf("不支持的 CPU 架构 %q；仅支持 amd64（x86_64）与 arm64（aarch64）", i.ops.GOARCH())
	}
	if !i.ops.SystemdAvailable() {
		return errors.New("未检测到正在运行的 systemd；本安装器只支持由 systemd 管理的 Debian 12+ 或 Ubuntu 24.04+ 主机")
	}
	for _, tool := range []string{"openssl", "useradd", "userdel", "groupdel", "systemctl"} {
		if _, err := i.runner.LookPath(tool); err != nil {
			return fmt.Errorf("缺少必要工具 %s；请先由系统管理员安装后再运行（未改动系统）", tool)
		}
	}
	releaseBytes, err := os.ReadFile(i.hostPath("/etc/os-release"))
	if err != nil {
		return errors.New("无法读取 /etc/os-release，不能确认系统版本；安装已中止")
	}
	id, version, err := parseOSRelease(string(releaseBytes))
	if err != nil {
		return fmt.Errorf("无法识别系统版本（%v）；仅支持 Debian 12+、Ubuntu 24.04+", err)
	}
	return checkDistro(id, version)
}

func (i *Installer) preflightPorts() error {
	for _, reserved := range []struct {
		port int
		role string
	}{
		{80, "Go HTTP 引导入口与 ACME 验证需要独占 TCP 80"},
		{443, "Xray 需要独占 TCP 443"},
		{8443, "Caddy 需要独占本机回环 8443"},
	} {
		if reserved.port == 80 && i.opts.AllowPort80InUse {
			continue
		}
		if err := i.ops.PortAvailable(reserved.port); err != nil {
			owner := i.ops.PortOwner(reserved.port)
			if owner != "" {
				return fmt.Errorf("端口 %d 已被进程 %s 占用（%s）；请先停止冲突服务后重试，安装器未改动系统", reserved.port, owner, reserved.role)
			}
			return fmt.Errorf("端口 %d 已被其他程序占用或当前无法绑定（%s）；请先停止冲突服务后重试，安装器未改动系统", reserved.port, reserved.role)
		}
	}
	return nil
}

func parseOSRelease(text string) (string, string, error) {
	var id, version string
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			if value[0] == '"' {
				if unquoted, err := strconv.Unquote(value); err == nil {
					value = unquoted
				} else {
					value = value[1 : len(value)-1]
				}
			} else {
				value = value[1 : len(value)-1]
			}
		}
		switch key {
		case "ID":
			id = strings.ToLower(value)
		case "VERSION_ID":
			version = value
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", err
	}
	if id == "" || version == "" {
		return "", "", errors.New("缺少 ID 或 VERSION_ID")
	}
	return id, version, nil
}

func parseNumericVersion(text string) (int, int, error) {
	parts := strings.Split(text, ".")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, errors.New("版本号格式不受支持")
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return 0, 0, errors.New("版本号不是数字")
	}
	minor := 0
	if len(parts) == 2 {
		minor, err = strconv.Atoi(parts[1])
		if err != nil || minor < 0 {
			return 0, 0, errors.New("版本号不是数字")
		}
	}
	return major, minor, nil
}

func checkDistro(id string, version string) error {
	major, minor, err := parseNumericVersion(version)
	if err != nil {
		return fmt.Errorf("无法识别系统版本 %s %q；仅支持 Debian 12+、Ubuntu 24.04+", id, version)
	}
	supported := false
	switch id {
	case "debian":
		supported = major >= 12
	case "ubuntu":
		supported = major > 24 || (major == 24 && minor >= 4)
	}
	if !supported {
		return fmt.Errorf("当前系统是 %s %s，不在支持范围内；仅支持 Debian 12+、Ubuntu 24.04+（未改动系统）", id, version)
	}
	return nil
}

func (i *Installer) checkExisting() error {
	for _, abs := range []string{programDir, dataDir, etcDir, unitPath, xrayUnitPath, caddyUnitPath} {
		if _, err := os.Lstat(i.hostPath(abs)); err == nil {
			return fmt.Errorf("检测到已有 VPS Hub 安装或遗留路径 %s。为保护原数据，安装器拒绝覆盖并未作任何改动；升级、覆盖重装和卸载向导属于后续版本", abs)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("无法检查 %s：%v；为安全起见已中止", abs, err)
		}
	}
	for _, name := range []string{serviceUser, xrayServiceName, caddyServiceName} {
		if _, _, exists, err := i.ops.LookupUser(name); err != nil {
			return fmt.Errorf("无法检查系统用户 %s：%v", name, err)
		} else if exists {
			return fmt.Errorf("检测到已有系统用户 %s。为保护原安装，安装器拒绝覆盖；升级与重装向导属于后续版本", name)
		}
		if _, exists, err := i.ops.LookupGroup(name); err != nil {
			return fmt.Errorf("无法检查系统用户组 %s：%v", name, err)
		} else if exists {
			return fmt.Errorf("检测到已有系统用户组 %s。为避免改动原安装，安装器拒绝覆盖", name)
		}
	}
	return nil
}

func randomInt(r io.Reader, min int, max int) (int, error) {
	if max < min {
		return 0, errors.New("随机数范围无效")
	}
	span := big.NewInt(int64(max - min + 1))
	value, err := cryptorand.Int(r, span)
	if err != nil {
		return 0, err
	}
	return min + int(value.Int64()), nil
}

func validatePortText(raw string) (int, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return 0, errors.New("端口不能为空")
	}
	for _, r := range text {
		if r < '0' || r > '9' {
			return 0, errors.New("端口必须是 10000–65535 之间的数字")
		}
	}
	port, err := strconv.Atoi(text)
	if err != nil || port > maxPort || port < 1 {
		return 0, errors.New("端口必须是 10000–65535 之间的数字")
	}
	if port == 80 || port == 443 || port == 8443 {
		return 0, errors.New("80、443、8443 是后续网站/代理保留端口，不能用于面板；请使用 10000–65535 的高位端口")
	}
	if port < minPort {
		return 0, errors.New("端口需为 10000–65535 之间的高位端口（80、443、8443 为后续服务保留）")
	}
	return port, nil
}

func (i *Installer) randomFreePort() (int, error) {
	for attempt := 0; attempt < 64; attempt++ {
		port, err := randomInt(i.rand, randomPortMin, randomPortMax)
		if err != nil {
			return 0, fmt.Errorf("生成随机端口失败：%w", err)
		}
		if err := i.ops.PortAvailable(port); err == nil {
			return port, nil
		}
	}
	return 0, errors.New("未能找到空闲的高位端口，请关闭占用端口的程序后重试")
}

func validateUsername(username string) error {
	if len(username) < 3 || len(username) > 64 {
		return errors.New("管理员账号需为 3 到 64 个字符")
	}
	for index, r := range username {
		allowed := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-'
		if index == 0 {
			allowed = (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		}
		if !allowed {
			return errors.New("管理员账号只能使用小写字母、数字、点、下划线和短横线，并以字母或数字开头")
		}
	}
	return nil
}

func (i *Installer) readBytesLine(limit int) ([]byte, error) {
	var line []byte
	var one [1]byte
	for {
		n, err := i.opts.In.Read(one[:])
		if n > 0 {
			if len(line) >= limit {
				return nil, errors.New("输入过长")
			}
			if one[0] == '\n' {
				break
			}
			line = append(line, one[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				break
			}
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			return nil, err
		}
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line, nil
}

func (i *Installer) readLine(prompt string) (string, error) {
	fmt.Fprint(i.opts.Out, prompt)
	raw, err := i.readBytesLine(maxInputBytes)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return "", errors.New("没有更多交互输入，安装已取消")
		}
		return "", fmt.Errorf("读取输入失败：%w", err)
	}
	return string(raw), nil
}

func (i *Installer) readSecret(prompt string) (string, error) {
	if file, ok := i.opts.In.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		if restore, guardErr := disableTerminalEcho(int(file.Fd())); guardErr == nil {
			// Disable echo before showing the prompt, so even input sent by a
			// pty driver or paste immediately after the prompt cannot echo.
			fmt.Fprint(i.opts.Out, prompt)
			raw, readErr := i.readBytesLine(maxInputBytes)
			fmt.Fprintln(i.opts.Out)
			restoreErr := restore()
			if readErr != nil {
				clearBytes(raw)
				if errors.Is(readErr, io.EOF) {
					return "", errors.New("没有更多交互输入，安装已取消")
				}
				return "", errors.New("读取隐藏输入失败")
			}
			if restoreErr != nil {
				clearBytes(raw)
				return "", errors.New("恢复终端显示设置失败，安装已取消")
			}
			defer clearBytes(raw)
			return string(raw), nil
		}
		fmt.Fprint(i.opts.Out, prompt)
		raw, err := term.ReadPassword(int(file.Fd()))
		fmt.Fprintln(i.opts.Out)
		if err != nil {
			return "", errors.New("读取隐藏输入失败")
		}
		defer clearBytes(raw)
		return string(raw), nil
	}
	if !i.opts.AllowNonTTYSecret {
		return "", errors.New("密码输入需要可交互终端；请通过 README 的一条命令在终端中运行，不要把密码放进命令行参数或管道")
	}
	fmt.Fprint(i.opts.Out, prompt)
	raw, err := i.readBytesLine(maxInputBytes)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return "", errors.New("没有更多交互输入，安装已取消")
		}
		return "", fmt.Errorf("读取隐藏输入失败：%w", err)
	}
	defer clearBytes(raw)
	return string(raw), nil
}

func clearBytes(data []byte) {
	for index := range data {
		data[index] = 0
	}
}

func (i *Installer) collectConfig(ctx context.Context) (userConfig, error) {
	var cfg userConfig
	fmt.Fprintln(i.opts.Out, "\nVPS Hub 安装（M5 全新安装 v2：安装面板、Xray 与 Caddy，不配置代理节点）")
	fmt.Fprintln(i.opts.Out, "全程中文提示；方括号内为直接回车的默认值。面板选择写入本机私有配置，不会写入 shell 历史。")

	defaultPort, err := i.randomFreePort()
	if err != nil {
		return cfg, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return cfg, errors.New("安装已取消")
		}
		line, err := i.readLine(fmt.Sprintf("1/4 HTTPS 端口 [直接回车使用随机空闲端口 %d]：", defaultPort))
		if err != nil {
			return cfg, err
		}
		raw := strings.TrimSpace(line)
		if raw == "" {
			if err := i.ops.PortAvailable(defaultPort); err != nil {
				defaultPort, err = i.randomFreePort()
				if err != nil {
					return cfg, err
				}
				fmt.Fprintf(i.opts.Out, "默认端口刚刚被占用，已换成 %d，请重新确认。\n", defaultPort)
				continue
			}
			cfg.port = defaultPort
			break
		}
		port, err := validatePortText(raw)
		if err != nil {
			fmt.Fprintf(i.opts.Out, "端口无效：%v。请重新输入。\n", err)
			continue
		}
		if err := i.ops.PortAvailable(port); err != nil {
			if owner := i.ops.PortOwner(port); owner != "" {
				fmt.Fprintf(i.opts.Out, "端口 %d 已被其他程序占用（%s），请换一个。\n", port, owner)
			} else {
				fmt.Fprintf(i.opts.Out, "端口 %d 已被其他程序占用或当前无法绑定，请换一个。\n", port)
			}
			continue
		}
		cfg.port = port
		break
	}

	defaultEntry, err := auth.GenerateEntryPath()
	if err != nil {
		return cfg, errors.New("无法生成随机入口路径，安装已取消")
	}
	for {
		if err := ctx.Err(); err != nil {
			return cfg, errors.New("安装已取消")
		}
		line, err := i.readLine(fmt.Sprintf("2/4 入口路径 [直接回车使用随机入口 /%s/]：", defaultEntry))
		if err != nil {
			return cfg, err
		}
		raw := strings.TrimSpace(line)
		if raw == "" {
			cfg.entry = defaultEntry
			break
		}
		normalized, err := auth.NormalizeEntryPath(raw)
		if err != nil {
			fmt.Fprintf(i.opts.Out, "入口路径不符合要求：%v。请输入 8–64 位字母、数字、下划线或短横线，或直接回车使用默认随机入口。\n", err)
			continue
		}
		cfg.entry = normalized
		break
	}

	for {
		if err := ctx.Err(); err != nil {
			return cfg, errors.New("安装已取消")
		}
		line, err := i.readLine("3/4 管理员用户名 [admin]：")
		if err != nil {
			return cfg, err
		}
		username := strings.ToLower(strings.TrimSpace(line))
		if username == "" {
			username = "admin"
		}
		if err := validateUsername(username); err != nil {
			fmt.Fprintf(i.opts.Out, "用户名无效：%v。请重新输入。\n", err)
			continue
		}
		cfg.username = username
		break
	}

	for {
		if err := ctx.Err(); err != nil {
			return cfg, errors.New("安装已取消")
		}
		first, err := i.readSecret("4/4 管理员密码（输入时不显示；直接回车自动生成高强度随机密码）：")
		if err != nil {
			return cfg, err
		}
		if first == "" {
			generated := ""
			for attempt := 0; attempt < 32; attempt++ {
				candidate, genErr := generatePassword(i.rand)
				if genErr != nil {
					return cfg, errors.New("生成随机密码失败，安装已取消")
				}
				if auth.ValidatePassword(candidate, cfg.username) == nil {
					generated = candidate
					break
				}
			}
			if generated == "" {
				return cfg, errors.New("无法生成符合策略的随机密码，安装已取消")
			}
			cfg.password = generated
			cfg.autoPassword = true
			break
		}
		if err := auth.ValidatePassword(first, cfg.username); err != nil {
			fmt.Fprintf(i.opts.Out, "密码不符合要求：%v。请重新输入。\n", err)
			continue
		}
		second, err := i.readSecret("请再次输入管理员密码（不显示）：")
		if err != nil {
			return cfg, err
		}
		if subtle.ConstantTimeCompare([]byte(first), []byte(second)) != 1 {
			fmt.Fprintln(i.opts.Out, "两次输入的密码不一致，请重新输入。")
			continue
		}
		cfg.password = first
		break
	}
	return cfg, nil
}

func generatePassword(random io.Reader) (string, error) {
	const (
		lower   = "abcdefghijkmnopqrstuvwxyz"
		upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		digits  = "23456789"
		symbols = "!@#%_+-="
		all     = lower + upper + digits + symbols
		length  = 24
	)
	password := make([]byte, 0, length)
	for _, group := range []string{lower, upper, digits, symbols} {
		index, err := randomInt(random, 0, len(group)-1)
		if err != nil {
			return "", err
		}
		password = append(password, group[index])
	}
	for len(password) < length {
		index, err := randomInt(random, 0, len(all)-1)
		if err != nil {
			return "", err
		}
		password = append(password, all[index])
	}
	for index := len(password) - 1; index > 0; index-- {
		swap, err := randomInt(random, 0, index)
		if err != nil {
			return "", err
		}
		password[index], password[swap] = password[swap], password[index]
	}
	return string(password), nil
}

func sanitizeIPs(values []string) []string {
	seen := make(map[string]struct{})
	var result []string
	for _, value := range values {
		ip := net.ParseIP(strings.TrimSpace(value))
		if ip == nil {
			continue
		}
		text := ip.String()
		if _, exists := seen[text]; exists {
			continue
		}
		seen[text] = struct{}{}
		result = append(result, text)
	}
	sort.Strings(result)
	return result
}

func mergeIPs(publicIP string, localIPs []string) []string {
	values := append([]string{"127.0.0.1"}, localIPs...)
	if publicIP != "" {
		values = append(values, publicIP)
	}
	return sanitizeIPs(values)
}

func firstIPv4(ips []string) string {
	for _, text := range ips {
		ip := net.ParseIP(text)
		if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() {
			return text
		}
	}
	return ""
}

func (i *Installer) printFirewallNotice(port int, hints []string) {
	fmt.Fprintln(i.opts.Out, "\n防火墙与公网访问提示（安装器不会修改任何本机或云端防火墙规则）：")
	if len(hints) > 0 {
		fmt.Fprintf(i.opts.Out, "  检测到可能启用了本机防火墙：%s；它可能拦截面板端口或 Xray 的 TCP 443。\n", strings.Join(hints, "、"))
	}
	fmt.Fprintf(i.opts.Out, "  请在云厂商安全组/防火墙中入站放行 TCP %d（面板）和 TCP 443（Xray）；若启用了本机防火墙，也请自行放行这两个端口。\n", port)
	fmt.Fprintln(i.opts.Out, "  Caddy 只监听本机回环 127.0.0.1:8443，无需对外放行；安装器不监听 TCP 80，也不修改任何防火墙规则。")
	fmt.Fprintln(i.opts.Out, "  安装完成后只验证本机回环 HTTPS 与各服务实际端口；公网是否可达尚未验证。")
}

func (i *Installer) createServiceUser(ctx context.Context, state *installState) (int, int, error) {
	result, err := i.runner.Run(ctx, "", "useradd",
		"--system", "--user-group", "--no-create-home",
		"--home-dir", dataDir, "--shell", i.ops.NologinPath(), serviceUser)
	if err != nil {
		return 0, 0, fmt.Errorf("创建专用无登录系统用户 %s 失败：%s", serviceUser, commandDetail(result, err))
	}
	state.userCreated = true
	uid, _, exists, err := i.ops.LookupUser(serviceUser)
	if err != nil || !exists {
		return 0, 0, fmt.Errorf("创建系统用户后无法确认其 UID/GID：%v", err)
	}
	groupGID, groupExists, err := i.ops.LookupGroup(serviceUser)
	if err != nil || !groupExists {
		return 0, 0, fmt.Errorf("创建系统用户后无法确认专用用户组：%v", err)
	}
	return uid, groupGID, nil
}

func (i *Installer) verifyAndPrepareBinary(ctx context.Context) (string, error) {
	source := i.opts.BinaryPath
	info, err := os.Lstat(source)
	if err != nil {
		return "", fmt.Errorf("无法读取已下载的安装文件：%w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("已下载的安装文件不是普通文件，拒绝安装")
	}
	expected := strings.ToLower(strings.TrimSpace(i.opts.BinarySHA256))
	if len(expected) != 64 {
		return "", errors.New("引导脚本提供的安装文件 SHA-256 格式无效")
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return "", errors.New("引导脚本提供的安装文件 SHA-256 格式无效")
	}
	file, err := os.Open(source)
	if err != nil {
		return "", fmt.Errorf("无法打开已下载的安装文件：%w", err)
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(hasher, io.LimitReader(file, info.Size()+1))
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil {
		return "", errors.New("读取已下载的安装文件失败")
	}
	if hex.EncodeToString(hasher.Sum(nil)) != expected {
		return "", errors.New("安装文件 SHA-256 与引导脚本核验值不一致，拒绝安装")
	}
	versionResult, err := i.runner.Run(ctx, "", source, "version")
	if err != nil {
		return "", fmt.Errorf("已验签的面板程序无法运行版本查询：%s", commandDetail(versionResult, err))
	}
	fields := strings.Fields(versionResult.Stdout)
	if len(fields) < 2 || fields[0] != "vpshub" || fields[1] != i.opts.ReleaseVersion {
		return "", fmt.Errorf("安装包版本不一致：期望 %s，实际为 %q", i.opts.ReleaseVersion, strings.TrimSpace(versionResult.Stdout))
	}
	return expected, nil
}

func (i *Installer) installBinary(ctx context.Context, expected string, state *installState) error {
	dir := i.hostPath(programDir)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("创建只读程序目录 %s 失败：%v", programDir, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		_ = os.Remove(dir)
		return fmt.Errorf("设置只读程序目录权限失败：%v", err)
	}
	state.optDirCreated = true
	source, err := os.Open(i.opts.BinaryPath)
	if err != nil {
		return fmt.Errorf("读取已验签的面板程序失败：%v", err)
	}
	defer source.Close()
	temp, err := os.CreateTemp(dir, ".vpshub-bin-*")
	if err != nil {
		return fmt.Errorf("创建临时程序文件失败：%v", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(temp, hasher), source)
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		return errors.New("复制面板程序失败")
	}
	if written <= 0 || hex.EncodeToString(hasher.Sum(nil)) != expected {
		return errors.New("复制后的面板程序校验失败")
	}
	if err := os.Chmod(tempName, 0o755); err != nil {
		return fmt.Errorf("设置面板程序权限失败：%v", err)
	}
	if err := os.Rename(tempName, i.hostPath(binaryPath)); err != nil {
		return fmt.Errorf("安装面板程序失败：%v", err)
	}
	state.binaryInstalled = true
	return nil
}

func (i *Installer) installCertificate(ctx context.Context, gid int, sanIPs []string, state *installState) ([]byte, error) {
	etc := i.hostPath(etcDir)
	if err := os.Mkdir(etc, 0o755); err != nil {
		return nil, fmt.Errorf("创建配置目录 %s 失败：%v", etcDir, err)
	}
	if err := os.Chmod(etc, 0o755); err != nil {
		_ = os.Remove(etc)
		return nil, fmt.Errorf("设置配置目录权限失败：%v", err)
	}
	state.etcDirCreated = true
	tls := i.hostPath(tlsDir)
	if err := os.Mkdir(tls, 0o700); err != nil {
		return nil, fmt.Errorf("创建证书目录 %s 失败：%v", tlsDir, err)
	}
	if err := os.Chmod(tls, 0o700); err != nil {
		_ = os.Remove(tls)
		return nil, fmt.Errorf("设置证书目录权限失败：%v", err)
	}
	state.tlsDirCreated = true

	certTemp, err := os.CreateTemp(tls, ".server.crt-*")
	if err != nil {
		return nil, errors.New("创建临时证书文件失败")
	}
	certTempName := certTemp.Name()
	_ = certTemp.Close()
	_ = os.Remove(certTempName)
	defer os.Remove(certTempName)
	keyTemp, err := os.CreateTemp(tls, ".server.key-*")
	if err != nil {
		return nil, errors.New("创建临时私钥文件失败")
	}
	keyTempName := keyTemp.Name()
	_ = keyTemp.Close()
	_ = os.Remove(keyTempName)
	defer os.Remove(keyTempName)

	san := make([]string, 0, len(sanIPs)+1)
	for _, ip := range sanIPs {
		san = append(san, "IP:"+ip)
	}
	san = append(san, "DNS:localhost")
	args := []string{
		"req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
		"-nodes", "-sha256", "-days", strconv.Itoa(certificateDays),
		"-keyout", keyTempName, "-out", certTempName,
		"-subj", "/CN=VPS Hub Panel",
		"-addext", "subjectAltName=" + strings.Join(san, ","),
		// A self-signed server certificate is its own trust anchor. Some
		// OpenSSL/curl versions refuse a CA:FALSE leaf supplied as --cacert;
		// pathlen:0 + EKU serverAuth keeps this a constrained trust anchor.
		"-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
		"-addext", "keyUsage=critical,digitalSignature,keyCertSign",
		"-addext", "extendedKeyUsage=serverAuth",
		"-addext", "subjectKeyIdentifier=hash",
	}
	result, err := i.runner.Run(ctx, "", "openssl", args...)
	if err != nil {
		return nil, fmt.Errorf("生成自签 HTTPS 证书失败：%s", commandDetail(result, err))
	}
	certInfo, err := os.Lstat(certTempName)
	if err != nil || !certInfo.Mode().IsRegular() || certInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("生成的证书不是普通文件")
	}
	keyInfo, err := os.Lstat(keyTempName)
	if err != nil || !keyInfo.Mode().IsRegular() || keyInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("生成的私钥不是普通文件")
	}
	certPEM, err := os.ReadFile(certTempName)
	if err != nil {
		return nil, errors.New("读取生成的证书失败")
	}
	cert, err := parseSingleCertificate(certPEM)
	if err != nil {
		return nil, fmt.Errorf("校验证书失败：%v", err)
	}
	nowValue, err := i.ops.Now()
	if err != nil {
		return nil, errors.New("无法取得当前时间以校验证书")
	}
	if err := validateGeneratedCertificate(cert, time.Unix(int64(nowValue), 0), sanIPs); err != nil {
		return nil, fmt.Errorf("新证书未通过安全参数检查：%v", err)
	}
	if err := os.Chmod(certTempName, 0o644); err != nil {
		return nil, errors.New("设置证书权限失败")
	}
	if err := os.Chmod(keyTempName, 0o640); err != nil {
		return nil, errors.New("设置私钥权限失败")
	}
	if err := os.Rename(certTempName, i.hostPath(certPath)); err != nil {
		return nil, fmt.Errorf("安装证书失败：%v", err)
	}
	if err := os.Rename(keyTempName, i.hostPath(keyPath)); err != nil {
		return nil, fmt.Errorf("安装私钥失败：%v", err)
	}
	if err := i.ops.Chown(i.hostPath(keyPath), 0, gid); err != nil {
		return nil, fmt.Errorf("设置私钥属组失败：%v", err)
	}
	if err := i.ops.Chown(tls, 0, gid); err != nil {
		return nil, fmt.Errorf("设置证书目录属组失败：%v", err)
	}
	if err := os.Chmod(tls, 0o750); err != nil {
		return nil, fmt.Errorf("设置证书目录权限失败：%v", err)
	}
	return certPEM, nil
}

func validateGeneratedCertificate(cert *x509.Certificate, now time.Time, expectedIPs []string) error {
	if cert == nil {
		return errors.New("证书为空")
	}
	if now.Add(24*time.Hour).Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return errors.New("证书不在有效期内")
	}
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	if lifetime < 300*24*time.Hour || lifetime > 400*24*time.Hour {
		return errors.New("证书有效期不是预期的约 365 天")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return errors.New("自签证书必须是 pathlen:0 的受限根证书")
	}
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		return errors.New("证书不是 ECDSA P-256 公钥")
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return errors.New("证书不是使用 SHA-256 签名")
	}
	if cert.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign) != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign {
		return errors.New("证书缺少 digitalSignature 或 keyCertSign 用途")
	}
	serverAuth := false
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			serverAuth = true
		}
	}
	if !serverAuth {
		return errors.New("证书缺少 serverAuth 用途")
	}
	haveDNSLocalhost := false
	for _, name := range cert.DNSNames {
		if name == "localhost" {
			haveDNSLocalhost = true
		}
	}
	if !haveDNSLocalhost {
		return errors.New("证书缺少 localhost SAN")
	}
	expected := make(map[string]struct{}, len(expectedIPs))
	for _, ip := range expectedIPs {
		parsed := net.ParseIP(ip)
		if parsed != nil {
			expected[parsed.String()] = struct{}{}
		}
	}
	have127 := false
	for _, ip := range cert.IPAddresses {
		text := ip.String()
		if text == "127.0.0.1" {
			have127 = true
		}
		if _, ok := expected[text]; !ok {
			return fmt.Errorf("证书包含未预期的 IP SAN %s", text)
		}
	}
	if !have127 {
		return errors.New("证书缺少 127.0.0.1 SAN")
	}
	for ip := range expected {
		found := false
		for _, actual := range cert.IPAddresses {
			if actual.String() == ip {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("证书缺少 IP SAN %s", ip)
		}
	}
	return nil
}

func (i *Installer) initializeData(ctx context.Context, cfg userConfig, uid int, gid int, state *installState) error {
	initArgs := []string{
		"init", "--data-dir", dataDir, "--username", cfg.username,
		"--entry-path", cfg.entry, "--password-stdin",
	}
	result, err := i.runner.Run(ctx, cfg.password+"\n", binaryPath, initArgs...)
	if _, statErr := os.Lstat(i.hostPath(dataDir)); statErr == nil {
		state.dataDirCreated = true
	}
	if err != nil {
		return fmt.Errorf("初始化管理员与数据目录失败：%s", commandDetail(result, err))
	}
	if !state.dataDirCreated {
		return errors.New("初始化命令成功但数据目录不存在，安装已中止")
	}
	root := i.hostPath(dataDir)
	walkErr := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("数据目录中出现意外符号链接：%s", entry.Name())
		}
		return i.ops.Chown(path, uid, gid)
	})
	if walkErr != nil {
		return fmt.Errorf("设置数据目录归属失败：%v", walkErr)
	}
	if runtime.GOOS == "linux" {
		if err := validatePrivateModes(root); err != nil {
			return err
		}
	}
	return nil
}

func validatePrivateModes(dataRoot string) error {
	for path, want := range map[string]os.FileMode{
		dataRoot:                 0o700,
		dataRoot + "/panel.db":   0o600,
		dataRoot + "/master.key": 0o600,
	} {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("初始化后的私有状态不完整：%v", err)
		}
		if info.Mode().Perm() != want {
			return fmt.Errorf("初始化后的私有权限不符合要求：%s 为 %04o，期望 %04o", filepath.Base(path), info.Mode().Perm(), want)
		}
	}
	return nil
}

func (i *Installer) installUnit(ctx context.Context, port int, state *installState) error {
	return i.installManagedUnit(ctx, unitName, unitPath, unitContent(port), &state.unitInstalled, &state.unitEnabled)
}

func (i *Installer) startAndWaitHealthy(ctx context.Context, port int, certPEM []byte, state *installState) error {
	if result, err := i.runner.Run(ctx, "", "systemctl", "start", unitName); err != nil {
		return fmt.Errorf("启动 VPS Hub 服务失败：%s", commandDetail(result, err))
	}
	state.serviceStarted = true
	startTime, err := i.ops.Now()
	if err != nil {
		return errors.New("无法取得当前时间以等待健康检查")
	}
	deadline := startTime + healthTimeoutSeconds
	var lastErr error
	for attempt := 1; attempt <= 60; attempt++ {
		if err := ctx.Err(); err != nil {
			return errors.New("等待 HTTPS 健康检查时安装被取消")
		}
		healthErr := i.ops.CheckHealth(ctx, port, certPEM)
		if healthErr == nil {
			if result, activeErr := i.runner.Run(ctx, "", "systemctl", "is-active", "--quiet", unitName); activeErr != nil {
				lastErr = fmt.Errorf("systemd 报告服务未处于 active 状态：%s", strings.TrimSpace(result.Stderr))
			} else if result, enabledErr := i.runner.Run(ctx, "", "systemctl", "is-enabled", "--quiet", unitName); enabledErr != nil {
				lastErr = fmt.Errorf("systemd 报告服务未处于 enabled 状态：%s", strings.TrimSpace(result.Stderr))
			} else if listeners, listenerErr := i.ops.ServiceListeners(ctx, unitName); listenerErr != nil {
				lastErr = listenerErr
			} else if listenerErr := verifyPanelListeners(listeners, port); listenerErr != nil {
				lastErr = listenerErr
			} else {
				return nil
			}
		} else {
			lastErr = healthErr
		}
		now, nowErr := i.ops.Now()
		if nowErr != nil || now >= deadline {
			break
		}
		if err := i.ops.Sleep(ctx, healthPollSeconds); err != nil {
			return errors.New("等待 HTTPS 健康检查时安装被取消")
		}
	}
	if lastErr == nil {
		lastErr = errors.New("服务未就绪")
	}
	return fmt.Errorf("服务未能在 30 秒内通过使用新证书校验的本机 HTTPS /healthz 健康检查并确认 active/enabled 与实际监听，已停止安装并回滚（%v）", lastErr)
}

func (i *Installer) rollback(state *installState) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var problems []string
	add := func(what string, err error) {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, fmt.Sprintf("%s：%v", what, err))
		}
	}
	services := []struct {
		name      string
		unitPath  string
		installed bool
		enabled   bool
		started   bool
	}{
		{caddyUnitName, caddyUnitPath, state.caddy.unitInstalled, state.caddy.unitEnabled, state.caddy.serviceStarted},
		{xrayUnitName, xrayUnitPath, state.xray.unitInstalled, state.xray.unitEnabled, state.xray.serviceStarted},
		{ctlSocketName, ctlSocketPath, state.ctlSocketInstalled, state.ctlSocketEnabled, state.ctlSocketStarted},
		{ctlUnitName, ctlUnitPath, state.ctlServiceInstalled, false, false},
		{unitName, unitPath, state.unitInstalled, state.unitEnabled, state.serviceStarted},
	}
	for _, service := range services {
		if service.installed || service.enabled || service.started {
			if result, err := i.runner.Run(ctx, "", "systemctl", "disable", "--now", service.name); err != nil {
				add("停止并禁用服务 "+service.name, fmt.Errorf("%s", commandDetail(result, err)))
			}
		}
	}
	unitRemoved := false
	for _, service := range services {
		if service.installed {
			if err := os.Remove(i.hostPath(service.unitPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
				add("删除刚创建的 systemd 单元 "+service.name, err)
			} else if err == nil {
				unitRemoved = true
			}
		}
	}
	if unitRemoved {
		if result, err := i.runner.Run(ctx, "", "systemctl", "daemon-reload"); err != nil {
			add("重新加载 systemd", fmt.Errorf("%s", commandDetail(result, err)))
		}
	}
	i.rollbackRuntimeFiles(archiveCaddy, &state.caddy, add)
	i.rollbackRuntimeFiles(archiveXray, &state.xray, add)
	for _, cliPath := range state.cliInstalled {
		add("删除本次安装的快捷命令 "+filepath.Base(cliPath), os.Remove(cliPath))
	}
	if state.runDirCreated {
		add("删除本次新建的运行目录", os.RemoveAll(i.hostPath(runDir)))
	}
	if state.dataDirCreated {
		add("删除本次新建的数据目录", os.RemoveAll(i.hostPath(dataDir)))
	}
	if state.tlsDirCreated {
		add("删除本次新建的证书目录", os.RemoveAll(i.hostPath(tlsDir)))
	}
	if state.etcDirCreated {
		add("删除本次新建的配置目录", os.Remove(i.hostPath(etcDir)))
	}
	if state.binaryInstalled {
		add("删除本次安装的面板程序", os.Remove(i.hostPath(binaryPath)))
	}
	if state.optDirCreated {
		add("删除本次新建的程序目录", os.Remove(i.hostPath(programDir)))
	}
	i.rollbackAccount(ctx, serviceUser, state.userCreated, add)
	i.rollbackAccount(ctx, xrayServiceName, state.xray.userCreated, add)
	i.rollbackAccount(ctx, caddyServiceName, state.caddy.userCreated, add)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "；"))
	}
	return nil
}

func (i *Installer) rollbackRuntimeFiles(kind archiveKind, state *runtimeState, add func(string, error)) {
	layout := runtimeLayoutFor(kind)
	if state.configInstalled {
		add("删除本次新建的 "+layout.configPath, os.Remove(i.hostPath(layout.configPath)))
	}
	if state.configDirCreated {
		add("删除本次新建的配置目录 "+layout.configDir, os.Remove(i.hostPath(layout.configDir)))
	}
	for index := len(state.installedFiles) - 1; index >= 0; index-- {
		add("删除本次安装的 "+state.installedFiles[index], os.Remove(state.installedFiles[index]))
	}
	if state.packageDirCreated {
		add("删除本次新建的程序目录 "+layout.packageDir, os.Remove(i.hostPath(layout.packageDir)))
	}
}

func (i *Installer) rollbackAccount(ctx context.Context, name string, created bool, add func(string, error)) {
	if !created {
		return
	}
	if result, err := i.runner.Run(ctx, "", "userdel", name); err != nil {
		add("删除本次创建的专用用户 "+name, fmt.Errorf("%s", commandDetail(result, err)))
	}
	if _, exists, err := i.ops.LookupGroup(name); err != nil {
		add("检查专用用户组 "+name, err)
	} else if exists {
		if result, err := i.runner.Run(ctx, "", "groupdel", name); err != nil {
			add("删除本次创建的专用用户组 "+name, fmt.Errorf("%s", commandDetail(result, err)))
		}
	}
}

func commandDetail(result CommandResult, err error) string {
	detail := strings.TrimSpace(result.Stderr)
	if detail == "" {
		detail = strings.TrimSpace(result.Stdout)
	}
	if runes := []rune(detail); len(runes) > 400 {
		detail = string(runes[:400]) + "…"
	}
	if detail == "" && err != nil {
		detail = err.Error()
	}
	return detail
}

func (i *Installer) color(code string, text string) string {
	if !i.opts.Color {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (i *Installer) printLoginCard(result *installResult) {
	cfg := result.cfg
	host := result.publicIP
	if host == "" {
		host = result.fallbackHost
	}
	if host == "" {
		host = "<你的服务器公网IP>"
	}
	url := fmt.Sprintf("https://%s:%d/%s/", host, cfg.port, cfg.entry)
	rule := strings.Repeat("=", 68)
	thin := strings.Repeat("-", 68)
	out := i.opts.Out
	fmt.Fprintln(out)
	fmt.Fprintln(out, i.color("1;33", rule))
	fmt.Fprintln(out, i.color("1;33", "  VPS Hub 安装完成：请立即保存下面的登录信息（密码只显示一次）"))
	fmt.Fprintln(out, i.color("1;33", rule))
	fmt.Fprintln(out, i.color("1;36", "  访问地址："), i.color("1", url))
	fmt.Fprintf(out, "%s %s\n", i.color("1;36", "  管理员用户名："), cfg.username)
	passwordLabel := "  管理员密码："
	if cfg.autoPassword {
		passwordLabel = "  管理员密码（自动生成）："
	}
	fmt.Fprintf(out, "%s%s\n", i.color("1;36", passwordLabel), i.color("1;31", cfg.password))
	fmt.Fprintln(out, i.color("1;31", "  请立即保存密码到密码管理器；关闭后不会再次显示，也不会写入日志、systemd 配置或磁盘明文。"))
	fmt.Fprintln(out, thin)
	fmt.Fprintln(out, "  已安装并运行（安装器不会输出任何节点凭证、分享链接或二维码）：")
	fmt.Fprintf(out, "    Xray %s：监听 TCP 443，待配置；尚未配置任何代理节点，也不会把任何连接转发为代理流量。\n", result.xrayVersion)
	fmt.Fprintf(out, "    Caddy %s：仅监听本机回环 127.0.0.1:8443，待配置；已关闭自动 HTTPS，未配置网站、反向代理或证书。\n", result.caddyVersion)
	fmt.Fprintln(out, "  尚未配置任何代理节点；以后需由你在面板中主动配置，本安装器不生成节点参数。")
	fmt.Fprintln(out, thin)
	fmt.Fprintln(out, "  自签证书说明：浏览器首次打开会提示“连接不是私密连接/证书不受信任”。")
	fmt.Fprintln(out, "  请先核对地址确实是你刚安装的服务器 IP 和端口，再点“高级”并选择“继续前往”（各浏览器措辞略有不同）。")
	fmt.Fprintln(out, "  此证书由本机生成、仅本机信任；不要在公共电脑上忽略证书警告。证书有效期 365 天。")
	if result.publicIP == "" {
		fmt.Fprintln(out, "  未能自动确认公网 IP：地址栏中的主机名可能需替换为云服务器控制台显示的公网 IP；这不影响面板本机运行。")
	}
	fmt.Fprintln(out, thin)
	fmt.Fprintln(out, "  常用管理命令（快捷命令已安装至 /usr/local/bin/）：")
	fmt.Fprintln(out, "    sudo vps_info  |  sudo vps_restart  |  sudo vps_reset  |  sudo vps_update  |  sudo vps_openip")
	fmt.Fprintln(out, "    sudo systemctl status vpshub.service")
	fmt.Fprintln(out, "    sudo systemctl restart vpshub.service")
	fmt.Fprintln(out, "    sudo systemctl status vpshub-ctl.socket")
	fmt.Fprintln(out, "    sudo systemctl status xray.service")
	fmt.Fprintln(out, "    sudo systemctl status caddy.service")
	fmt.Fprintln(out, "    sudo journalctl -u vpshub.service -n 50 --no-pager")
	fmt.Fprintln(out, thin)
	if len(result.firewallHints) > 0 {
		fmt.Fprintf(out, "  检测到可能启用了本机防火墙：%s；安装器未修改任何防火墙规则。\n", strings.Join(result.firewallHints, "、"))
	}
	fmt.Fprintf(out, "  安装器未修改系统防火墙或云安全组。请在云厂商安全组/防火墙中入站放行 TCP %d 和 TCP 443；\n", cfg.port)
	fmt.Fprintln(out, "  如启用了本机防火墙，也请自行放行这两个端口。Caddy 的 127.0.0.1:8443 仅本机回环使用，无需对外放行。")
	fmt.Fprintln(out, "  安装器不监听 TCP 80，只验证了本机 127.0.0.1 的 HTTPS 健康检查和各服务实际端口，")
	fmt.Fprintln(out, "  公网是否可访问尚未验证。请在另一台电脑验证：")
	fmt.Fprintf(out, "    curl -k https://<你的公网IP>:%d/healthz    （返回 status ok 才表示入口可达）\n", cfg.port)
	fmt.Fprintln(out, i.color("1;33", rule))
	fmt.Fprintln(out, "安装器已退出，不会常驻运行。已安装面板、Xray（443 待配置）与 Caddy（本机 8443 待配置）；没有配置任何代理节点。")
}

func unitContent(port int) string {
	return fmt.Sprintf(`# Generated by VPS Hub M5 first-install v2. The panel listens on its selected high port; Xray and Caddy have separate units.
[Unit]
Description=VPS Hub 面板（自签 HTTPS）
Documentation=https://github.com/meijia115/2027vpshub
After=network-online.target vpshub-ctl.socket
Wants=network-online.target vpshub-ctl.socket
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=vpshub
Group=vpshub
WorkingDirectory=/var/lib/vpshub
ExecStart=/opt/vpshub/vpshub serve --data-dir /var/lib/vpshub --listen 0.0.0.0:%d --tls-cert /etc/vpshub/tls/server.crt --tls-key /etc/vpshub/tls/server.key --shutdown-timeout 10s
Restart=on-failure
RestartSec=5s
TimeoutStopSec=15s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=vpshub
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100

# Least privilege and read-only system view; the only writable state is data.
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
ReadOnlyPaths=/opt/vpshub /etc/vpshub
ReadWritePaths=/var/lib/vpshub /run/vpshub
OOMScoreAdjust=-400

# Bounded resource use for a small VPS.
MemoryHigh=128M
MemoryMax=192M
TasksMax=64
LimitNOFILE=1024

[Install]
WantedBy=multi-user.target
`, port)
}
