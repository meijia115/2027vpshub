// Command vpshub is the VPS Hub M2 panel. It provides a local-only first-time
// administrator initialization command and a loopback-by-default authenticated
// panel server. It never ships a default account or password.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/meijia115/2027vpshub/internal/app"
	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/buildinfo"
)

const maxPasswordInputBytes = 4096

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Support busybox-style invocation when invoked via /usr/local/bin/vps_*.
	if len(os.Args) > 0 {
		base := strings.ToLower(filepath.Base(os.Args[0]))
		if strings.HasPrefix(base, "vps_") {
			return runCLI(append([]string{base}, args...), stdin, stdout, stderr)
		}
	}
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "version", "--version":
		printVersion(stdout)
		return 0
	case "init":
		return runInit(args[1:], stdin, stdout, stderr)
	case "serve":
		return runServe(args[1:], stderr)
	case "ctl-rpc":
		return runCTLRPC(args[1:], stderr)
	case "cli":
		return runCLI(args[1:], stdin, stdout, stderr)
	default:
		// Preserve the M1 flag-only invocation (`vpshub --listen ...`) for
		// scripts, but require --data-dir and an explicit prior `vpshub init`.
		return runServe(args, stderr)
	}
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "vpshub %s (commit %s, built %s)\n", buildinfo.Version, buildinfo.Commit, buildinfo.BuiltAt)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "VPS Hub 面板（M2 管理员登录与安全基座）")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "用法：")
	fmt.Fprintln(w, "  vpshub init    --data-dir <新目录> [选项]   初始化管理员与安全状态（只允许本机终端）")
	fmt.Fprintln(w, "  vpshub serve   --data-dir <目录> [选项]     启动已初始化的面板")
	fmt.Fprintln(w, "  vpshub cli     <子命令>                     快捷运维命令（info/restart/reset/update/uninstall/openip）")
	fmt.Fprintln(w, "  vpshub ctl-rpc                              按需特权控制 RPC（由 systemd socket 启动）")
	fmt.Fprintln(w, "  vpshub version                              显示版本")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "初始管理员命令不会设置默认密码；交互运行时密码输入不回显。")
	fmt.Fprintln(w, "使用 `vpshub init --help` 或 `vpshub serve --help` 查看全部选项。")
}

func runInit(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("vpshub init", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dataDir := flags.String("data-dir", "", "必填：尚不存在的数据目录；初始化会原子地创建它")
	username := flags.String("username", "admin", "管理员账号（小写字母、数字、点、下划线、短横线）")
	entryPath := flags.String("entry-path", "", "面板入口路径；留空则生成 144 位随机路径")
	passwordStdin := flags.Bool("password-stdin", false, "从标准输入读取一行管理员密码（适合自动化；不会回显或写入日志）")
	idleTimeout := flags.Duration("idle-timeout", 30*time.Minute, "长时间无操作自动退出（5 分钟至 24 小时）")
	absoluteTimeout := flags.Duration("absolute-timeout", 12*time.Hour, "会话绝对有效期（1 小时至 7 天）")
	lockoutThreshold := flags.Int("lockout-threshold", 5, "同一账号与来源连续失败多少次后临时锁定（2 至 20）")
	lockoutDuration := flags.Duration("lockout-duration", 15*time.Minute, "临时锁定持续多久")
	failureWindow := flags.Duration("failure-window", 15*time.Minute, "失败计数窗口时长")
	maxOTPAttempts := flags.Int("max-otp-attempts", 5, "一次登录挑战最多允许尝试多少次动态码/恢复码（3 至 10）")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "vpshub init: 不支持位置参数；请使用 --help")
		return 2
	}
	if strings.TrimSpace(*dataDir) == "" {
		fmt.Fprintln(stderr, "vpshub init: 必须用 --data-dir 指定一个尚不存在的数据目录")
		return 2
	}
	policy, err := policyFromDurations(*idleTimeout, *absoluteTimeout, *lockoutThreshold, *lockoutDuration, *failureWindow, *maxOTPAttempts)
	if err != nil {
		fmt.Fprintf(stderr, "vpshub init: %v\n", err)
		return 2
	}
	password, err := readInitPassword(stdin, stderr, *passwordStdin)
	if err != nil {
		fmt.Fprintf(stderr, "vpshub init: %v\n", err)
		return 2
	}
	result, err := auth.Initialize(context.Background(), auth.InitOptions{
		DataDir:   *dataDir,
		Username:  *username,
		Password:  password,
		EntryPath: *entryPath,
		Policy:    &policy,
	})
	if err != nil {
		printCLIError(stderr, "vpshub init", err)
		return 1
	}
	fmt.Fprintln(stdout, "VPS Hub 管理员初始化完成。")
	fmt.Fprintf(stdout, "数据目录：%s\n", result.DataDir)
	fmt.Fprintf(stdout, "管理员账号：%s\n", result.Username)
	fmt.Fprintf(stdout, "入口路径：/%s/\n", result.EntryPath)
	fmt.Fprintf(stdout, "会话空闲超时：%s；绝对有效期：%s\n", formatDuration(result.Policy.IdleTimeoutSeconds), formatDuration(result.Policy.AbsoluteTimeoutSeconds))
	fmt.Fprintf(stdout, "启动命令：vpshub serve --data-dir %q --listen 127.0.0.1:10443\n", result.DataDir)
	fmt.Fprintln(stdout, "请把入口路径当作敏感地址保管；密码没有打印、没有默认值，也不会被保存为明文。")
	return 0
}

func policyFromDurations(idle, absolute time.Duration, threshold int, lockout, window time.Duration, maxOTP int) (auth.SecurityPolicy, error) {
	toSeconds := func(name string, value time.Duration) (int, error) {
		if value <= 0 || value%time.Second != 0 {
			return 0, fmt.Errorf("%s 必须是大于 0 的整秒时长", name)
		}
		seconds := int64(value / time.Second)
		if seconds > int64(^uint(0)>>1) {
			return 0, fmt.Errorf("%s 过大", name)
		}
		return int(seconds), nil
	}
	idleSeconds, err := toSeconds("--idle-timeout", idle)
	if err != nil {
		return auth.SecurityPolicy{}, err
	}
	absoluteSeconds, err := toSeconds("--absolute-timeout", absolute)
	if err != nil {
		return auth.SecurityPolicy{}, err
	}
	lockoutSeconds, err := toSeconds("--lockout-duration", lockout)
	if err != nil {
		return auth.SecurityPolicy{}, err
	}
	windowSeconds, err := toSeconds("--failure-window", window)
	if err != nil {
		return auth.SecurityPolicy{}, err
	}
	return auth.SecurityPolicy{
		IdleTimeoutSeconds:     idleSeconds,
		AbsoluteTimeoutSeconds: absoluteSeconds,
		LockoutThreshold:       threshold,
		LockoutDurationSeconds: lockoutSeconds,
		FailureWindowSeconds:   windowSeconds,
		MaxOTPAttempts:         maxOTP,
	}, nil
}

func formatDuration(seconds int) string {
	duration := time.Duration(seconds) * time.Second
	if duration%time.Hour == 0 {
		return fmt.Sprintf("%d 小时", int(duration/time.Hour))
	}
	return fmt.Sprintf("%d 分钟", int(duration/time.Minute))
}

func readInitPassword(stdin io.Reader, stderr io.Writer, fromStdin bool) (string, error) {
	if fromStdin {
		return readPasswordLine(stdin)
	}
	file, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return "", errors.New("标准输入不是交互终端；请使用 --password-stdin 从标准输入提供一行密码")
	}
	fmt.Fprint(stderr, "请输入管理员密码（输入时不显示）：")
	first, err := term.ReadPassword(int(file.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return "", errors.New("读取密码失败")
	}
	defer clear(first)
	fmt.Fprint(stderr, "请再次输入管理员密码：")
	second, err := term.ReadPassword(int(file.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return "", errors.New("读取密码确认失败")
	}
	defer clear(second)
	if subtle.ConstantTimeCompare(first, second) != 1 {
		return "", errors.New("两次输入的密码不一致，请重新运行初始化")
	}
	if len(first) == 0 {
		return "", errors.New("密码不能为空")
	}
	return string(first), nil
}

func readPasswordLine(stdin io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(stdin, maxPasswordInputBytes+1))
	if err != nil {
		return "", errors.New("读取标准输入密码失败")
	}
	if len(raw) > maxPasswordInputBytes {
		return "", errors.New("标准输入密码过长")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", errors.New("密码不能包含空字节")
	}
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
		if len(raw) > 0 && raw[len(raw)-1] == '\r' {
			raw = raw[:len(raw)-1]
		}
	}
	if len(raw) == 0 {
		return "", errors.New("没有从标准输入读到密码")
	}
	if bytes.ContainsAny(raw, "\r\n") {
		return "", errors.New("标准输入密码必须只有一行")
	}
	password := string(raw)
	clear(raw)
	return password, nil
}

func printCLIError(w io.Writer, prefix string, err error) {
	var authErr *auth.Error
	if errors.As(err, &authErr) {
		fmt.Fprintf(w, "%s: %s\n", prefix, authErr.Message)
		return
	}
	fmt.Fprintf(w, "%s: %v\n", prefix, err)
}

func runServe(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("vpshub serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	listen := flags.String("listen", "127.0.0.1:10443", "监听地址；默认只监听本机回环，HTTP 本地开发模式需显式提供证书才启用 HTTPS")
	dataDir := flags.String("data-dir", "", "必填：由 `vpshub init` 创建的数据目录")
	tlsCert := flags.String("tls-cert", "", "HTTPS 证书链 PEM 文件")
	tlsKey := flags.String("tls-key", "", "HTTPS 私钥 PEM 文件")
	shutdownTimeout := flags.Duration("shutdown-timeout", 10*time.Second, "优雅退出的最长时间")
	showVersion := flags.Bool("version", false, "显示版本后退出")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "vpshub serve: 不支持位置参数；请使用 --help")
		return 2
	}
	if *showVersion {
		printVersion(stderr)
		return 0
	}
	if strings.TrimSpace(*dataDir) == "" {
		fmt.Fprintln(stderr, "vpshub serve: 必须用 --data-dir 指定已初始化的数据目录；首次使用请先运行 vpshub init")
		return 2
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := app.Run(ctx, app.Config{
		ListenAddr:      *listen,
		TLSCertFile:     *tlsCert,
		TLSKeyFile:      *tlsKey,
		DataDir:         *dataDir,
		ShutdownTimeout: *shutdownTimeout,
	}, buildinfo.Version, logger, nil)
	if err != nil {
		logger.Error("VPS Hub stopped with error", "error", err)
		return 1
	}
	return 0
}
