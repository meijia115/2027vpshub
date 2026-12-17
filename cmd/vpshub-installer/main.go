// Command vpshub-installer is the privileged first-install helper downloaded
// and verified by the signed install.sh bootstrap. It is not a resident
// service: it exits after configuring the panel, or rolls its own changes back.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/meijia115/2027vpshub/internal/buildinfo"
	"github.com/meijia115/2027vpshub/internal/installer"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printUsage(stdout)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintf(stdout, "vpshub-installer %s (commit %s, built %s)\n", buildinfo.Version, buildinfo.Commit, buildinfo.BuiltAt)
		return 0
	}
	if args[0] != "install" {
		fmt.Fprintln(stderr, "vpshub-installer：不支持的参数；请使用 install 或 --help。")
		return 2
	}
	flags := flag.NewFlagSet("vpshub-installer install", flag.ContinueOnError)
	flags.SetOutput(stderr)
	binary := flags.String("binary", "", "已验证的面板二进制路径（由签名引导脚本传入）")
	binarySHA := flags.String("binary-sha256", "", "面板二进制的 SHA-256（由签名引导脚本传入）")
	version := flags.String("version", "", "本次已签名发布的版本（由签名引导脚本传入）")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || strings.TrimSpace(*binary) == "" || strings.TrimSpace(*binarySHA) == "" || strings.TrimSpace(*version) == "" {
		fmt.Fprintln(stderr, "vpshub-installer install：缺少 --binary、--binary-sha256 或 --version；请通过官方签名引导脚本运行。")
		return 2
	}
	installer.HardenUmask()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opts := installer.Options{
		Root:              "/",
		BinaryPath:        *binary,
		BinarySHA256:      *binarySHA,
		ReleaseVersion:    *version,
		In:                stdin,
		Out:               stdout,
		Color:             term.IsTerminal(int(os.Stdout.Fd())),
		AllowNonTTYSecret: false,
	}
	if err := installer.New(opts).Install(ctx); err != nil {
		fmt.Fprintf(stderr, "vpshub-installer：%v\n", err)
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "VPS Hub 一键安装程序（仅全新安装 v1）")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "日常安装请执行 README 中的一条命令；签名引导脚本会在验签后自动调用本程序。")
	fmt.Fprintln(w, "  vpshub-installer install --binary <路径> --binary-sha256 <摘要> --version <版本>")
	fmt.Fprintln(w, "  vpshub-installer version")
	fmt.Fprintln(w, "本程序不会覆盖已有 VPS Hub 数据，不修改系统或云防火墙，也不提供升级或卸载。")
}
