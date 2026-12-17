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
	xrayArchive := flags.String("xray-archive", "", "已验签的官方 Xray zip 路径（由签名引导脚本传入）")
	xrayFilename := flags.String("xray-filename", "", "受签清单声明的 Xray 归档文件名")
	xraySHA := flags.String("xray-sha256", "", "受签清单声明的 Xray 归档 SHA-256")
	xraySize := flags.Int64("xray-size", 0, "受签清单声明的 Xray 归档字节数")
	xrayVersion := flags.String("xray-version", "", "受签清单声明的 Xray 版本标签")
	caddyArchive := flags.String("caddy-archive", "", "已验签的官方 Caddy tar.gz 路径（由签名引导脚本传入）")
	caddyFilename := flags.String("caddy-filename", "", "受签清单声明的 Caddy 归档文件名")
	caddySHA := flags.String("caddy-sha256", "", "受签清单声明的 Caddy 归档 SHA-256")
	caddySize := flags.Int64("caddy-size", 0, "受签清单声明的 Caddy 归档字节数")
	caddyVersion := flags.String("caddy-version", "", "受签清单声明的 Caddy 版本标签")
	allowPort80InUse := flags.Bool("allow-port-80-in-use", false, "测试用途：允许 TCP 80 已被占用时继续安装")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	missing := flags.NArg() != 0 || strings.TrimSpace(*binary) == "" || strings.TrimSpace(*binarySHA) == "" || strings.TrimSpace(*version) == "" ||
		strings.TrimSpace(*xrayArchive) == "" || strings.TrimSpace(*xrayFilename) == "" || strings.TrimSpace(*xraySHA) == "" || *xraySize <= 0 || strings.TrimSpace(*xrayVersion) == "" ||
		strings.TrimSpace(*caddyArchive) == "" || strings.TrimSpace(*caddyFilename) == "" || strings.TrimSpace(*caddySHA) == "" || *caddySize <= 0 || strings.TrimSpace(*caddyVersion) == ""
	if missing {
		fmt.Fprintln(stderr, "vpshub-installer install：缺少面板或 Xray/Caddy 的受签文件参数；请通过官方签名引导脚本运行。")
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
		AllowPort80InUse:  *allowPort80InUse,
		XrayArchivePath:   *xrayArchive,
		XrayFilename:      *xrayFilename,
		XraySHA256:        *xraySHA,
		XraySize:          *xraySize,
		XrayVersion:       *xrayVersion,
		CaddyArchivePath:  *caddyArchive,
		CaddyFilename:     *caddyFilename,
		CaddySHA256:       *caddySHA,
		CaddySize:         *caddySize,
		CaddyVersion:      *caddyVersion,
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
	fmt.Fprintln(w, "VPS Hub 一键安装程序（仅全新安装 v2：面板 + Xray + Caddy，不配置代理节点）")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "日常安装请执行 README 中的一条命令；签名引导脚本会在验签后自动调用本程序。")
	fmt.Fprintln(w, "  vpshub-installer install --binary <路径> --binary-sha256 <摘要> --version <版本>")
	fmt.Fprintln(w, "    --xray-archive <路径> --xray-filename <文件> --xray-sha256 <摘要> --xray-size <字节> --xray-version <版本>")
	fmt.Fprintln(w, "    --caddy-archive <路径> --caddy-filename <文件> --caddy-sha256 <摘要> --caddy-size <字节> --caddy-version <版本>")
	fmt.Fprintln(w, "  vpshub-installer version")
	fmt.Fprintln(w, "本程序不会覆盖已有 VPS Hub 数据，不修改系统或云防火墙，不配置任何代理节点，也不提供升级或卸载。")
}
