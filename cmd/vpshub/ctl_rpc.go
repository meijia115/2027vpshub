package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/meijia115/2027vpshub/internal/ctl"
)

func runCTLRPC(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("vpshub ctl-rpc", flag.ContinueOnError)
	flags.SetOutput(stderr)
	socketPath := flags.String("socket", "", "可选：手动监听 Unix 套接字路径（默认接管 systemd socket）")
	idleTimeout := flags.Duration("idle-timeout", 3*time.Second, "无请求空闲自动退出时长（0 表示常驻）")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "vpshub ctl-rpc: 不支持位置参数")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		ln  net.Listener
		err error
	)
	if strings.TrimSpace(*socketPath) != "" {
		_ = os.Remove(*socketPath)
		ln, err = net.Listen("unix", *socketPath)
		if err != nil {
			fmt.Fprintf(stderr, "vpshub ctl-rpc: 监听 %s 失败：%v\n", *socketPath, err)
			return 1
		}
		_ = os.Chmod(*socketPath, 0o660)
	} else {
		ln, err = ctl.AdoptSystemdSocket()
		if err != nil {
			fmt.Fprintf(stderr, "vpshub ctl-rpc: %v\n", err)
			return 1
		}
	}
	defer ln.Close()

	if err := ctl.ServeListener(ctx, ln, ctl.NewRealExecutor(), *idleTimeout, false); err != nil {
		fmt.Fprintf(stderr, "vpshub ctl-rpc: %v\n", err)
		return 1
	}
	return 0
}
