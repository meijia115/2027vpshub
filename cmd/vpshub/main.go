// Command vpshub is the VPS Hub panel skeleton. M1 exposes only a health
// endpoint and the embedded Chinese landing page.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/meijia115/2027vpshub/internal/app"
	"github.com/meijia115/2027vpshub/internal/buildinfo"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	os.Exit(run(os.Args[1:], logger))
}

func run(args []string, logger *slog.Logger) int {
	flags := flag.NewFlagSet("vpshub", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	listen := flags.String("listen", "127.0.0.1:10443", "panel listen address; HTTP locally unless --tls-cert and --tls-key are supplied")
	tlsCert := flags.String("tls-cert", "", "PEM certificate chain file for HTTPS")
	tlsKey := flags.String("tls-key", "", "PEM private key file for HTTPS")
	shutdownTimeout := flags.Duration("shutdown-timeout", 10*time.Second, "maximum graceful shutdown time")
	showVersion := flags.Bool("version", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "vpshub: unexpected positional arguments; use --help")
		return 2
	}
	if *showVersion {
		fmt.Fprintf(os.Stdout, "vpshub %s (commit %s, built %s)\n", buildinfo.Version, buildinfo.Commit, buildinfo.BuiltAt)
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := app.Run(ctx, app.Config{
		ListenAddr:      *listen,
		TLSCertFile:     *tlsCert,
		TLSKeyFile:      *tlsKey,
		ShutdownTimeout: *shutdownTimeout,
	}, buildinfo.Version, logger, nil)
	if err != nil {
		logger.Error("VPS Hub stopped with error", "error", err)
		return 1
	}
	return 0
}
