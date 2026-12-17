package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/sysinfo"
	"github.com/meijia115/2027vpshub/web"
)

const defaultShutdownTimeout = 10 * time.Second

// Config describes one panel listener and the already-initialized local state
// directory. TLS is enabled only when both TLS files are supplied. Binding
// privileged ports such as 80/443 is intentionally not part of M2 and is never
// done by default.
type Config struct {
	ListenAddr      string
	TLSCertFile     string
	TLSKeyFile      string
	DataDir         string
	ShutdownTimeout time.Duration
}

// Run serves the panel until ctx is cancelled, then drains in-flight requests.
// ready, when non-nil, must have capacity for one value; it receives the bound
// listener address (useful for tests using port 0).
func Run(ctx context.Context, cfg Config, version string, logger *slog.Logger, ready chan<- net.Addr) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return errors.New("listen address is required")
	}
	if cfg.ShutdownTimeout < 0 {
		return errors.New("shutdown timeout cannot be negative")
	}
	if cfg.ShutdownTimeout == 0 {
		cfg.ShutdownTimeout = defaultShutdownTimeout
	}
	tlsEnabled := cfg.TLSCertFile != "" || cfg.TLSKeyFile != ""
	if tlsEnabled && (cfg.TLSCertFile == "" || cfg.TLSKeyFile == "") {
		return errors.New("both TLS certificate and key files are required to enable HTTPS")
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return errors.New("data directory is required; initialize the panel with 'vpshub init' first")
	}

	tlsConfig, err := loadTLSConfig(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return err
	}
	service, err := auth.Open(ctx, auth.OpenOptions{DataDir: cfg.DataDir, Logger: logger})
	if err != nil {
		return fmt.Errorf("open initialized panel state: %w", err)
	}
	defer func() {
		if closeErr := service.Close(); closeErr != nil {
			logger.Error("close panel state failed", "error", closeErr)
		}
	}()
	webFS, err := web.Dist()
	if err != nil {
		return fmt.Errorf("open embedded frontend: %w", err)
	}
	publicHandler, err := NewHandler(version, webFS, tlsEnabled, logger, service)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.ListenAddr, err)
	}
	defer listener.Close()

	server := &http.Server{
		Handler:           publicHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		TLSConfig:         tlsConfig,
	}

	serveErr := make(chan error, 1)
	go func() {
		if tlsConfig != nil {
			serveErr <- server.ServeTLS(listener, "", "")
			return
		}
		serveErr <- server.Serve(listener)
	}()
	logger.Info("VPS Hub listening", "addr", listener.Addr().String(), "tls", tlsEnabled, "version", version)
	if ready != nil {
		ready <- listener.Addr()
	}

	// Background lightweight telemetry sampler keeps monthly outbound traffic
	// accurate even while no browser tab is open on the dashboard.
	go func() {
		col := sysinfo.NewCollector()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				col.Sample()
				tCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				_, _ = col.UpdateAndReadTraffic(tCtx, service.DB(), time.Now())
				cancel()
			}
		}
	}()

	select {
	case err := <-serveErr:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve HTTP: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		err := <-serveErr
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve HTTP during shutdown: %w", err)
		}
		logger.Info("VPS Hub stopped gracefully")
		return nil
	}
}

func loadTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		return nil, nil
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate/key: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}, nil
}
