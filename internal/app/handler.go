// Package app wires the M2 VPS Hub HTTP surface.
package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/ctl"
	"github.com/meijia115/2027vpshub/internal/notify"
	"github.com/meijia115/2027vpshub/internal/sysinfo"
)

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

type handler struct {
	version     string
	webFS       fs.FS
	assets      fs.FS
	index       []byte
	secure      bool
	logger      *slog.Logger
	svc         *auth.Service
	entry       string
	entryPrefix string
	ctl         *ctl.Client
	collector   *sysinfo.Collector
	notifier    *notify.Service
	openIPFile  string
}

// NewHandler builds the M2 surface: a health probe, embedded hashed assets, and
// one configured entry path whose UI and API share a strict same-origin/CSRF
// policy. No default admin route or unauthenticated management endpoint exists.
func NewHandler(version string, webFS fs.FS, secure bool, logger *slog.Logger, svc *auth.Service) (http.Handler, error) {
	if svc == nil {
		return nil, errors.New("authentication service is required")
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	entry := svc.EntryPath()
	if err := auth.ValidateEntryPath(entry); err != nil {
		return nil, fmt.Errorf("invalid configured entry path: %w", err)
	}
	index, err := fs.ReadFile(webFS, "index.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded index.html: %w", err)
	}
	assets, err := fs.Sub(webFS, "assets")
	if err != nil {
		return nil, fmt.Errorf("open embedded assets: %w", err)
	}
	h := &handler{
		version:     strings.TrimSpace(version),
		webFS:       webFS,
		assets:      assets,
		index:       index,
		secure:      secure,
		logger:      logger,
		svc:         svc,
		entry:       entry,
		entryPrefix: "/" + entry,
		ctl:         ctl.NewClient(""),
		collector:   sysinfo.NewCollector(),
		notifier:    notify.NewService(svc, logger),
	}
	svc.AddSink(h.notifier)
	if h.version == "" {
		h.version = "unknown"
	}
	var root http.Handler = http.HandlerFunc(h.route)
	root = h.recoverPanics(root)
	root = h.logRequests(root)
	root = h.securityHeaders(root)
	return root, nil
}

func (h *handler) route(w http.ResponseWriter, r *http.Request) {
	if !h.checkIPDirectAllowed(w, r) {
		return
	}
	path := r.URL.Path
	entryPrefix := "/" + h.svc.EntryPath()
	switch {
	case path == "/healthz":
		h.methodOnly(w, r, http.MethodGet, h.health)
	case path == "/favicon.svg":
		h.methodOnly(w, r, http.MethodGet, h.favicon)
	case strings.HasPrefix(path, "/assets/"):
		h.methodOnly(w, r, http.MethodGet, h.asset)
	case strings.HasPrefix(path, entryPrefix+"/api/"):
		rest := strings.TrimPrefix(path, entryPrefix+"/api/")
		h.serveAPI(w, r, rest)
	case path == entryPrefix+"/":
		h.methodOnly(w, r, http.MethodGet, h.home)
	default:
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
	}
}

func (h *handler) methodOnly(w http.ResponseWriter, r *http.Request, method string, next http.HandlerFunc) {
	if r.Method != method {
		w.Header().Set("Allow", method)
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	next(w, r)
}

func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(struct {
		Status  string `json:"status"`
		Service string `json:"service"`
		Version string `json:"version"`
	}{Status: "ok", Service: "vpshub", Version: h.version})
}

func (h *handler) home(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(h.index))
}

func (h *handler) favicon(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(h.webFS, "favicon.svg")
	if errors.Is(err, fs.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.logger.Error("read embedded favicon", "error", err)
		http.Error(w, "服务暂时不可用", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeContent(w, r, "favicon.svg", time.Time{}, bytes.NewReader(data))
}

func (h *handler) asset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/assets/")
	if !safeAssetName(name) {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(h.assets, name)
	if errors.Is(err, fs.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.logger.Error("read embedded frontend asset", "error", err)
		http.Error(w, "服务暂时不可用", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

func safeAssetName(name string) bool {
	if name == "" || len(name) > 128 || name[0] == '.' || strings.ContainsAny(name, `/\`) {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func (h *handler) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := w.Header()
		headers.Set("Content-Security-Policy", contentSecurityPolicy)
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Set("X-Frame-Options", "DENY")
		headers.Set("Referrer-Policy", "no-referrer")
		headers.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		headers.Set("Cross-Origin-Resource-Policy", "same-origin")
		headers.Set("Cross-Origin-Opener-Policy", "same-origin")
		headers.Set("X-Permitted-Cross-Domain-Policies", "none")
		if h.secure {
			headers.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// safeLogPath intentionally omits the configured entry segment, query strings,
// request bodies, and unknown paths. Logs therefore never carry a login URL,
// session token, TOTP secret, or user-supplied text.
func (h *handler) safeLogPath(path string) string {
	switch path {
	case "/", "/healthz", "/favicon.svg":
		return path
	}
	if strings.HasPrefix(path, "/assets/") {
		return "/assets/{asset}"
	}
	if !strings.HasPrefix(path, h.entryPrefix+"/") {
		return "/{unmatched}"
	}
	rest := strings.TrimPrefix(path, h.entryPrefix)
	if rest == "/" {
		return "/{entry}/"
	}
	switch rest {
	case "/api/auth/context", "/api/auth/login", "/api/auth/totp", "/api/auth/logout", "/api/session",
		"/api/security/password", "/api/security/totp/setup", "/api/security/totp/confirm",
		"/api/security/totp/disable", "/api/security/recovery-codes/regenerate":
		return "/{entry}" + rest
	}
	if strings.HasPrefix(rest, "/api/") {
		return "/{entry}/api/{other}"
	}
	return "/{entry}/{other}"
}

func (h *handler) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		attrs := []any{
			"method", r.Method,
			"path", h.safeLogPath(r.URL.Path),
			"status", status,
			"duration_ms", time.Since(started).Milliseconds(),
		}
		if r.URL.Path == "/healthz" {
			h.logger.Debug("health request", attrs...)
			return
		}
		h.logger.Info("http request", attrs...)
	})
}

func (h *handler) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			recovered := recover()
			if recovered == nil {
				return
			}
			if recovered == http.ErrAbortHandler {
				panic(recovered)
			}
			// Do not log the panic value or request headers/body: either can
			// contain sensitive values. The safe route label locates failures.
			h.logger.Error("recovered request panic", "method", r.Method, "path", h.safeLogPath(r.URL.Path))
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"internal server error"}`+"\n")
		}()
		next.ServeHTTP(w, r)
	})
}
