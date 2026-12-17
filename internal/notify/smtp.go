// Package notify implements Phase 1 SMTP configuration, encrypted credential
// storage, test email delivery, and an auth.AlertSink adapter.
package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
)

const (
	settingSMTPConfig = "smtp.config"
	smtpPasswordAAD   = "vpshub-smtp-password-v1"
)

// EventToggles controls which alert categories send email notifications.
// BackupFailed is mandatory and forced true.
type EventToggles struct {
	LoginAlert      bool `json:"login_alert"`
	BruteforceAlert bool `json:"bruteforce_alert"`
	ServiceCrash    bool `json:"service_crash"`
	OpenIPAlert     bool `json:"openip_alert"`
	DiskLow         bool `json:"disk_low"`
	TrafficWarn     bool `json:"traffic_warn"`
	BackupFailed    bool `json:"backup_failed"`
}

// DefaultEventToggles returns safe default notification flags.
func DefaultEventToggles() EventToggles {
	return EventToggles{
		LoginAlert:      false,
		BruteforceAlert: true,
		ServiceCrash:    true,
		OpenIPAlert:     true,
		DiskLow:         true,
		TrafficWarn:     true,
		BackupFailed:    true,
	}
}

// StoredConfig is persisted in SQLite settings with an AES-GCM encrypted password.
type StoredConfig struct {
	Enabled     bool         `json:"enabled"`
	Host        string       `json:"host"`
	Port        int          `json:"port"`
	TLSMode     string       `json:"tls_mode"` // "tls" (465), "starttls" (587), "none"
	Username    string       `json:"username"`
	PasswordEnc string       `json:"password_enc,omitempty"`
	From        string       `json:"from"`
	To          string       `json:"to"`
	Events      EventToggles `json:"events"`
}

// PublicConfig is returned to the UI without exposing the SMTP password.
type PublicConfig struct {
	Enabled     bool         `json:"enabled"`
	Host        string       `json:"host"`
	Port        int          `json:"port"`
	TLSMode     string       `json:"tls_mode"`
	Username    string       `json:"username"`
	HasPassword bool         `json:"has_password"`
	From        string       `json:"from"`
	To          string       `json:"to"`
	Events      EventToggles `json:"events"`
}

// UpdateRequest updates SMTP settings. Leaving Password empty keeps the existing secret.
type UpdateRequest struct {
	Enabled  bool         `json:"enabled"`
	Host     string       `json:"host"`
	Port     int          `json:"port"`
	TLSMode  string       `json:"tls_mode"`
	Username string       `json:"username"`
	Password string       `json:"password,omitempty"`
	From     string       `json:"from"`
	To       string       `json:"to"`
	Events   EventToggles `json:"events"`
}

// SendFunc sends one email message (swappable in tests).
type SendFunc func(ctx context.Context, cfg StoredConfig, password, subject, body string) error

// Service manages SMTP configuration and asynchronous AlertSink dispatch.
type Service struct {
	authSvc *auth.Service
	logger  *slog.Logger
	sender  SendFunc
	mu      sync.Mutex
	sem     chan struct{}
}

// NewService creates an SMTP notifier bound to authSvc.
func NewService(authSvc *auth.Service, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		authSvc: authSvc,
		logger:  logger,
		sender:  sendSMTP,
		sem:     make(chan struct{}, 4),
	}
}

// SetSender overrides the transport sender (for unit tests).
func (s *Service) SetSender(fn SendFunc) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.sender = fn
	s.mu.Unlock()
}

func (s *Service) loadStored(ctx context.Context) (StoredConfig, error) {
	raw, err := s.authSvc.GetSetting(ctx, settingSMTPConfig)
	if err != nil {
		return StoredConfig{}, err
	}
	if strings.TrimSpace(raw) == "" {
		return StoredConfig{
			Port:    465,
			TLSMode: "tls",
			Events:  DefaultEventToggles(),
		}, nil
	}
	var cfg StoredConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return StoredConfig{}, fmt.Errorf("decode smtp config: %w", err)
	}
	cfg.Events.BackupFailed = true
	if cfg.Port <= 0 {
		cfg.Port = 465
	}
	if cfg.TLSMode == "" {
		cfg.TLSMode = "tls"
	}
	return cfg, nil
}

// Public returns the current SMTP config without secret values.
func (s *Service) Public(ctx context.Context) (PublicConfig, error) {
	cfg, err := s.loadStored(ctx)
	if err != nil {
		return PublicConfig{}, err
	}
	return PublicConfig{
		Enabled:     cfg.Enabled,
		Host:        cfg.Host,
		Port:        cfg.Port,
		TLSMode:     cfg.TLSMode,
		Username:    cfg.Username,
		HasPassword: strings.TrimSpace(cfg.PasswordEnc) != "",
		From:        cfg.From,
		To:          cfg.To,
		Events:      cfg.Events,
	}, nil
}

// Save validates and persists SMTP settings.
func (s *Service) Save(ctx context.Context, req UpdateRequest) (PublicConfig, error) {
	existing, err := s.loadStored(ctx)
	if err != nil {
		return PublicConfig{}, err
	}
	tlsMode := strings.ToLower(strings.TrimSpace(req.TLSMode))
	if tlsMode == "" {
		tlsMode = "tls"
	}
	switch tlsMode {
	case "tls", "starttls", "none":
	default:
		return PublicConfig{}, errors.New("TLS 模式仅支持 tls、starttls 或 none")
	}
	port := req.Port
	if port == 0 {
		if tlsMode == "tls" {
			port = 465
		} else {
			port = 587
		}
	}
	if port < 1 || port > 65535 {
		return PublicConfig{}, errors.New("SMTP 端口必须在 1–65535 之间")
	}
	host := strings.TrimSpace(req.Host)
	from := strings.TrimSpace(req.From)
	to := strings.TrimSpace(req.To)
	if req.Enabled {
		if host == "" || from == "" || to == "" {
			return PublicConfig{}, errors.New("启用邮件通知时，SMTP 服务器、发件人与收件人不能为空")
		}
		if strings.ContainsAny(host+from+to, "\r\n") {
			return PublicConfig{}, errors.New("邮件配置包含非法换行符")
		}
	}
	passwordEnc := existing.PasswordEnc
	if req.Password != "" {
		sealed, err := s.authSvc.SealBytes([]byte(req.Password), smtpPasswordAAD)
		if err != nil {
			return PublicConfig{}, fmt.Errorf("加密 SMTP 密码失败：%w", err)
		}
		passwordEnc = sealed
	}
	events := req.Events
	events.BackupFailed = true
	cfg := StoredConfig{
		Enabled:     req.Enabled,
		Host:        host,
		Port:        port,
		TLSMode:     tlsMode,
		Username:    strings.TrimSpace(req.Username),
		PasswordEnc: passwordEnc,
		From:        from,
		To:          to,
		Events:      events,
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return PublicConfig{}, err
	}
	if err := s.authSvc.PutSetting(ctx, settingSMTPConfig, string(encoded)); err != nil {
		return PublicConfig{}, err
	}
	return PublicConfig{
		Enabled:     cfg.Enabled,
		Host:        cfg.Host,
		Port:        cfg.Port,
		TLSMode:     cfg.TLSMode,
		Username:    cfg.Username,
		HasPassword: cfg.PasswordEnc != "",
		From:        cfg.From,
		To:          cfg.To,
		Events:      cfg.Events,
	}, nil
}

// SendTest sends a test email using either the request payload (falling back to
// stored password if omitted) or the currently saved config.
func (s *Service) SendTest(ctx context.Context, req *UpdateRequest) error {
	stored, err := s.loadStored(ctx)
	if err != nil {
		return err
	}
	cfg := stored
	password := ""
	if req != nil && strings.TrimSpace(req.Host) != "" {
		cfg.Host = strings.TrimSpace(req.Host)
		cfg.Port = req.Port
		if cfg.Port <= 0 {
			cfg.Port = 465
		}
		cfg.TLSMode = strings.ToLower(strings.TrimSpace(req.TLSMode))
		if cfg.TLSMode == "" {
			cfg.TLSMode = "tls"
		}
		cfg.Username = strings.TrimSpace(req.Username)
		cfg.From = strings.TrimSpace(req.From)
		cfg.To = strings.TrimSpace(req.To)
		password = req.Password
	}
	if password == "" && stored.PasswordEnc != "" {
		plain, err := s.authSvc.OpenBytes(stored.PasswordEnc, smtpPasswordAAD)
		if err != nil {
			return errors.New("解密已保存的 SMTP 密码失败")
		}
		defer clear(plain)
		password = string(plain)
	}
	if cfg.Host == "" || cfg.From == "" || cfg.To == "" {
		return errors.New("请先填写完整的 SMTP 服务器、发件人和收件人地址")
	}
	s.mu.Lock()
	sender := s.sender
	s.mu.Unlock()
	return sender(ctx, cfg, password, "[VPS Hub] 测试邮件通知", "这是一封来自 VPS Hub 面板的 SMTP 测试邮件，收到即表示通知配置工作正常。")
}

// SendAlert sends an alert notification immediately (used by CLI tools like vps_openip).
func (s *Service) SendAlert(ctx context.Context, subject, body string) error {
	cfg, err := s.loadStored(ctx)
	if err != nil || !cfg.Enabled {
		return err
	}
	password := ""
	if cfg.PasswordEnc != "" {
		plain, err := s.authSvc.OpenBytes(cfg.PasswordEnc, smtpPasswordAAD)
		if err != nil {
			return err
		}
		defer clear(plain)
		password = string(plain)
	}
	s.mu.Lock()
	sender := s.sender
	s.mu.Unlock()
	return sender(ctx, cfg, password, subject, body)
}

// Notify implements auth.AlertSink without blocking authentication paths.
func (s *Service) Notify(ctx context.Context, event auth.AuditEvent) error {
	cfg, err := s.loadStored(ctx)
	if err != nil || !cfg.Enabled {
		return nil
	}
	subject, body, ok := formatAuditAlert(event, cfg.Events)
	if !ok {
		return nil
	}
	select {
	case s.sem <- struct{}{}:
		go func() {
			defer func() { <-s.sem }()
			sendCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := s.SendAlert(sendCtx, subject, body); err != nil {
				s.logger.Warn("send SMTP alert failed", "event", string(event.Type))
			}
		}()
	default:
		s.logger.Warn("SMTP alert queue full, dropping alert", "event", string(event.Type))
	}
	return nil
}

func formatAuditAlert(event auth.AuditEvent, toggles EventToggles) (string, string, bool) {
	ts := event.OccurredAt.Local().Format("2006-01-02 15:04:05")
	switch event.Type {
	case auth.EventLoginSucceeded:
		if !toggles.LoginAlert {
			return "", "", false
		}
		return "[VPS Hub] 管理员登录提醒", fmt.Sprintf("时间：%s\n管理员已通过面板登录认证。", ts), true
	case auth.EventLoginLocked:
		if !toggles.BruteforceAlert {
			return "", "", false
		}
		return "[VPS Hub] 异地/多次失败触发临时锁定告警", fmt.Sprintf("时间：%s\n面板检测到连续登录失败并已触发临时锁定防护。", ts), true
	case auth.EventOpenIPEnabled:
		if !toggles.OpenIPAlert {
			return "", "", false
		}
		return "[VPS Hub] 临时 IP 直连入口已开放", fmt.Sprintf("时间：%s\n有人在服务器终端执行了 vps_openip 临时开放 IP 直连，详情：%v", ts, event.Details), true
	case auth.EventOpenIPDisabled:
		if !toggles.OpenIPAlert {
			return "", "", false
		}
		return "[VPS Hub] 临时 IP 直连入口已关闭", fmt.Sprintf("时间：%s\n临时 IP 直连入口已手动关闭，恢复仅域名访问。", ts), true
	case auth.EventServiceCrash:
		if !toggles.ServiceCrash {
			return "", "", false
		}
		return "[VPS Hub] 核心服务异常状态告警", fmt.Sprintf("时间：%s\n检测到核心服务状态异常：%v", ts, event.Details), true
	default:
		return "", "", false
	}
}

func sendSMTP(ctx context.Context, cfg StoredConfig, password, subject, body string) error {
	if strings.ContainsAny(cfg.Host+cfg.From+cfg.To+subject, "\r\n") {
		return errors.New("SMTP 参数包含非法控制字符")
	}
	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	dialer := &net.Dialer{Timeout: 8 * time.Second}

	var conn net.Conn
	var err error
	if cfg.TLSMode == "tls" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				ServerName: cfg.Host,
				MinVersion: tls.VersionTLS12,
			},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("连接 SMTP 服务器 %s 失败：%w", addr, err)
	}
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("初始化 SMTP 会话失败：%w", err)
	}
	defer client.Close()

	if cfg.TLSMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP 服务器不支持 STARTTLS")
		}
		if err := client.StartTLS(&tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("STARTTLS 握手失败：%w", err)
		}
	}
	if cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", cfg.Username, password, cfg.Host)); err != nil {
			return fmt.Errorf("SMTP 账号密码认证失败：%w", err)
		}
	}
	if err := client.Mail(cfg.From); err != nil {
		return fmt.Errorf("SMTP 发件人被拒绝：%w", err)
	}
	for _, rcpt := range strings.Split(cfg.To, ",") {
		rcpt = strings.TrimSpace(rcpt)
		if rcpt == "" {
			continue
		}
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("SMTP 收件人 %s 被拒绝：%w", rcpt, err)
		}
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA 失败：%w", err)
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		cfg.From, cfg.To, subject, body)
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return fmt.Errorf("写入邮件内容失败：%w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("提交邮件失败：%w", err)
	}
	return client.Quit()
}
