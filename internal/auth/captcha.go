package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	settingCaptchaConfig = "captcha.config"
	turnstileVerifyURL   = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	recaptchaVerifyURL   = "https://www.google.com/recaptcha/api/siteverify"
	captchaAAD           = "vpshub-captcha-secret-v1"
)

// CaptchaConfig is the persisted settings payload for Turnstile / reCAPTCHA.
type CaptchaConfig struct {
	Enabled   bool   `json:"enabled"`
	Provider  string `json:"provider"`
	SiteKey   string `json:"site_key"`
	SecretEnc string `json:"secret_enc,omitempty"`
}

// PublicCaptchaInfo is safe to expose to the login page and settings UI.
type PublicCaptchaInfo struct {
	Enabled   bool   `json:"enabled"`
	Provider  string `json:"provider"`
	SiteKey   string `json:"site_key"`
	HasSecret bool   `json:"has_secret"`
}

// CaptchaVerifier verifies Cloudflare Turnstile or Google reCAPTCHA tokens.
type CaptchaVerifier struct {
	Client       *http.Client
	TurnstileURL string
	RecaptchaURL string
}

// NewCaptchaVerifier creates a verifier with bounded timeouts.
func NewCaptchaVerifier(client *http.Client) *CaptchaVerifier {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &CaptchaVerifier{
		Client:       client,
		TurnstileURL: turnstileVerifyURL,
		RecaptchaURL: recaptchaVerifyURL,
	}
}

func normalizeCaptchaProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "turnstile", "cloudflare", "cloudflare_turnstile":
		return "turnstile"
	case "recaptcha", "google", "google_recaptcha":
		return "recaptcha"
	default:
		return ""
	}
}

func (v *CaptchaVerifier) Verify(ctx context.Context, provider, secret, token, remoteIP string) error {
	provider = normalizeCaptchaProvider(provider)
	if provider == "" {
		return publicError(CodeInvalidRequest, "不支持的人机验证服务商（仅支持 Turnstile 或 reCAPTCHA）")
	}
	if strings.TrimSpace(secret) == "" {
		return publicError(CodeInvalidRequest, "人机验证 Secret Key 不能为空")
	}
	if strings.TrimSpace(token) == "" {
		return publicError(CodeInvalidRequest, "请先完成人机验证")
	}
	endpoint := v.TurnstileURL
	if provider == "recaptcha" {
		endpoint = v.RecaptchaURL
	}
	form := url.Values{}
	form.Set("secret", strings.TrimSpace(secret))
	form.Set("response", strings.TrimSpace(token))
	if strings.TrimSpace(remoteIP) != "" {
		form.Set("remoteip", strings.TrimSpace(remoteIP))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return internalError("build captcha verification request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := v.Client.Do(req)
	if err != nil {
		return publicError(CodeInvalidRequest, "连接人机验证服务失败，请检查网络后重试")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return publicError(CodeInvalidRequest, "读取人机验证响应失败")
	}
	if resp.StatusCode != http.StatusOK {
		return publicError(CodeInvalidRequest, "人机验证服务返回异常状态")
	}
	var parsed struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return publicError(CodeInvalidRequest, "人机验证响应格式无效")
	}
	if !parsed.Success {
		return publicError(CodeInvalidRequest, "人机验证未通过，请确认密钥与域名配置无误后重试")
	}
	return nil
}

// SetCaptchaVerifier replaces the verifier (primarily for tests).
func (s *Service) SetCaptchaVerifier(v *CaptchaVerifier) {
	if v == nil {
		return
	}
	s.mu.Lock()
	s.captcha = v
	s.mu.Unlock()
}

func (s *Service) loadCaptchaConfig(ctx context.Context) (CaptchaConfig, error) {
	raw, err := s.GetSetting(ctx, settingCaptchaConfig)
	if err != nil {
		return CaptchaConfig{}, err
	}
	if strings.TrimSpace(raw) == "" {
		return CaptchaConfig{}, nil
	}
	var cfg CaptchaConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return CaptchaConfig{}, internalError("decode captcha config", err)
	}
	return cfg, nil
}

func (s *Service) decryptCaptchaSecret(cfg CaptchaConfig) (string, error) {
	if strings.TrimSpace(cfg.SecretEnc) == "" {
		return "", nil
	}
	blob, err := base64.StdEncoding.DecodeString(cfg.SecretEnc)
	if err != nil {
		return "", errors.New("decode encrypted captcha secret")
	}
	plain, err := s.vault.Decrypt(blob, []byte(captchaAAD))
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return string(plain), nil
}

// CaptchaInfo returns the public captcha configuration (without secret).
func (s *Service) CaptchaInfo(ctx context.Context) (PublicCaptchaInfo, error) {
	cfg, err := s.loadCaptchaConfig(ctx)
	if err != nil {
		return PublicCaptchaInfo{}, err
	}
	return PublicCaptchaInfo{
		Enabled:   cfg.Enabled,
		Provider:  cfg.Provider,
		SiteKey:   cfg.SiteKey,
		HasSecret: strings.TrimSpace(cfg.SecretEnc) != "",
	}, nil
}

// TestCaptcha validates a test token with the chosen provider using the
// provided secret (or the stored secret if secret is empty).
func (s *Service) TestCaptcha(ctx context.Context, provider, siteKey, secret, token, ip string) error {
	norm := normalizeCaptchaProvider(provider)
	if norm == "" {
		return publicError(CodeInvalidRequest, "请选择 Turnstile 或 reCAPTCHA")
	}
	if strings.TrimSpace(siteKey) == "" {
		return publicError(CodeInvalidRequest, "Site Key 不能为空")
	}
	sec := strings.TrimSpace(secret)
	if sec == "" {
		existing, err := s.loadCaptchaConfig(ctx)
		if err != nil {
			return err
		}
		if existing.Provider == norm {
			sec, err = s.decryptCaptchaSecret(existing)
			if err != nil {
				return internalError("decrypt captcha secret", err)
			}
		}
	}
	s.mu.RLock()
	v := s.captcha
	s.mu.RUnlock()
	if v == nil {
		v = NewCaptchaVerifier(nil)
	}
	return v.Verify(ctx, norm, sec, token, ip)
}

// UpdateCaptcha updates captcha settings. Enabling captcha requires passing a
// live testToken verification first so admins cannot lock themselves out.
func (s *Service) UpdateCaptcha(ctx context.Context, userID int64, enabled bool, provider, siteKey, secret, testToken, ip string) (PublicCaptchaInfo, error) {
	existing, err := s.loadCaptchaConfig(ctx)
	if err != nil {
		return PublicCaptchaInfo{}, err
	}
	norm := normalizeCaptchaProvider(provider)
	if !enabled {
		if norm == "" {
			norm = existing.Provider
		}
		cfg := CaptchaConfig{
			Enabled:   false,
			Provider:  norm,
			SiteKey:   strings.TrimSpace(siteKey),
			SecretEnc: existing.SecretEnc,
		}
		if strings.TrimSpace(secret) != "" {
			enc, err := s.vault.Encrypt([]byte(strings.TrimSpace(secret)), []byte(captchaAAD))
			if err != nil {
				return PublicCaptchaInfo{}, internalError("encrypt captcha secret", err)
			}
			cfg.SecretEnc = base64.StdEncoding.EncodeToString(enc)
		}
		if err := s.saveCaptchaConfig(ctx, userID, cfg, ip); err != nil {
			return PublicCaptchaInfo{}, err
		}
		return PublicCaptchaInfo{Enabled: false, Provider: cfg.Provider, SiteKey: cfg.SiteKey, HasSecret: cfg.SecretEnc != ""}, nil
	}

	if norm == "" {
		return PublicCaptchaInfo{}, publicError(CodeInvalidRequest, "请选择人机验证服务商（Turnstile 或 reCAPTCHA）")
	}
	siteKey = strings.TrimSpace(siteKey)
	if siteKey == "" {
		return PublicCaptchaInfo{}, publicError(CodeInvalidRequest, "Site Key 不能为空")
	}
	sec := strings.TrimSpace(secret)
	secretEnc := existing.SecretEnc
	if sec == "" {
		if existing.Provider == norm && existing.SecretEnc != "" {
			sec, err = s.decryptCaptchaSecret(existing)
			if err != nil {
				return PublicCaptchaInfo{}, internalError("decrypt captcha secret", err)
			}
		} else {
			return PublicCaptchaInfo{}, publicError(CodeInvalidRequest, "Secret Key 不能为空")
		}
	} else {
		enc, err := s.vault.Encrypt([]byte(sec), []byte(captchaAAD))
		if err != nil {
			return PublicCaptchaInfo{}, internalError("encrypt captcha secret", err)
		}
		secretEnc = base64.StdEncoding.EncodeToString(enc)
	}

	// Enforce test-before-enable whenever enabling or changing keys/provider.
	needsVerify := !existing.Enabled || existing.Provider != norm || existing.SiteKey != siteKey || strings.TrimSpace(secret) != ""
	if needsVerify {
		if strings.TrimSpace(testToken) == "" {
			return PublicCaptchaInfo{}, publicError(CodeInvalidRequest, "开启人机验证前请先完成一次当前页测试验证（缺少 test_token）")
		}
		s.mu.RLock()
		v := s.captcha
		s.mu.RUnlock()
		if v == nil {
			v = NewCaptchaVerifier(nil)
		}
		if err := v.Verify(ctx, norm, sec, testToken, ip); err != nil {
			return PublicCaptchaInfo{}, err
		}
	}
	cfg := CaptchaConfig{
		Enabled:   true,
		Provider:  norm,
		SiteKey:   siteKey,
		SecretEnc: secretEnc,
	}
	if err := s.saveCaptchaConfig(ctx, userID, cfg, ip); err != nil {
		return PublicCaptchaInfo{}, err
	}
	return PublicCaptchaInfo{Enabled: true, Provider: cfg.Provider, SiteKey: cfg.SiteKey, HasSecret: true}, nil
}

func (s *Service) saveCaptchaConfig(ctx context.Context, userID int64, cfg CaptchaConfig, ip string) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return internalError("encode captcha config", err)
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return internalError("begin captcha update", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := putSettingTx(ctx, tx, settingCaptchaConfig, string(raw), now); err != nil {
		return internalError("save captcha config", err)
	}
	event := s.newAuditEvent(EventCaptchaUpdated, userID, ip, map[string]any{"enabled": cfg.Enabled, "provider": cfg.Provider})
	if err := insertAudit(ctx, tx, event); err != nil {
		return internalError("record captcha audit", err)
	}
	if err := tx.Commit(); err != nil {
		return internalError("commit captcha config", err)
	}
	s.emitAudit(ctx, event)
	return nil
}

// VerifyLoginCaptcha checks the captcha token during login if captcha is enabled.
func (s *Service) VerifyLoginCaptcha(ctx context.Context, token, ip string) error {
	cfg, err := s.loadCaptchaConfig(ctx)
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	sec, err := s.decryptCaptchaSecret(cfg)
	if err != nil {
		return internalError("decrypt captcha secret", err)
	}
	s.mu.RLock()
	v := s.captcha
	s.mu.RUnlock()
	if v == nil {
		v = NewCaptchaVerifier(nil)
	}
	if err := v.Verify(ctx, cfg.Provider, sec, token, ip); err != nil {
		s.recordAudit(ctx, s.newAuditEvent(EventCaptchaFailed, 0, ip, map[string]any{"provider": cfg.Provider}))
		return err
	}
	return nil
}

// EmergencyDisableCaptcha disables captcha for vps_reset recovery.
func (s *Service) EmergencyDisableCaptcha(ctx context.Context) error {
	cfg, err := s.loadCaptchaConfig(ctx)
	if err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	cfg.Enabled = false
	return s.saveCaptchaConfig(ctx, 1, cfg, "127.0.0.1")
}
