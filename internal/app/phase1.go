package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/ctl"
	"github.com/meijia115/2027vpshub/internal/notify"
	"github.com/meijia115/2027vpshub/internal/sysinfo"
)

const (
	settingListenPort   = "panel.listen_port"
	settingBoundDomain  = "panel.bound_domain"
	settingIPDirectMode = "panel.ip_direct_mode"
)

type alertItem struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Action  string `json:"action,omitempty"`
}

func (h *handler) checkIPDirectAllowed(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == "/healthz" {
		return true
	}
	mode, err := h.svc.GetSetting(r.Context(), settingIPDirectMode)
	if err != nil || mode != "closed" {
		return true
	}
	boundDomain, err := h.svc.GetSetting(r.Context(), settingBoundDomain)
	if err != nil || strings.TrimSpace(boundDomain) == "" {
		return true
	}
	if _, active := sysinfo.ReadActiveOpenIP(h.openIPPath(), time.Now()); active {
		return true
	}
	reqHost := hostWithoutPort(r.Host)
	if strings.EqualFold(reqHost, strings.TrimSpace(boundDomain)) {
		return true
	}
	if strings.Contains(r.URL.Path, "/api/") {
		writeAPIError(w, http.StatusForbidden, "ip_direct_disabled", "已开启仅域名访问模式，请使用绑定域名访问；或通过 SSH 执行 sudo vps_openip 临时开放 IP 入口")
		return false
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("已关闭 IP 直连访问，请通过已绑定的域名访问；若需临时使用 IP 访问，请在服务器执行：sudo vps_openip\n"))
	return false
}

func hostWithoutPort(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(hostport, "[]")
}

func (h *handler) openIPPath() string {
	if h.openIPFile != "" {
		return h.openIPFile
	}
	return sysinfo.OpenIPStatePath
}

func (h *handler) handleDashboardOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	host, gauges := h.collector.Snapshot(ctx)
	traffic, err := h.collector.UpdateAndReadTraffic(ctx, h.svc.DB(), time.Now())
	if err != nil {
		h.logger.Warn("update monthly traffic failed", "error", err)
	}

	bbr, bbrErr := h.ctl.BBRStatus(ctx)
	if bbrErr != nil {
		bbr = ctl.BBRStatus{}
	}
	var services []ctl.ServiceStatus
	servicesOK := 0
	for _, slug := range []string{"vpshub", "xray", "caddy"} {
		st, err := h.ctl.ServiceStatus(ctx, slug)
		if err != nil {
			status := "stopped"
			detail := "特权控制通道未就绪"
			if slug == "vpshub" {
				status = "running"
				detail = "面板运行中"
				servicesOK++
			}
			st = ctl.ServiceStatus{
				Slug:   slug,
				Name:   slugDisplayName(slug),
				Status: status,
				Active: slug == "vpshub",
				Detail: detail,
			}
		} else if st.Active {
			servicesOK++
		}
		if slug == "vpshub" && st.Version == "" {
			st.Version = h.version
		}
		if slug == "vpshub" && st.RSSMB == 0 {
			st.RSSMB = gauges.Mem.PanelRSSMB
		}
		services = append(services, st)
	}

	overview, _ := h.svc.SessionOverview(ctx, 1)
	captchaInfo, _ := h.svc.CaptchaInfo(ctx)
	ipMode, _ := h.svc.GetSetting(ctx, settingIPDirectMode)
	if ipMode == "" {
		ipMode = "open"
	}
	var tempUntil int64
	if st, active := sysinfo.ReadActiveOpenIP(h.openIPPath(), time.Now()); active {
		tempUntil = st.ExpiresAt
	}

	alerts := make([]alertItem, 0)
	if gauges.Mem.Pct >= 85 && gauges.Swap.TotalMB == 0 {
		alerts = append(alerts, alertItem{
			Level:   "warn",
			Code:    "low_mem_no_swap",
			Message: fmt.Sprintf("内存使用已达 %d%% 且未开启 Swap，建议立即配置 1–2 GB Swap 防止进程被 OOM 终止。", gauges.Mem.Pct),
			Action:  "setup_swap",
		})
	}
	if gauges.Disk.Pct >= 90 {
		alerts = append(alerts, alertItem{
			Level:   "error",
			Code:    "low_disk",
			Message: fmt.Sprintf("系统根目录磁盘使用率已达 %d%%（剩余 %.1f GB），请及时清理大文件或日志。", gauges.Disk.Pct, gauges.Disk.FreeGB),
			Action:  "check_disk",
		})
	}
	if traffic.LimitBytes > 0 && traffic.UsedBytes >= (traffic.LimitBytes*8)/10 {
		alerts = append(alerts, alertItem{
			Level:   "warn",
			Code:    "traffic_high",
			Message: "本月出站流量已超过阈值 80%，请留意套餐额度。",
			Action:  "traffic_settings",
		})
	}
	for _, svc := range services {
		if !svc.Active {
			alerts = append(alerts, alertItem{
				Level:   "error",
				Code:    "service_down",
				Message: fmt.Sprintf("核心服务 %s 当前未运行（%s）。", svc.Name, svc.Status),
				Action:  "restart_" + svc.Slug,
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"host":   host,
		"gauges": gauges,
		"summary": map[string]any{
			"sites_count":    0,
			"certs_count":    0,
			"proxy_ready":    false,
			"services_ok":    servicesOK,
			"services_total": 3,
		},
		"traffic":  traffic,
		"services": services,
		"quick": map[string]any{
			"bbr_enabled":     bbr.Enabled,
			"bbr_algo":        bbr.Algo,
			"swap_mb":         gauges.Swap.TotalMB,
			"totp_enabled":    overview.TOTPEnabled,
			"captcha_enabled": captchaInfo.Enabled,
			"ip_direct_mode":  ipMode,
			"ip_temp_until":   tempUntil,
			"primary_source":  "guitu.alwaysdata.net",
		},
		"alerts": alerts,
	})
}

func slugDisplayName(slug string) string {
	switch slug {
	case "vpshub":
		return "VPS Hub 面板"
	case "xray":
		return "Xray-core"
	case "caddy":
		return "Caddy"
	default:
		return slug
	}
}

func (h *handler) handleSystemBBR(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	st, err := h.ctl.SetBBR(r.Context(), req.Enabled)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bbr_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *handler) handleSystemSwap(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Preset string `json:"preset"`
		SizeMB int64  `json:"size_mb"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	st, err := h.ctl.SetSwap(r.Context(), req.Preset, req.SizeMB)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "swap_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *handler) handleServiceAction(w http.ResponseWriter, r *http.Request, slug, action string) {
	switch slug {
	case "vpshub", "xray", "caddy":
	default:
		writeAPIError(w, http.StatusNotFound, "not_found", "受管服务不存在")
		return
	}
	switch action {
	case "start", "stop", "restart":
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "不支持的服务操作")
		return
	}
	st, err := h.ctl.ServiceAction(r.Context(), slug, action)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "service_action_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *handler) handleServiceLogs(w http.ResponseWriter, r *http.Request, slug string) {
	switch slug {
	case "vpshub", "xray", "caddy":
	default:
		writeAPIError(w, http.StatusNotFound, "not_found", "受管服务不存在")
		return
	}
	lines := 200
	if raw := r.URL.Query().Get("lines"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			lines = n
		}
	}
	res, err := h.ctl.ServiceLogs(r.Context(), slug, lines)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "service_logs_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *handler) handleAccountEntryGet(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) {
	ctx := r.Context()
	port := h.currentPanelPort(ctx, r)
	boundDomain, _ := h.svc.GetSetting(ctx, settingBoundDomain)
	ipMode, _ := h.svc.GetSetting(ctx, settingIPDirectMode)
	if ipMode == "" {
		ipMode = "open"
	}
	var tempUntil int64
	if st, active := sysinfo.ReadActiveOpenIP(h.openIPPath(), time.Now()); active {
		tempUntil = st.ExpiresAt
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":       session.Username,
		"listen_port":    port,
		"entry_path":     h.svc.EntryPath(),
		"bound_domain":   boundDomain,
		"ip_direct_mode": ipMode,
		"ip_temp_until":  tempUntil,
	})
}

func (h *handler) handleAccountEntryPut(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) {
	var req struct {
		Username        string  `json:"username"`
		CurrentPassword string  `json:"current_password"`
		NewPassword     string  `json:"new_password"`
		ListenPort      *int    `json:"listen_port"`
		EntryPath       string  `json:"entry_path"`
		BoundDomain     *string `json:"bound_domain"`
		IPDirectMode    string  `json:"ip_direct_mode"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	ctx := r.Context()
	ip := requestClientIP(r)

	curDomain, _ := h.svc.GetSetting(ctx, settingBoundDomain)
	curMode, _ := h.svc.GetSetting(ctx, settingIPDirectMode)
	if curMode == "" {
		curMode = "open"
	}
	nextDomain := curDomain
	if req.BoundDomain != nil {
		nextDomain = strings.ToLower(strings.TrimSpace(*req.BoundDomain))
		if strings.ContainsAny(nextDomain, "/: \t\r\n") {
			writeAPIError(w, http.StatusBadRequest, auth.CodeInvalidRequest, "绑定域名格式无效，请只填写域名本身（不含协议和端口）")
			return
		}
	}
	nextMode := curMode
	if strings.TrimSpace(req.IPDirectMode) != "" {
		switch strings.ToLower(strings.TrimSpace(req.IPDirectMode)) {
		case "open", "closed":
			nextMode = strings.ToLower(strings.TrimSpace(req.IPDirectMode))
		default:
			writeAPIError(w, http.StatusBadRequest, auth.CodeInvalidRequest, "ip_direct_mode 仅支持 open 或 closed")
			return
		}
	}
	if nextMode == "closed" && nextDomain == "" {
		writeAPIError(w, http.StatusBadRequest, "domain_required", "未绑定域名时不能关闭 IP 直连访问，以免无法访问面板")
		return
	}

	curPort := h.currentPanelPort(ctx, r)
	nextPort := curPort
	if req.ListenPort != nil && *req.ListenPort != 0 {
		p := *req.ListenPort
		if p < 10000 || p > 65535 || p == 80 || p == 443 || p == 8443 {
			writeAPIError(w, http.StatusBadRequest, auth.CodeInvalidRequest, "面板端口必须在 10000–65535 之间，且不能使用 80/443/8443")
			return
		}
		nextPort = p
	}

	curEntry := h.svc.EntryPath()
	nextEntry := curEntry
	if strings.TrimSpace(req.EntryPath) != "" {
		norm, err := auth.NormalizeEntryPath(req.EntryPath)
		if err != nil {
			h.writeServiceError(w, "validate entry path", err)
			return
		}
		nextEntry = norm
	}

	username := session.Username
	if strings.TrimSpace(req.Username) != "" {
		updatedUser, err := h.svc.ChangeUsername(ctx, session.UserID, req.CurrentPassword, req.Username, ip, false)
		if err != nil {
			h.writeServiceError(w, "change username", err)
			return
		}
		username = updatedUser
	}

	reloginRequired := false
	if req.NewPassword != "" {
		if err := h.svc.ChangePassword(ctx, session.UserID, req.CurrentPassword, req.NewPassword, ip); err != nil {
			h.writeServiceError(w, "change password", err)
			return
		}
		h.clearSessionCookie(w)
		reloginRequired = true
	}

	if req.BoundDomain != nil {
		if err := h.svc.PutSetting(ctx, settingBoundDomain, nextDomain); err != nil {
			h.writeServiceError(w, "save bound domain", err)
			return
		}
	}
	if strings.TrimSpace(req.IPDirectMode) != "" {
		if err := h.svc.PutSetting(ctx, settingIPDirectMode, nextMode); err != nil {
			h.writeServiceError(w, "save ip direct mode", err)
			return
		}
	}

	portChanged := nextPort != curPort && curPort != 0
	entryChanged := nextEntry != curEntry

	if portChanged {
		if err := h.ctl.SetPanelEndpoint(ctx, nextPort, true); err != nil {
			writeAPIError(w, http.StatusBadRequest, "endpoint_update_failed", err.Error())
			return
		}
		_ = h.svc.PutSetting(ctx, settingListenPort, strconv.Itoa(nextPort))
	}
	if entryChanged {
		updated, err := h.svc.UpdateEntryPath(ctx, session.UserID, nextEntry, ip)
		if err != nil {
			h.writeServiceError(w, "update entry path", err)
			return
		}
		nextEntry = updated
		if !portChanged {
			// Restart panel smoothly after response when entry path changed.
			_, _ = h.ctl.ServiceAction(ctx, "vpshub", "restart")
		}
	}

	scheme := "https"
	if !h.secure {
		scheme = "http"
	}
	host := hostWithoutPort(r.Host)
	if nextDomain != "" && nextMode == "closed" {
		host = nextDomain
	}
	newURL := fmt.Sprintf("%s://%s:%d/%s/", scheme, host, nextPort, nextEntry)
	if nextDomain != "" && nextMode == "closed" {
		newURL = fmt.Sprintf("https://%s/%s/", nextDomain, nextEntry)
	}
	countdown := 0
	if portChanged || entryChanged {
		countdown = 3
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"username":          username,
		"listen_port":       nextPort,
		"entry_path":        nextEntry,
		"bound_domain":      nextDomain,
		"ip_direct_mode":    nextMode,
		"new_url":           newURL,
		"countdown_sec":     countdown,
		"restart_scheduled": portChanged || entryChanged,
		"relogin_required":  reloginRequired,
	})
}

func (h *handler) currentPanelPort(ctx context.Context, r *http.Request) int {
	if p := ctl.ReadPanelListenPort(); p > 0 {
		return p
	}
	if raw, _ := h.svc.GetSetting(ctx, settingListenPort); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p > 0 {
			return p
		}
	}
	if _, pStr, err := net.SplitHostPort(r.Host); err == nil {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			return p
		}
	}
	return 0
}

func (h *handler) handleSecurityGet(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) {
	ctx := r.Context()
	overview, err := h.svc.SessionOverview(ctx, session.UserID)
	if err != nil {
		h.writeServiceError(w, "load security overview", err)
		return
	}
	captcha, err := h.svc.CaptchaInfo(ctx)
	if err != nil {
		h.writeServiceError(w, "load captcha config", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":             overview.TOTPEnabled,
		"totp_pending":             overview.TOTPPending,
		"recovery_codes_remaining": overview.RecoveryCodesRemaining,
		"policy":                   h.svc.Policy(),
		"captcha":                  captcha,
	})
}

func (h *handler) handleSecurityPut(w http.ResponseWriter, r *http.Request, session auth.SessionInfo) {
	var req struct {
		Policy  *auth.SecurityPolicy `json:"policy"`
		Captcha *struct {
			Enabled   bool   `json:"enabled"`
			Provider  string `json:"provider"`
			SiteKey   string `json:"site_key"`
			Secret    string `json:"secret"`
			TestToken string `json:"test_token"`
		} `json:"captcha"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	ctx := r.Context()
	ip := requestClientIP(r)
	if req.Policy != nil {
		if _, err := h.svc.UpdatePolicy(ctx, session.UserID, *req.Policy, ip); err != nil {
			h.writeServiceError(w, "update security policy", err)
			return
		}
	}
	if req.Captcha != nil {
		if _, err := h.svc.UpdateCaptcha(ctx, session.UserID, req.Captcha.Enabled, req.Captcha.Provider, req.Captcha.SiteKey, req.Captcha.Secret, req.Captcha.TestToken, ip); err != nil {
			h.writeServiceError(w, "update captcha settings", err)
			return
		}
	}
	h.handleSecurityGet(w, r, session)
}

func (h *handler) handleSecurityPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action   string `json:"action"`
		Provider string `json:"provider"`
		SiteKey  string `json:"site_key"`
		Secret   string `json:"secret"`
		Token    string `json:"token"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Action != "test_captcha" {
		writeAPIError(w, http.StatusBadRequest, auth.CodeInvalidRequest, "不支持的安全测试动作")
		return
	}
	if err := h.svc.TestCaptcha(r.Context(), req.Provider, req.SiteKey, req.Secret, req.Token, requestClientIP(r)); err != nil {
		h.writeServiceError(w, "test captcha", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "人机验证测试通过，现在可以保存并启用"})
}

func (h *handler) handleFirewallGet(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, err := h.ctl.FirewallStatus(ctx)
	if err != nil {
		st = ctl.FirewallStatus{
			Backend:   "none",
			SSHPort:   22,
			PanelPort: h.currentPanelPort(ctx, r),
		}
	}
	if st.PanelPort == 0 {
		st.PanelPort = h.currentPanelPort(ctx, r)
	}
	rules, err := h.loadOrSeedFirewallRules(ctx, st.SSHPort, st.PanelPort)
	if err != nil {
		h.writeServiceError(w, "load firewall rules", err)
		return
	}
	st.Rules = rules
	writeJSON(w, http.StatusOK, st)
}

func (h *handler) handleFirewallPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proto     string `json:"proto"`
		PortRange string `json:"port_range"`
		Action    string `json:"action"`
		Comment   string `json:"comment"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	ctx := r.Context()
	st, err := h.ctl.FirewallStatus(ctx)
	if err != nil {
		st = ctl.FirewallStatus{SSHPort: 22, PanelPort: h.currentPanelPort(ctx, r)}
	}
	if st.PanelPort == 0 {
		st.PanelPort = h.currentPanelPort(ctx, r)
	}
	existing, err := h.loadOrSeedFirewallRules(ctx, st.SSHPort, st.PanelPort)
	if err != nil {
		h.writeServiceError(w, "load firewall rules", err)
		return
	}
	candidate := ctl.FirewallRule{
		Proto:     req.Proto,
		PortRange: req.PortRange,
		Action:    req.Action,
		Comment:   strings.TrimSpace(req.Comment),
	}
	nextRules := append(append([]ctl.FirewallRule{}, existing...), candidate)
	if err := ctl.ValidateFirewallRules(nextRules, st.SSHPort, st.PanelPort); err != nil {
		writeAPIError(w, http.StatusBadRequest, "firewall_rejected", err.Error())
		return
	}
	validated := nextRules[len(nextRules)-1]
	if _, err := h.ctl.FirewallApply(ctx, ctl.FirewallApplyParams{
		SSHPort:   st.SSHPort,
		PanelPort: st.PanelPort,
		Rules:     nextRules,
	}); err != nil && !isCtlUnavailable(err) {
		writeAPIError(w, http.StatusBadRequest, "firewall_apply_failed", err.Error())
		return
	}
	if _, err := h.svc.DB().ExecContext(ctx,
		`INSERT INTO firewall_rules(proto, port_range, action, comment, locked, created_at) VALUES (?, ?, ?, ?, 0, ?)`,
		validated.Proto, validated.PortRange, validated.Action, validated.Comment, time.Now().Unix()); err != nil {
		writeAPIError(w, http.StatusConflict, "rule_exists", "相同协议、端口与动作的防火墙规则已存在")
		return
	}
	h.svc.RecordExternalAudit(ctx, auth.EventFirewallUpdated, requestClientIP(r), map[string]any{"op": "add", "port": validated.PortRange})
	h.handleFirewallGet(w, r)
}

func (h *handler) handleFirewallDelete(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimSpace(r.URL.Query().Get("id"))
	if idStr == "" {
		var body struct {
			ID int64 `json:"id"`
		}
		if decodeJSONBody(w, r, &body) {
			idStr = strconv.FormatInt(body.ID, 10)
		} else {
			return
		}
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, http.StatusBadRequest, auth.CodeInvalidRequest, "无效的防火墙规则 ID")
		return
	}
	ctx := r.Context()
	st, err := h.ctl.FirewallStatus(ctx)
	if err != nil {
		st = ctl.FirewallStatus{SSHPort: 22, PanelPort: h.currentPanelPort(ctx, r)}
	}
	if st.PanelPort == 0 {
		st.PanelPort = h.currentPanelPort(ctx, r)
	}
	existing, err := h.loadOrSeedFirewallRules(ctx, st.SSHPort, st.PanelPort)
	if err != nil {
		h.writeServiceError(w, "load firewall rules", err)
		return
	}
	var target *ctl.FirewallRule
	var remaining []ctl.FirewallRule
	for i := range existing {
		if existing[i].ID == id {
			target = &existing[i]
			continue
		}
		remaining = append(remaining, existing[i])
	}
	if target == nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "防火墙规则不存在")
		return
	}
	if target.Locked || isProtectedAllowRule(*target, st.SSHPort, st.PanelPort) {
		writeAPIError(w, http.StatusBadRequest, "firewall_locked", "防锁死保护：SSH 端口与面板端口规则不可删除")
		return
	}
	if _, err := h.ctl.FirewallApply(ctx, ctl.FirewallApplyParams{
		SSHPort:   st.SSHPort,
		PanelPort: st.PanelPort,
		Rules:     remaining,
	}); err != nil && !isCtlUnavailable(err) {
		writeAPIError(w, http.StatusBadRequest, "firewall_apply_failed", err.Error())
		return
	}
	if _, err := h.svc.DB().ExecContext(ctx, `DELETE FROM firewall_rules WHERE id = ?`, id); err != nil {
		h.writeServiceError(w, "delete firewall rule", err)
		return
	}
	h.svc.RecordExternalAudit(ctx, auth.EventFirewallUpdated, requestClientIP(r), map[string]any{"op": "delete", "id": id})
	h.handleFirewallGet(w, r)
}

func isProtectedAllowRule(r ctl.FirewallRule, sshPort, panelPort int) bool {
	if r.Action != "allow" || (r.Proto != "tcp" && r.Proto != "tcp+udp") {
		return false
	}
	_, start, end, err := ctl.ParsePortRange(r.PortRange)
	if err != nil {
		return false
	}
	return (sshPort > 0 && sshPort >= start && sshPort <= end) || (panelPort > 0 && panelPort >= start && panelPort <= end)
}

func (h *handler) loadOrSeedFirewallRules(ctx context.Context, sshPort, panelPort int) ([]ctl.FirewallRule, error) {
	db := h.svc.DB()
	now := time.Now().Unix()
	for _, seed := range []struct {
		port    int
		comment string
	}{
		{sshPort, "SSH 远程管理端口（防锁死锁定）"},
		{panelPort, "VPS Hub 面板端口（防锁死锁定）"},
	} {
		if seed.port <= 0 {
			continue
		}
		_, _ = db.ExecContext(ctx,
			`INSERT OR IGNORE INTO firewall_rules(proto, port_range, action, comment, locked, created_at) VALUES ('tcp', ?, 'allow', ?, 1, ?)`,
			strconv.Itoa(seed.port), seed.comment, now)
	}
	rows, err := db.QueryContext(ctx, `SELECT id, proto, port_range, action, comment, locked FROM firewall_rules ORDER BY locked DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []ctl.FirewallRule
	for rows.Next() {
		var r ctl.FirewallRule
		var locked int
		if err := rows.Scan(&r.ID, &r.Proto, &r.PortRange, &r.Action, &r.Comment, &locked); err != nil {
			return nil, err
		}
		r.Locked = locked == 1 || isProtectedAllowRule(r, sshPort, panelPort)
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func isCtlUnavailable(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "无法连接特权控制通道")
}

func (h *handler) handleSMTPGet(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.notifier.Public(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, auth.CodeInternal, "读取邮件通知设置失败")
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (h *handler) handleSMTPPut(w http.ResponseWriter, r *http.Request) {
	var req notify.UpdateRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	cfg, err := h.notifier.Save(r.Context(), req)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, auth.CodeInvalidRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (h *handler) handleSMTPTest(w http.ResponseWriter, r *http.Request) {
	var req notify.UpdateRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if err := h.notifier.SendTest(r.Context(), &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "smtp_test_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "测试邮件已发送，请检查收件箱"})
}

// unused guard to keep sql import clean if needed
var _ = sql.ErrNoRows
var _ = errors.Is
