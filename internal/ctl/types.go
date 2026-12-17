// Package ctl implements the on-demand privileged control RPC over
// /run/vpshub/ctl.sock (activated by systemd vpshub-ctl.socket) so the
// low-privilege panel process stays NoNewPrivileges=true with zero resident
// helper memory when idle.
package ctl

import "encoding/json"

const DefaultSocketPath = "/run/vpshub/ctl.sock"

// Request is one JSON-line RPC request sent over the Unix domain socket.
type Request struct {
	Verb   string          `json:"verb"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is one JSON-line RPC reply.
type Response struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

type BBRStatus struct {
	Enabled        bool     `json:"enabled"`
	Algo           string   `json:"algo"`
	AvailableAlgos []string `json:"available_algos"`
}

type BBRSetParams struct {
	Enabled bool `json:"enabled"`
}

type SwapStatus struct {
	TotalMB    int64 `json:"total_mb"`
	UsedMB     int64 `json:"used_mb"`
	UsedPct    int   `json:"used_pct"`
	SwapfileMB int64 `json:"swapfile_mb"`
	Active     bool  `json:"active"`
}

type SwapSetParams struct {
	Preset string `json:"preset"` // "1G" | "2G" | "4G" | "off" | "custom"
	SizeMB int64  `json:"size_mb,omitempty"`
}

type ServiceStatusParams struct {
	Slug string `json:"slug"` // "vpshub" | "xray" | "caddy"
}

type ServiceStatus struct {
	Slug    string  `json:"slug"`
	Name    string  `json:"name"`
	Version string  `json:"version"`
	Status  string  `json:"status"` // "running" | "stopped" | "error" | "unconfigured"
	Active  bool    `json:"active"`
	Enabled bool    `json:"enabled"`
	Port    int     `json:"port"`
	RSSMB   float64 `json:"rss_mb"`
	Detail  string  `json:"detail"`
}

type ServiceActionParams struct {
	Slug   string `json:"slug"`
	Action string `json:"action"` // "start" | "stop" | "restart"
}

type ServiceLogsParams struct {
	Slug  string `json:"slug"`
	Lines int    `json:"lines"`
}

type ServiceLogsResult struct {
	Slug  string   `json:"slug"`
	Lines []string `json:"lines"`
}

type FirewallRule struct {
	ID        int64  `json:"id"`
	Proto     string `json:"proto"`      // "tcp" | "udp" | "tcp+udp"
	PortRange string `json:"port_range"` // "443" | "20000:50000"
	Action    string `json:"action"`     // "allow" | "deny"
	Comment   string `json:"comment"`
	Locked    bool   `json:"locked"`
}

type FirewallStatus struct {
	Backend   string         `json:"backend"` // "ufw" | "nftables" | "iptables" | "none"
	Active    bool           `json:"active"`
	SSHPort   int            `json:"ssh_port"`
	PanelPort int            `json:"panel_port"`
	Rules     []FirewallRule `json:"rules,omitempty"`
}

type FirewallApplyParams struct {
	SSHPort   int            `json:"ssh_port"`
	PanelPort int            `json:"panel_port"`
	Rules     []FirewallRule `json:"rules"`
}

type PanelEndpointParams struct {
	ListenPort int  `json:"listen_port"`
	Restart    bool `json:"restart"`
}

type OpenIPSetParams struct {
	Action  string `json:"action"` // "enable" | "off"
	Minutes int    `json:"minutes,omitempty"`
}

type OpenIPStatus struct {
	Active    bool   `json:"active"`
	BootID    string `json:"boot_id,omitempty"`
	OpenedAt  int64  `json:"opened_at,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	Minutes   int    `json:"minutes,omitempty"`
	Remaining int    `json:"remaining_minutes,omitempty"`
}
