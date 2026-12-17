package ctl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// Client calls the on-demand privileged ctl-rpc Unix socket.
type Client struct {
	SocketPath string
	Timeout    time.Duration
}

// NewClient returns a Client targeting DefaultSocketPath when socketPath is empty.
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	return &Client{
		SocketPath: socketPath,
		Timeout:    25 * time.Second,
	}
}

func (c *Client) Call(ctx context.Context, verb string, params any, out any) error {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal ctl params: %w", err)
		}
		rawParams = b
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", c.SocketPath)
	if err != nil {
		return fmt.Errorf("无法连接特权控制通道 %s（请确认 vpshub-ctl.socket 已启动）：%w", c.SocketPath, err)
	}
	defer conn.Close()
	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	reqBytes, err := json.Marshal(Request{Verb: verb, Params: rawParams})
	if err != nil {
		return err
	}
	reqBytes = append(reqBytes, '\n')
	if _, err := conn.Write(reqBytes); err != nil {
		return fmt.Errorf("发送控制请求失败：%w", err)
	}

	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("读取控制响应失败：%w", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("解析控制响应失败：%w", err)
	}
	if !resp.OK {
		if resp.Error == "" {
			return errors.New("特权操作执行失败")
		}
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			return fmt.Errorf("解析控制返回数据失败：%w", err)
		}
	}
	return nil
}

func (c *Client) BBRStatus(ctx context.Context) (BBRStatus, error) {
	var out BBRStatus
	err := c.Call(ctx, "bbr.status", nil, &out)
	return out, err
}

func (c *Client) SetBBR(ctx context.Context, enabled bool) (BBRStatus, error) {
	var out BBRStatus
	err := c.Call(ctx, "bbr.set", BBRSetParams{Enabled: enabled}, &out)
	return out, err
}

func (c *Client) SwapStatus(ctx context.Context) (SwapStatus, error) {
	var out SwapStatus
	err := c.Call(ctx, "swap.status", nil, &out)
	return out, err
}

func (c *Client) SetSwap(ctx context.Context, preset string, sizeMB int64) (SwapStatus, error) {
	var out SwapStatus
	err := c.Call(ctx, "swap.set", SwapSetParams{Preset: preset, SizeMB: sizeMB}, &out)
	return out, err
}

func (c *Client) ServiceStatus(ctx context.Context, slug string) (ServiceStatus, error) {
	var out ServiceStatus
	err := c.Call(ctx, "service.status", ServiceStatusParams{Slug: slug}, &out)
	return out, err
}

func (c *Client) ServiceAction(ctx context.Context, slug, action string) (ServiceStatus, error) {
	var out ServiceStatus
	err := c.Call(ctx, "service.action", ServiceActionParams{Slug: slug, Action: action}, &out)
	return out, err
}

func (c *Client) ServiceLogs(ctx context.Context, slug string, lines int) (ServiceLogsResult, error) {
	var out ServiceLogsResult
	err := c.Call(ctx, "service.logs", ServiceLogsParams{Slug: slug, Lines: lines}, &out)
	return out, err
}

func (c *Client) FirewallStatus(ctx context.Context) (FirewallStatus, error) {
	var out FirewallStatus
	err := c.Call(ctx, "fw.status", nil, &out)
	return out, err
}

func (c *Client) FirewallApply(ctx context.Context, params FirewallApplyParams) (FirewallStatus, error) {
	var out FirewallStatus
	err := c.Call(ctx, "fw.apply", params, &out)
	return out, err
}

func (c *Client) SetPanelEndpoint(ctx context.Context, port int, restart bool) error {
	return c.Call(ctx, "panel.endpoint", PanelEndpointParams{ListenPort: port, Restart: restart}, nil)
}

func (c *Client) OpenIPStatus(ctx context.Context) (OpenIPStatus, error) {
	var out OpenIPStatus
	err := c.Call(ctx, "openip.status", nil, &out)
	return out, err
}

func (c *Client) SetOpenIP(ctx context.Context, action string, minutes int) (OpenIPStatus, error) {
	var out OpenIPStatus
	err := c.Call(ctx, "openip.set", OpenIPSetParams{Action: action, Minutes: minutes}, &out)
	return out, err
}
