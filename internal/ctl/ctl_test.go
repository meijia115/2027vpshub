package ctl

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateFirewallRulesAntiLockout(t *testing.T) {
	if err := ValidateFirewallRules([]FirewallRule{
		{Proto: "tcp", PortRange: "80", Action: "allow"},
		{Proto: "udp", PortRange: "20000-50000", Action: "allow"},
	}, 22, 23456); err != nil {
		t.Fatalf("valid rules rejected: %v", err)
	}

	if err := ValidateFirewallRules([]FirewallRule{
		{Proto: "tcp", PortRange: "22", Action: "deny"},
	}, 22, 23456); err == nil || !strings.Contains(err.Error(), "SSH") {
		t.Fatalf("expected SSH anti-lockout error, got %v", err)
	}

	if err := ValidateFirewallRules([]FirewallRule{
		{Proto: "tcp+udp", PortRange: "20000:30000", Action: "deny"},
	}, 22, 23456); err == nil || !strings.Contains(err.Error(), "面板端口") {
		t.Fatalf("expected panel port anti-lockout error, got %v", err)
	}
}

type fakeExec struct{}

func (fakeExec) Execute(_ context.Context, verb string, params json.RawMessage) (any, func(), error) {
	switch verb {
	case "bbr.status":
		return BBRStatus{Enabled: true, Algo: "bbr"}, nil, nil
	default:
		return nil, nil, context.DeadlineExceeded
	}
}

func TestRPCServeAndClient(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ctl.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix socket unsupported here: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- ServeListener(ctx, ln, fakeExec{}, 500*time.Millisecond, true)
	}()

	client := NewClient(sock)
	st, err := client.BBRStatus(ctx)
	if err != nil || !st.Enabled || st.Algo != "bbr" {
		t.Fatalf("BBRStatus = %+v, %v", st, err)
	}
	if _, err := client.SwapStatus(ctx); err == nil {
		t.Fatal("expected unknown verb error")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeListener exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("idle timeout did not exit ServeListener")
	}
}
