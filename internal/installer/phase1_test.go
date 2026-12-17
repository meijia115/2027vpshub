package installer

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPreflightChecksPort80WithProcessName(t *testing.T) {
	h := newHarness(t)
	h.occupied[80] = true
	source, digest := makeSourceBinary(t, "panel")
	var out bytes.Buffer
	err := h.installer(source, digest, "", &out).Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "端口 80") || !strings.Contains(err.Error(), "nginx (PID 4242)") {
		t.Fatalf("expected port 80 owner error, got: %v", err)
	}
}

func TestFreshInstallCreatesCtlUnitsOOMAndCLICommands(t *testing.T) {
	h := newHarness(t)
	source, digest := makeSourceBinary(t, "panel")
	var out bytes.Buffer
	if err := h.installer(source, digest, "23456\nmy-panel-entry\nadmin\nStrongPass!2026\nStrongPass!2026\n", &out).Install(context.Background()); err != nil {
		t.Fatalf("Install: %v", err)
	}

	unit := mustReadFile(t, h.rootPath(unitPath))
	if !strings.Contains(unit, "OOMScoreAdjust=-400") || !strings.Contains(unit, "/run/vpshub") {
		t.Errorf("vpshub.service missing OOMScoreAdjust=-400 or /run/vpshub:\n%s", unit)
	}
	sock := mustReadFile(t, h.rootPath(ctlSocketPath))
	if !strings.Contains(sock, "ListenStream=/run/vpshub/ctl.sock") || !strings.Contains(sock, "SocketMode=0660") {
		t.Errorf("vpshub-ctl.socket malformed:\n%s", sock)
	}
	svc := mustReadFile(t, h.rootPath(ctlUnitPath))
	if !strings.Contains(svc, "ctl-rpc") {
		t.Errorf("vpshub-ctl.service missing ctl-rpc:\n%s", svc)
	}
	for _, cmd := range cliCommands {
		script := mustReadFile(t, h.rootPath(cliBinDir+"/"+cmd))
		if !strings.Contains(script, "/opt/vpshub/vpshub cli ") {
			t.Errorf("CLI wrapper %s missing cli dispatch: %s", cmd, script)
		}
	}
}

func TestExistingInstallUpgradeAndReinstallPrompts(t *testing.T) {
	seedComplete := func(h *fakeHost) {
		h.users[serviceUser] = 1001
		h.groups[serviceUser] = 1001
		h.writeFile(binaryPath, "old-panel")
		h.writeFile(dataDir+"/panel.db", "precious-db-data")
		h.writeFile(unitPath, "[Service]\nExecStart=/opt/vpshub/vpshub serve --listen 0.0.0.0:23456\n")
		h.writeFile(tlsDir+"/.keep", "")
		if err := writeFakeCertificate([]string{"-keyout", h.rootPath(keyPath), "-out", h.rootPath(certPath), "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"}, time.Unix(int64(h.nowValue()), 0)); err != nil {
			t.Fatalf("seed cert: %v", err)
		}
	}

	t.Run("cancel-preserves-all", func(t *testing.T) {
		h := newHarness(t)
		seedComplete(h)
		source, digest := makeSourceBinary(t, "panel")
		var out bytes.Buffer
		err := h.installer(source, digest, "3\n", &out).Install(context.Background())
		if err == nil || !strings.Contains(err.Error(), "已取消") {
			t.Fatalf("expected cancellation, got %v", err)
		}
		if got := mustReadFile(t, h.rootPath(dataDir+"/panel.db")); got != "precious-db-data" {
			t.Fatalf("data modified on cancel: %q", got)
		}
	})

	t.Run("upgrade-preserves-db-and-updates-units", func(t *testing.T) {
		h := newHarness(t)
		seedComplete(h)
		source, digest := makeSourceBinary(t, "panel")
		var out bytes.Buffer
		if err := h.installer(source, digest, "1\n", &out).Install(context.Background()); err != nil {
			t.Fatalf("upgrade failed: %v\n%s", err, out.String())
		}
		if got := mustReadFile(t, h.rootPath(dataDir+"/panel.db")); got != "precious-db-data" {
			t.Fatalf("upgrade modified panel.db: %q", got)
		}
		if _, err := os.Stat(h.rootPath(ctlSocketPath)); err != nil {
			t.Fatalf("upgrade did not install vpshub-ctl.socket: %v", err)
		}
		if !strings.Contains(out.String(), "保留数据升级") {
			t.Fatalf("upgrade output missing summary:\n%s", out.String())
		}
	})

	t.Run("overwrite-reinstall-requires-confirmation", func(t *testing.T) {
		h := newHarness(t)
		seedComplete(h)
		source, digest := makeSourceBinary(t, "panel")
		var out bytes.Buffer
		err := h.installer(source, digest, "2\nwrong\n", &out).Install(context.Background())
		if err == nil || !strings.Contains(err.Error(), "确认覆盖") {
			t.Fatalf("expected secondary confirmation error, got %v", err)
		}
		if got := mustReadFile(t, h.rootPath(dataDir+"/panel.db")); got != "precious-db-data" {
			t.Fatalf("data modified when confirmation failed: %q", got)
		}
	})
}
