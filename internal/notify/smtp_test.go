package notify

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meijia115/2027vpshub/internal/auth"
)

func TestSMTPConfigEncryptionTestAndAlertSink(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir() + "/panel-data"
	if _, err := auth.Initialize(ctx, auth.InitOptions{
		DataDir:   dataDir,
		Username:  "admin",
		Password:  "StrongPass!2026",
		EntryPath: "test-entry-1234",
	}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	svc, err := auth.Open(ctx, auth.OpenOptions{DataDir: dataDir})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer svc.Close()

	notifier := NewService(svc, nil)
	var (
		mu       sync.Mutex
		sentSubj []string
		sentPass []string
	)
	notifier.SetSender(func(_ context.Context, cfg StoredConfig, password, subject, body string) error {
		mu.Lock()
		defer mu.Unlock()
		sentSubj = append(sentSubj, subject)
		sentPass = append(sentPass, password)
		return nil
	})
	svc.AddSink(notifier)

	pub, err := notifier.Save(ctx, UpdateRequest{
		Enabled:  true,
		Host:     "smtp.example.com",
		Port:     465,
		TLSMode:  "tls",
		Username: "bot@example.com",
		Password: "secret-smtp-password",
		From:     "bot@example.com",
		To:       "admin@example.com",
		Events:   EventToggles{OpenIPAlert: true, BackupFailed: false},
	})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if !pub.HasPassword || !pub.Events.BackupFailed {
		t.Fatalf("unexpected public config: %+v", pub)
	}
	rawSetting, err := svc.GetSetting(ctx, settingSMTPConfig)
	if err != nil || strings.Contains(rawSetting, "secret-smtp-password") {
		t.Fatalf("plaintext SMTP password leaked into settings: %q", rawSetting)
	}

	if err := notifier.SendTest(ctx, nil); err != nil {
		t.Fatalf("SendTest: %v", err)
	}
	svc.RecordExternalAudit(ctx, auth.EventOpenIPEnabled, "127.0.0.1", map[string]any{"minutes": 30})
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(sentSubj) < 2 {
		t.Fatalf("expected test + openip alert emails, got %v", sentSubj)
	}
	if sentPass[0] != "secret-smtp-password" {
		t.Fatalf("decrypted password mismatch: %q", sentPass[0])
	}
}
