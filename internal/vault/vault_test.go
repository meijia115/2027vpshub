package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCreateLoadEncryptDecryptAndMAC(t *testing.T) {
	dir := t.TempDir()
	created, err := Create(dir)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	plain := []byte("sensitive TOTP seed")
	aad := []byte("user:1")
	first, err := created.Encrypt(plain, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	second, err := created.Encrypt(plain, aad)
	if err != nil {
		t.Fatalf("Encrypt second: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two encryptions reused a nonce")
	}
	if bytes.Contains(first, plain) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := loaded.Decrypt(first, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Decrypt = %q, %v; want plaintext", got, err)
	}
	tampered := append([]byte(nil), first...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := loaded.Decrypt(tampered, aad); err == nil {
		t.Fatal("tampered ciphertext decrypted successfully")
	}
	if _, err := loaded.Decrypt(first, []byte("user:2")); err == nil {
		t.Fatal("ciphertext decrypted under different AAD")
	}
	if _, err := created.Encrypt(nil, nil); err != nil {
		t.Fatalf("Encrypt empty plaintext: %v", err)
	}
	if bytes.Equal(created.MAC("label-a", []byte("x")), created.MAC("label-b", []byte("x"))) {
		t.Fatal("MAC labels are not domain-separated")
	}
	if bytes.Equal(created.MAC("label", []byte("ab"), []byte("c")), created.MAC("label", []byte("a"), []byte("bc"))) {
		t.Fatal("MAC parts are not unambiguously separated")
	}
	if !bytes.Equal(created.MAC("label", []byte("x")), loaded.MAC("label", []byte("x"))) {
		t.Fatal("MAC is not stable across Load")
	}
}

func TestCreateRefusesOverwriteAndLoadDoesNotRegenerate(t *testing.T) {
	dir := t.TempDir()
	if _, err := Create(dir); err != nil {
		t.Fatalf("Create: %v", err)
	}
	path := filepath.Join(dir, MasterKeyFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if _, err := Create(dir); err == nil {
		t.Fatal("second Create overwrote an existing key")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing key changed after refused Create")
	}
	missingDir := filepath.Join(t.TempDir(), "missing")
	if err := os.Mkdir(missingDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := Load(missingDir); err == nil {
		t.Fatal("Load succeeded without a key")
	}
	if _, err := os.Stat(filepath.Join(missingDir, MasterKeyFile)); !os.IsNotExist(err) {
		t.Fatal("Load regenerated or created a missing key")
	}
}

func TestMasterKeyLengthAndPermissions(t *testing.T) {
	dir := t.TempDir()
	if _, err := Create(dir); err != nil {
		t.Fatalf("Create: %v", err)
	}
	path := filepath.Join(dir, MasterKeyFile)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("master key mode = %o, want 600", got)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "permissions") {
			t.Fatalf("Load with permissive mode error = %v, want permission rejection", err)
		}
	}
	if err := os.WriteFile(path, []byte("too-short"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted an invalid key length")
	}
}

func TestEncryptFailsClosedWithoutVault(t *testing.T) {
	var v *Vault
	if _, err := v.Encrypt([]byte("x"), nil); err == nil {
		t.Fatal("nil Vault.Encrypt succeeded")
	}
	if _, err := v.Decrypt([]byte("x"), nil); err == nil {
		t.Fatal("nil Vault.Decrypt succeeded")
	}
}
