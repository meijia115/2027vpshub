// Package vault owns the panel's local data-encryption key. The key lives in a
// separate 0600 file from the SQLite database so a bare database dump or backup
// does not reveal TOTP secrets. Only standard constructions are used: AES-256-
// GCM for encryption and HMAC-SHA-256 for domain-separated keyed digests.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/meijia115/2027vpshub/internal/privatefs"
)

const (
	// MasterKeyFile is intentionally separate from the SQLite database.
	MasterKeyFile = "master.key"
	keySize       = 32
)

// Vault holds a private copy of the 256-bit master key. The key is never
// included in a String/Format representation.
type Vault struct {
	key [keySize]byte
}

// Create generates a new master key with O_EXCL and private permissions. It
// refuses to overwrite any existing file.
func Create(dataDir string) (*Vault, error) {
	path := filepath.Join(dataDir, MasterKeyFile)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create master key (refusing to overwrite): %w", err)
	}
	created := true
	defer func() {
		if created {
			_ = os.Remove(path)
		}
	}()
	key := make([]byte, keySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		_ = file.Close()
		return nil, errors.New("generate master key")
	}
	defer clear(key)
	if _, err := file.Write(key); err != nil {
		_ = file.Close()
		return nil, errors.New("write master key")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return nil, errors.New("sync master key")
	}
	if err := file.Close(); err != nil {
		return nil, errors.New("close master key")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, errors.New("protect master key permissions")
	}
	if err := privatefs.CheckPrivateFile(path); err != nil {
		return nil, err
	}
	v := &Vault{}
	copy(v.key[:], key)
	created = false
	return v, nil
}

// Load opens an existing master key. A missing, malformed, symlinked, or
// over-permissive key file is a hard failure: regenerating it would silently
// make existing 2FA credentials undecryptable.
func Load(dataDir string) (*Vault, error) {
	path := filepath.Join(dataDir, MasterKeyFile)
	if err := privatefs.CheckPrivateFile(path); err != nil {
		return nil, fmt.Errorf("master key is unavailable or has unsafe permissions: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("read master key")
	}
	defer clear(raw)
	if len(raw) != keySize {
		return nil, errors.New("master key has an invalid length")
	}
	v := &Vault{}
	copy(v.key[:], raw)
	return v, nil
}

// Encrypt seals plaintext with AES-256-GCM. The returned blob is versioned as
// 0x01 || 12-byte random nonce || ciphertext || 16-byte tag.
func (v *Vault) Encrypt(plaintext, aad []byte) ([]byte, error) {
	if v == nil {
		return nil, errors.New("vault is not initialized")
	}
	block, err := aes.NewCipher(v.key[:])
	if err != nil {
		return nil, errors.New("initialize AES")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("initialize AES-GCM")
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, errors.New("generate encryption nonce")
	}
	out := make([]byte, 0, 1+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, 1)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// Decrypt authenticates and opens a blob produced by Encrypt.
func (v *Vault) Decrypt(blob, aad []byte) ([]byte, error) {
	if v == nil {
		return nil, errors.New("vault is not initialized")
	}
	block, err := aes.NewCipher(v.key[:])
	if err != nil {
		return nil, errors.New("initialize AES")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("initialize AES-GCM")
	}
	nonceSize := gcm.NonceSize()
	if len(blob) < 1+nonceSize+gcm.Overhead() || blob[0] != 1 {
		return nil, errors.New("encrypted value has an unsupported format")
	}
	plain, err := gcm.Open(nil, blob[1:1+nonceSize], blob[1+nonceSize:], aad)
	if err != nil {
		return nil, errors.New("encrypted value failed authentication")
	}
	return plain, nil
}

// MAC returns a keyed, domain-separated HMAC-SHA-256 digest. Each label is a
// fixed protocol string; variable-length parts are length-delimited by zero
// separators and never contain zero bytes in callers.
func (v *Vault) MAC(label string, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, v.key[:])
	_, _ = mac.Write([]byte("vpshub/v1/"))
	_, _ = mac.Write([]byte(label))
	for _, part := range parts {
		_, _ = mac.Write([]byte{0})
		_, _ = mac.Write(part)
	}
	return mac.Sum(nil)
}
