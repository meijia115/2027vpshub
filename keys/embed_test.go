package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"
)

// Updated deliberately on every approved key rotation. The old unreleased M1
// key (fingerprint e3eb32ebdc14b953) was lost before use and is revoked.
const expectedRegistryPublicKeyFingerprint = "c0f641fea4698e12"

func TestRegistryPublicKeyIsEd25519SPKI(t *testing.T) {
	t.Parallel()
	raw := RegistryPublicKeyPEM()
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("public key embed contains private-key material")
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("public key must be exactly one PUBLIC KEY PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		t.Fatal("registry public key is not an Ed25519 SPKI key")
	}
	sum := sha256.Sum256(block.Bytes)
	if got := hex.EncodeToString(sum[:])[:16]; got != expectedRegistryPublicKeyFingerprint {
		t.Fatalf("embedded registry public key fingerprint = %s, want %s; update all trust references only as part of an approved key rotation", got, expectedRegistryPublicKeyFingerprint)
	}
}

func TestRegistryPublicKeyPEMReturnsCopy(t *testing.T) {
	first := RegistryPublicKeyPEM()
	if len(first) == 0 {
		t.Fatal("empty public key")
	}
	first[0] ^= 0xff
	second := RegistryPublicKeyPEM()
	if bytes.Equal(first, second) {
		t.Fatal("mutating returned key changed the embedded key")
	}
}
