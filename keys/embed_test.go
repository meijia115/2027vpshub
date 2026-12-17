package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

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
