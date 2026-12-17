// Package registry verifies signed VPS Hub release manifests. M1 ships only the
// verification primitive; download, source selection, and installing updates are
// deliberately left to later milestones.
package registry

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/meijia115/2027vpshub/keys"
)

// ErrInvalidSignature is returned without detail so callers can treat every
// malformed or unauthentic signature as the same fail-closed condition.
var ErrInvalidSignature = errors.New("registry signature verification failed")

// PublicKey returns the Ed25519 public key embedded in the panel.
func PublicKey() (ed25519.PublicKey, error) {
	raw := keys.RegistryPublicKeyPEM()
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("embedded registry public key is not one PUBLIC KEY PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse embedded registry public key: %w", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("embedded registry public key is not Ed25519")
	}
	return key, nil
}

// VerifyManifest checks the detached signature file against the exact manifest
// bytes using the repository's pinned Ed25519 public key.
func VerifyManifest(manifest, signatureFile []byte) error {
	publicKey, err := PublicKey()
	if err != nil {
		return err
	}
	signature, err := decodeSignatureFile(signatureFile)
	if err != nil {
		return err
	}
	return VerifyBytes(manifest, signature, publicKey)
}

// VerifyBytes verifies already-decoded inputs. It is exported for focused tests
// with ephemeral public keys; production callers should use VerifyManifest.
func VerifyBytes(manifest, signature []byte, publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return ErrInvalidSignature
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(publicKey, manifest, signature) {
		return ErrInvalidSignature
	}
	return nil
}

// decodeSignatureFile accepts the canonical file format: exactly 64 signature
// bytes encoded as canonical base64 on one line, with an optional final LF.
func decodeSignatureFile(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, ErrInvalidSignature
	}
	line := strings.TrimSuffix(string(raw), "\n")
	if line == "" || strings.ContainsAny(line, "\r\n") {
		return nil, ErrInvalidSignature
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(line)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, ErrInvalidSignature
	}
	if base64.StdEncoding.EncodeToString(signature) != line {
		return nil, ErrInvalidSignature
	}
	return signature, nil
}
