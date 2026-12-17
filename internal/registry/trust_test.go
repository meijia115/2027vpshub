package registry

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/meijia115/2027vpshub/keys"
)

func ephemeralKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	return publicKey, privateKey
}

func signatureFile(signature []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(signature) + "\n")
}

func TestVerifyBytesAcceptsExactManifestBytes(t *testing.T) {
	t.Parallel()
	publicKey, privateKey := ephemeralKeyPair(t)
	manifest := []byte("{\"snapshot_tag\":\"registry-v1\"}\n")
	signature := ed25519.Sign(privateKey, manifest)
	if err := VerifyBytes(manifest, signature, publicKey); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
}

func TestVerifyBytesRejectsChangesAndWrongKeys(t *testing.T) {
	t.Parallel()
	publicKey, privateKey := ephemeralKeyPair(t)
	manifest := []byte("{\"sequence\":1}\n")
	validSignature := ed25519.Sign(privateKey, manifest)
	otherSeed := bytes.Repeat([]byte{0x24}, ed25519.SeedSize)
	otherPublic := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)

	tests := []struct {
		name      string
		manifest  []byte
		signature []byte
		publicKey ed25519.PublicKey
	}{
		{"changed manifest byte", []byte("{\"sequence\":2}\n"), validSignature, publicKey},
		{"extra whitespace changes raw bytes", append(bytes.Clone(manifest), '\n'), validSignature, publicKey},
		{"changed signature byte", manifest, flipByte(validSignature), publicKey},
		{"truncated signature", manifest, validSignature[:63], publicKey},
		{"wrong public key", manifest, validSignature, otherPublic},
		{"short public key", manifest, validSignature, publicKey[:31]},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := VerifyBytes(tc.manifest, tc.signature, tc.publicKey); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("expected ErrInvalidSignature, got %v", err)
			}
		})
	}
}

func TestDecodeSignatureFileRejectsNonCanonicalInput(t *testing.T) {
	t.Parallel()
	_, privateKey := ephemeralKeyPair(t)
	signature := ed25519.Sign(privateKey, []byte("manifest"))
	encoded := base64.StdEncoding.EncodeToString(signature)

	reject := [][]byte{
		nil,
		[]byte("\n"),
		[]byte("not base64\n"),
		[]byte(encoded + "\r\n"),
		[]byte(encoded + "\n\n"),
		[]byte(" " + encoded + "\n"),
		[]byte(encoded[:len(encoded)-2] + "!!\n"),
		[]byte(encoded + "AAAA\n"),
		{0xff, 0xfe},
	}
	for i, raw := range reject {
		if _, err := decodeSignatureFile(raw); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("reject case %d: expected ErrInvalidSignature, got %v", i, err)
		}
	}
	if got, err := decodeSignatureFile([]byte(encoded)); err != nil || !bytes.Equal(got, signature) {
		t.Fatalf("canonical one-line signature without final LF rejected: %v", err)
	}
	if got, err := decodeSignatureFile([]byte(encoded + "\n")); err != nil || !bytes.Equal(got, signature) {
		t.Fatalf("canonical one-line signature with final LF rejected: %v", err)
	}
}

func TestPinnedPublicKeyIsValidAndRejectsEphemeralTestSignature(t *testing.T) {
	t.Parallel()
	publicKey, err := PublicKey()
	if err != nil {
		t.Fatalf("pinned public key invalid: %v", err)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("unexpected key length: %d", len(publicKey))
	}
	_, ephemeralPrivate := ephemeralKeyPair(t)
	manifest := []byte("not signed by the pinned production key")
	sig := ed25519.Sign(ephemeralPrivate, manifest)
	if err := VerifyManifest(manifest, signatureFile(sig)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("signature from unrelated key must be rejected, got %v", err)
	}
	raw := string(keys.RegistryPublicKeyPEM())
	if !strings.HasPrefix(raw, "-----BEGIN PUBLIC KEY-----") || strings.Contains(raw, "PRIVATE") {
		t.Fatal("pinned key is not a public-only SPKI PEM")
	}
}

func flipByte(in []byte) []byte {
	out := bytes.Clone(in)
	out[0] ^= 0x01
	return out
}
