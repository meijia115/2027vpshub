// Package keys exposes the public registry verification key that ships inside
// the panel and release tooling. It intentionally contains no private material.
package keys

import (
	"bytes"
	_ "embed"
)

//go:embed registry_ed25519_public.pem
var registryPublicKeyPEM []byte

// RegistryPublicKeyPEM returns a defensive copy of the pinned public key.
func RegistryPublicKeyPEM() []byte {
	return bytes.Clone(registryPublicKeyPEM)
}
