// Package buildinfo carries values injected by the Go linker at build time.
package buildinfo

// These variables are overridden with -ldflags "-X ...". They are never derived
// from request input and are safe to show in the local health response.
var (
	Version = "0.1.0-dev"
	Commit  = "unknown"
	BuiltAt = "unknown"
)
