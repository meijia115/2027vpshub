package installer

import (
	"context"
	"io"
)

// CommandResult is the bounded, user-facing result of a host command. The
// installer never passes the administrator password to any command argument.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner executes host utilities without a shell. Tests substitute a runner
// that records calls and simulates success or failures.
type Runner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) (CommandResult, error)
	LookPath(name string) (string, error)
}

// Ops isolates Linux host facts that cannot safely be exercised by unit tests.
type Ops interface {
	GOOS() string
	GOARCH() string
	EUID() int
	SystemdAvailable() bool
	PortAvailable(port int) error
	LookupUser(name string) (uid int, gid int, exists bool, err error)
	LookupGroup(name string) (gid int, exists bool, err error)
	Chown(path string, uid int, gid int) error
	CheckHealth(ctx context.Context, port int, certPEM []byte) error
	ProbePublicIP(ctx context.Context) (string, error)
	LocalIPs() []string
	FirewallHints(ctx context.Context) []string
	NologinPath() string
	Now() (float64, error)
	Sleep(ctx context.Context, seconds float64) error
	Random() io.Reader
}

// Options are the installer dependencies and verified inputs for one run.
type Options struct {
	Root              string
	BinaryPath        string
	BinarySHA256      string
	ReleaseVersion    string
	In                io.Reader
	Out               io.Writer
	Color             bool
	AllowNonTTYSecret bool
	Ops               Ops
	Runner            Runner
}
