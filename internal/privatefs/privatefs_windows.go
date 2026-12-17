//go:build windows

package privatefs

import "os"

// HardenProcess intentionally does nothing on Windows. POSIX mode bits do not
// map to Windows ACLs; the supported production target is Linux. Local Windows
// state should live under the current user's profile and is never published.
func HardenProcess() {}

func checkPrivateMode(os.FileInfo) error { return nil }

// ChmodPrivate is best-effort on Windows.
func ChmodPrivate(path string) error { return os.Chmod(path, 0o600) }

// SyncDir is a no-op on Windows, where directory handles cannot be fsynced the
// POSIX way.
func SyncDir(string) error { return nil }
