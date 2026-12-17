//go:build !windows

package privatefs

import (
	"errors"
	"os"
	"sync"
	"syscall"
)

var umaskOnce sync.Once

// HardenProcess makes every file or directory created by this process private
// by default. The panel binary is a dedicated process; local CLI commands use
// the same rule so database side files cannot be born world-readable.
func HardenProcess() {
	umaskOnce.Do(func() {
		syscall.Umask(0o077)
	})
}

func checkPrivateMode(info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("private state must not be accessible by group or other users (expected mode 0600/0700)")
	}
	return nil
}

// ChmodPrivate tightens an existing path to 0600.
func ChmodPrivate(path string) error {
	return os.Chmod(path, 0o600)
}

// SyncDir persists a directory entry update where the platform supports it.
func SyncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
