// Package privatefs centralizes file-permission hardening for VPS Hub's local
// state. Windows does not expose POSIX mode bits through os.FileMode; the
// Unix-only helpers enforce those bits there while tests still compile on
// Windows.
package privatefs

import (
	"errors"
	"fmt"
	"os"
)

// CheckPrivateDir rejects missing, symlinked, or group/world-accessible
// directories. Permission checks are no-ops on Windows.
func CheckPrivateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect data directory: %w", err)
	}
	if !info.IsDir() {
		return errors.New("data directory path is not a directory")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("data directory must not be a symbolic link")
	}
	return checkPrivateMode(info)
}

// CheckPrivateFile rejects non-regular files and, on Unix, files readable or
// writable by group/other users.
func CheckPrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect private file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("private state must be a regular file")
	}
	return checkPrivateMode(info)
}
