//go:build unix

package installer

import "syscall"

// HardenUmask makes newly created keys, databases and temporary files private
// even before the installer applies its explicit permissions.
func HardenUmask() {
	syscall.Umask(0o077)
}
