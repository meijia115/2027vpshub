//go:build !linux

package installer

import "errors"

// Development platforms use x/term's ReadPassword fallback. The supported
// installation target is Linux, where disableTerminalEcho is implemented.
func disableTerminalEcho(int) (func() error, error) {
	return nil, errors.New("终端回显预保护只用于 Linux 目标机")
}
