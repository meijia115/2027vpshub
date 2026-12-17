//go:build linux

package installer

import "golang.org/x/sys/unix"

// disableTerminalEcho turns off input echo before the prompt is written. This
// closes the small race in print-then-ReadPassword where fast or pasted input
// could be echoed by the terminal driver before ReadPassword disables ECHO.
func disableTerminalEcho(fd int) (func() error, error) {
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	next := *original
	next.Lflag &^= unix.ECHO | unix.ECHONL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &next); err != nil {
		return nil, err
	}
	return func() error {
		return unix.IoctlSetTermios(fd, unix.TCSETS, original)
	}, nil
}
