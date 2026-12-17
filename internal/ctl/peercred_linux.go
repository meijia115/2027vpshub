//go:build linux

package ctl

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func verifyPeerCred(conn net.Conn, allowCurrentUID bool) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("unexpected non-unix connection")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("inspect peer credentials: %w", err)
	}
	var cred *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("control peer socket: %w", err)
	}
	if sockErr != nil {
		return fmt.Errorf("read peer ucred: %w", sockErr)
	}
	if cred.Uid == 0 {
		return nil
	}
	if allowCurrentUID && int(cred.Uid) == os.Geteuid() {
		return nil
	}
	if u, err := user.Lookup("vpshub"); err == nil {
		if uid, convErr := strconv.Atoi(u.Uid); convErr == nil && int(cred.Uid) == uid {
			return nil
		}
	}
	return fmt.Errorf("unauthorized peer uid %d", cred.Uid)
}
