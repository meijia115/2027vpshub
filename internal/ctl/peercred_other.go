//go:build !linux

package ctl

import "net"

func verifyPeerCred(conn net.Conn, allowCurrentUID bool) error {
	return nil
}
