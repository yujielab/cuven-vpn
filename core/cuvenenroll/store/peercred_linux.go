//go:build linux

package store

import (
	"errors"
	"net"
	"syscall"
)

// PeerUID returns the uid of the process at the other end of conn from the
// kernel (SO_PEERCRED).
func PeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil || cred == nil {
		return 0, errors.New("the peer's credentials are unavailable")
	}
	return cred.Uid, nil
}
