//go:build linux

package main

import (
	"errors"
	"net"
	"syscall"
)

// peerUID returns the uid of the process at the other end of conn from the
// kernel (SO_PEERCRED).
func peerUID(conn *net.UnixConn) (uint32, error) {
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
		return 0, errors.New("-enroll-helper: the peer's credentials are unavailable")
	}
	return cred.Uid, nil
}
