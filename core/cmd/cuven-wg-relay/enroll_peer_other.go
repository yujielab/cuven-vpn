//go:build !linux

package main

import (
	"errors"
	"net"
)

// peerUID needs SO_PEERCRED, which only Linux has; the helper runs only there.
func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("-enroll-helper runs only on Linux")
}
