//go:build !linux

package store

import (
	"errors"
	"net"
)

// PeerUID needs SO_PEERCRED, which only Linux has; the helper runs only there.
func PeerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("the peer's credentials need Linux (SO_PEERCRED)")
}
