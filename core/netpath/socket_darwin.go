//go:build darwin

package netpath

import (
	"syscall"

	"golang.org/x/sys/unix"
)

const canBindInterface = true

// bindToInterface sets IP_BOUND_IF or IPV6_BOUND_IF, so the socket keeps
// using the interface iOS reported even while the default route moves.
func bindToInterface(raw syscall.RawConn, ipv6 bool, index int) error {
	var sockErr error
	err := raw.Control(func(fd uintptr) {
		if ipv6 {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
		} else {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

// setNotSentLowat limits unsent data in the kernel, best effort.
func setNotSentLowat(raw syscall.RawConn, bytes int) {
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, bytes)
	})
}
