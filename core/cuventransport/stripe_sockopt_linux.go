//go:build linux

package cuventransport

import (
	"net"

	"golang.org/x/sys/unix"
)

// setStripeLowat sets TCP_NOTSENT_LOWAT on a striped session's connection when StripeLowat is set, best effort.
func setStripeLowat(tcp *net.TCPConn) {
	if tcp == nil || StripeLowat <= 0 {
		return
	}
	if raw, err := tcp.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, StripeLowat)
		})
	}
}
