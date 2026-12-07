//go:build linux

package cuventransport

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// tcpTermDialControl sets TCPTermDestinationCC on a TCP-TERM socket toward a destination before it connects, best
// effort: without the module, or when an unprivileged relay may not choose it (net.ipv4.tcp_allowed_congestion_control,
// which the installer extends with bbr), the socket keeps the system default.
func tcpTermDialControl(_, _ string, raw syscall.RawConn) error {
	if cc := TCPTermDestinationCC; cc != "" {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, cc)
		})
	}
	return nil
}
