//go:build linux

package cuventransport

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// romeSetEgressCC sets cc on a destination socket before it connects, best effort (rome_egress_cc.go).
func romeSetEgressCC(raw syscall.RawConn, cc string) {
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, cc)
	})
}
