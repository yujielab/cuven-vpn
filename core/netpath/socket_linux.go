//go:build linux

package netpath

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// Interface binding is a Darwin feature here; Linux follows the routes.
const canBindInterface = false

func bindToInterface(syscall.RawConn, bool, int) error { return nil }

// setNotSentLowat limits unsent data in the kernel, best effort.
func setNotSentLowat(raw syscall.RawConn, bytes int) {
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, bytes)
	})
}
