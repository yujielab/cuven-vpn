//go:build linux

package netpath

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// Interface binding is a Darwin feature here; Linux follows the routes. The handover lab (two interfaces in one
// client namespace) turns it on with LabBindInterfaces, before any socket is opened; nothing else sets it.
var canBindInterface = false

// LabBindInterfaces makes carrier sockets on Linux bind to the hint's interface (SO_BINDTODEVICE), the lab's
// stand-in for Darwin's IP_BOUND_IF. Default off. Call it before the first socket is opened; lab processes only.
func LabBindInterfaces(on bool) { canBindInterface = on }

func bindToInterface(raw syscall.RawConn, _ bool, index int) error {
	if !canBindInterface {
		return nil
	}
	ifi, err := net.InterfaceByIndex(index)
	if err != nil {
		return syscall.ENXIO // the interface is gone: unboundRetry opens the socket unbound
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifi.Name)
	}); err != nil {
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
