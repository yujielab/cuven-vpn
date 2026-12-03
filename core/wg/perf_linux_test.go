//go:build linux

package wg

import (
	"net"

	"golang.org/x/sys/unix"
)

// perfNotSent returns the bytes a TCP socket holds that it has not sent yet:
// the queue in the kernel in front of the TCP carrier's congestion window.
func perfNotSent(conn *net.TCPConn) (int, bool) {
	if conn == nil {
		return 0, false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var info *unix.TCPInfo
	if controlErr := raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); controlErr != nil || err != nil || info == nil {
		return 0, false
	}
	return int(info.Notsent_bytes), true
}
