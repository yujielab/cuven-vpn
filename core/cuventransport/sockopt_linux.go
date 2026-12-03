//go:build linux

package cuventransport

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// notSentLowat is TCP_NOTSENT_LOWAT for the relay's TCP connections: the
// kernel holds at most this much unsent data, so carrier writes queue in the
// relay, where data goes before cover, rather than in the socket.
const notSentLowat = 16 << 10

// setNotSentLowat sets TCP_NOTSENT_LOWAT on a TCP connection, best effort.
func setNotSentLowat(conn net.Conn) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, notSentLowat)
	})
}

// tcpSmoothedRTT returns the kernel's smoothed RTT of conn.
func tcpSmoothedRTT(conn *net.TCPConn) (time.Duration, bool) {
	if conn == nil {
		return 0, false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var info *unix.TCPInfo
	controlErr := raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if controlErr != nil || err != nil || info == nil {
		return 0, false
	}
	return time.Duration(info.Rtt) * time.Microsecond, true
}
