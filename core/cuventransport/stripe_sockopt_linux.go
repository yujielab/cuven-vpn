//go:build linux

package cuventransport

import (
	"net"
	"time"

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

// stripeSample reads a connection's kernel counters for the adaptive rule.
func stripeSample(tcp *net.TCPConn) (StripeSample, bool) {
	if tcp == nil {
		return StripeSample{}, false
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return StripeSample{}, false
	}
	var info *unix.TCPInfo
	controlErr := raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if controlErr != nil || err != nil || info == nil {
		return StripeSample{}, false
	}
	return StripeSample{SRTT: time.Duration(info.Rtt) * time.Microsecond, Out: uint64(info.Segs_out),
		Retrans: uint64(info.Total_retrans)}, true
}
