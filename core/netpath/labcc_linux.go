//go:build linux

package netpath

import (
	"net"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

var labCongestion atomic.Pointer[string]

// LabCongestionControl makes ApplyLabCongestion put carrier TCP sockets on the named kernel congestion control
// (TCP_CONGESTION), for lab rows that stand in for a phone whose kernel is CUBIC (iOS) on a host whose default is
// something else. Default unset: sockets keep the system's. Lab processes only.
func LabCongestionControl(name string) {
	if name == "" {
		labCongestion.Store(nil)
		return
	}
	labCongestion.Store(&name)
}

// ApplyLabCongestion applies LabCongestionControl's choice to conn, best effort; a no-op when none was made.
func ApplyLabCongestion(conn *net.TCPConn) {
	name := labCongestion.Load()
	if name == nil || conn == nil {
		return
	}
	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, *name)
		})
	}
}
