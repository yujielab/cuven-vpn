//go:build !linux

package cuventransport

import "syscall"

// tcpTermDialControl is a no-op: the relay picks the destination-side congestion control on Linux only.
func tcpTermDialControl(_, _ string, _ syscall.RawConn) error { return nil }
