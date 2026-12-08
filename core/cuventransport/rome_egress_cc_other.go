//go:build !linux

package cuventransport

import "syscall"

// romeSetEgressCC is a no-op: the relay picks the destination-side congestion control on Linux only.
func romeSetEgressCC(syscall.RawConn, string) {}
