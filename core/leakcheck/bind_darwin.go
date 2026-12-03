//go:build darwin || ios

package leakcheck

import "syscall"

// IP_BOUND_IF and IPV6_BOUND_IF (<netinet/in.h>, <netinet6/in6.h>).
const (
	ipBoundIF   = 25
	ipv6BoundIF = 125
)

// bind binds fd to the interface with index ifindex.
func bind(fd uintptr, ipv6 bool, ifindex int, _ string) error {
	if ipv6 {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIF, ifindex)
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIF, ifindex)
}
