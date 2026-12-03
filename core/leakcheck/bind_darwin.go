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
	if ifindex <= 0 { // index 0 removes the binding: the socket would take the default route
		return errUnbound
	}
	if ipv6 {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIF, ifindex)
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIF, ifindex)
}

// CanBind reports whether the platform's binding is named: an interface index here.
func CanBind(_ string, ifindex int) bool { return ifindex > 0 }
