//go:build linux

package leakcheck

import "syscall"

// bind binds fd to the interface named ifname (SO_BINDTODEVICE; the field lab's netns clients).
func bind(fd uintptr, _ bool, _ int, ifname string) error {
	if ifname == "" { // an empty name removes the binding: the socket would take the default route
		return errUnbound
	}
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, ifname)
}

// CanBind reports whether the platform's binding is named: an interface name here.
func CanBind(ifname string, _ int) bool { return ifname != "" }
