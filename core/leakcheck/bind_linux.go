//go:build linux

package leakcheck

import "syscall"

// bind binds fd to the interface named ifname (SO_BINDTODEVICE; the field lab's netns clients).
func bind(fd uintptr, _ bool, _ int, ifname string) error {
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, ifname)
}
