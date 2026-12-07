//go:build linux

package main

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// tcpCongestionControl is the congestion control the relay asks for on its
// TCP port. Downloads over the TCP carrier leave with the server's TCP, and
// on lossy long paths BBR keeps its rate where CUBIC collapses. Tests
// replace it.
var tcpCongestionControl = "bbr"

// listenTCP listens on address with tcpCongestionControl set on the
// listening socket; the connections it accepts inherit it, and other
// programs keep the system default. Without it, because the kernel lacks it
// or because an unprivileged relay may only choose what
// net.ipv4.tcp_allowed_congestion_control lists (the installer adds bbr),
// the socket silently keeps the system default.
func listenTCP(ctx context.Context, address string) (net.Listener, error) {
	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, tcpCongestionControl)
		})
		return nil
	}}
	config.SetMultipathTCP(false) // C32: no MPTCP, as an ordinary web server (Go 1.24 on listens with it by default)
	return config.Listen(ctx, "tcp", address)
}

// listenPlainTCP listens on address with the system's congestion control and without MPTCP (C32), for the relay's
// other TCP listeners (the twin address, the operator counters).
func listenPlainTCP(address string) (net.Listener, error) {
	var config net.ListenConfig
	config.SetMultipathTCP(false)
	return config.Listen(context.Background(), "tcp", address)
}

// congestionControl returns the congestion control of a TCP socket, or "" when
// it cannot be read.
func congestionControl(socket syscall.Conn) string {
	raw, err := socket.SyscallConn()
	if err != nil {
		return ""
	}
	var name string
	controlErr := raw.Control(func(fd uintptr) {
		name, err = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	})
	if controlErr != nil || err != nil {
		return ""
	}
	return name
}
