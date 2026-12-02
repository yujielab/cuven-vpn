//go:build !linux

package main

import (
	"context"
	"net"
	"syscall"
)

// listenTCP listens on address. The relay chooses a congestion control on
// Linux only; here the system default applies.
func listenTCP(ctx context.Context, address string) (net.Listener, error) {
	var config net.ListenConfig
	return config.Listen(ctx, "tcp", address)
}

// congestionControl is unknown here.
func congestionControl(syscall.Conn) string { return "" }
