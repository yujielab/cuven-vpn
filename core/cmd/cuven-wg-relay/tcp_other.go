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
	config.SetMultipathTCP(false) // C32
	return config.Listen(ctx, "tcp", address)
}

// listenPlainTCP listens on address without MPTCP (C32), for the relay's other TCP listeners.
func listenPlainTCP(address string) (net.Listener, error) {
	var config net.ListenConfig
	config.SetMultipathTCP(false)
	return config.Listen(context.Background(), "tcp", address)
}

// congestionControl is unknown here.
func congestionControl(syscall.Conn) string { return "" }
