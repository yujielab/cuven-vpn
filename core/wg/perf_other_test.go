//go:build !linux

package wg

import "net"

func perfNotSent(*net.TCPConn) (int, bool) { return 0, false }
