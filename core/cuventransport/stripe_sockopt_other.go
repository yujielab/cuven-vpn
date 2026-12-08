//go:build !linux

package cuventransport

import "net"

func setStripeLowat(*net.TCPConn) {}
