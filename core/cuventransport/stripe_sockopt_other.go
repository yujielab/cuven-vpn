//go:build !linux

package cuventransport

import "net"

func setStripeLowat(*net.TCPConn) {}

// stripeSample: the relay runs on Linux; elsewhere it reports nothing and sends no hint.
func stripeSample(*net.TCPConn) (StripeSample, bool) { return StripeSample{}, false }
