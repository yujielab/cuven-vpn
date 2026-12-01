//go:build !linux

package cuventransport

import (
	"net"
	"time"
)

// setNotSentLowat is a no-op: the relay sets TCP_NOTSENT_LOWAT on Linux only.
func setNotSentLowat(net.Conn) {}

// tcpSmoothedRTT is unknown here; carrier congestion then rests on the write
// queue alone.
func tcpSmoothedRTT(*net.TCPConn) (time.Duration, bool) { return 0, false }
