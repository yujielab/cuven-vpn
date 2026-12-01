package netpath

import (
	"context"
	"net"
	"net/netip"
)

// DialTCP connects to remote the way a browser does, with the socket bound to
// hint's interface on Darwin, no TCP keep-alive probes (nothing is sent while
// idle) and TCP_NOTSENT_LOWAT of 16 KiB where the system supports it.
//
// Step 0 stub: unit 1 replaces the body; the signature is fixed.
func DialTCP(ctx context.Context, remote netip.AddrPort, hint Hint) (*net.TCPConn, error) {
	_ = hint
	dialer := net.Dialer{KeepAlive: -1}
	conn, err := dialer.DialContext(ctx, "tcp", remote.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}
