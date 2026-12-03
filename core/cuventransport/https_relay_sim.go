//go:build sim

package cuventransport

import (
	"context"
	"crypto/tls"
	"net"
)

// ServeHTTPS3RelayOver serves the HTTPS/3 relay on conn, an in-memory conn of the Cuven Sim, exactly as
// ServeHTTPS3Relay serves it on a UDP socket.
func ServeHTTPS3RelayOver(ctx context.Context, conn net.PacketConn, tlsConfig *tls.Config, cfg RelayConfig, opts HTTPS3Options) error {
	relay, err := newHTTPSRelay(conn, nil, tlsConfig, nil, cfg, opts)
	if err != nil {
		_ = conn.Close()
		return err
	}
	return relay.serve(ctx)
}

// SimUpstream makes every relay session of this process reach its WireGuard upstream through dial instead of a UDP
// socket; nil restores sockets. Call it before the relay starts.
func SimUpstream(dial func(upstream *net.UDPAddr) (net.Conn, error)) {
	if dial == nil {
		dialUpstream = defaultDialUpstream
		return
	}
	dialUpstream = dial
}

var defaultDialUpstream = dialUpstream
