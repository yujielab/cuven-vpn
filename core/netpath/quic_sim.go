//go:build sim

package netpath

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"

	"github.com/quic-go/quic-go"
)

// SimRoute makes DialQUIC, and so every HTTPS/3 carrier of this process, dial over the Cuven Sim (core/internal/sim)
// instead of a socket: route returns the in-memory conn to use for remote and the address of the relay on it. A
// connection dialed this way cannot migrate (Migrate reports ErrMigrationUnsupported). nil restores sockets. Call it
// before any dial; it is not synchronized with DialQUIC.
func SimRoute(route func(remote netip.AddrPort) (net.PacketConn, net.Addr, error)) {
	if route == nil {
		simDial = nil
		return
	}
	simDial = func(ctx context.Context, remote netip.AddrPort, tlsConf *tls.Config, conf *quic.Config) (*QUICConn, error) {
		conn, addr, err := route(remote)
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, errors.New("sim: no route")
		}
		transport := &quic.Transport{Conn: conn, ConnectionIDLength: connectionIDLength}
		qc, err := transport.Dial(ctx, addr, tlsConf, conf)
		if err != nil {
			_ = transport.Close()
			return nil, err
		}
		return &QUICConn{Conn: qc, remote: remote, target: remote, transports: []*quic.Transport{transport}}, nil
	}
}
