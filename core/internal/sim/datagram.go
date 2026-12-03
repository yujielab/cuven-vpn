//go:build sim

package sim

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// DatagramConn is one end of a tunnel as a net.PacketConn: each WriteTo sends one QUIC DATAGRAM frame on conn and
// each ReadFrom returns one, as the HTTPS/3 carrier carries WireGuard packets. SendDatagram blocks while quic-go's
// datagram queue is full (the fork's patch 3), so a fast sender meets the same back-pressure as the tunnel.
type DatagramConn struct {
	conn   *quic.Conn
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

// NewDatagramConn wraps conn.
func NewDatagramConn(conn *quic.Conn) *DatagramConn {
	ctx, cancel := context.WithCancel(conn.Context())
	return &DatagramConn{conn: conn, ctx: ctx, cancel: cancel}
}

// tunnelAddr is the address of a tunnel's far end.
type tunnelAddr struct{}

func (tunnelAddr) Network() string { return "sim-tunnel" }
func (tunnelAddr) String() string  { return "tunnel" }

// ReadFrom implements net.PacketConn.
func (d *DatagramConn) ReadFrom(b []byte) (int, net.Addr, error) {
	data, err := d.conn.ReceiveDatagram(d.ctx)
	if err != nil {
		return 0, nil, net.ErrClosed
	}
	return copy(b, data), tunnelAddr{}, nil
}

// WriteTo implements net.PacketConn. A datagram too large for the path is dropped, as the tunnel drops it.
func (d *DatagramConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if d.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	_ = d.conn.SendDatagram(append([]byte(nil), b...))
	return len(b), nil
}

// Close implements net.PacketConn; it ends reads and writes, not the QUIC connection.
func (d *DatagramConn) Close() error {
	d.once.Do(d.cancel)
	return nil
}

// LocalAddr implements net.PacketConn.
func (d *DatagramConn) LocalAddr() net.Addr { return tunnelAddr{} }

// RemoteAddr is the tunnel's far end.
func (d *DatagramConn) RemoteAddr() net.Addr { return tunnelAddr{} }

// SetDeadline implements net.PacketConn; the model needs no deadlines.
func (d *DatagramConn) SetDeadline(time.Time) error { return nil }

// SetReadDeadline implements net.PacketConn.
func (d *DatagramConn) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline implements net.PacketConn.
func (d *DatagramConn) SetWriteDeadline(time.Time) error { return nil }
