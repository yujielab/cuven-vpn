//go:build fieldlab && advlab && linux

package fieldlab

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// NoOffloadBind is the lab's WireGuard client bind: one plain IPv4 UDP socket, one datagram per read and per send,
// with no UDP GSO on send and no UDP GRO on receive, as wireguard-go runs on iOS (its StdNetBind takes the
// non-batching path there, BatchSize 1). Every wireguard-go-based client row (dns's speed cells, shape's runner,
// rivals included) uses it, so no row is helped or hurt by Linux-only offloads. With StdNetBind on Linux, on a link
// whose MTU is below the segment size, a GSO batch is refused whole with EMSGSIZE (wireguard-go turns GSO off only
// on EIO), which made wireguard-go at MTU 1420 look dead on access-1400 for a reason no iPhone has. The socket never
// sets UDP_SEGMENT or UDP_GRO, so the kernel sends and delivers every datagram on its own (fragmenting a large one
// locally when the link is smaller).
type NoOffloadBind struct {
	mu   sync.Mutex
	conn *net.UDPConn
}

// NewNoOffloadBind returns an unopened NoOffloadBind.
func NewNoOffloadBind() *NoOffloadBind { return &NoOffloadBind{} }

var errBindOpen = errors.New("fieldlab: bind already open")

// Open listens on port (0: any) on IPv4.
func (b *NoOffloadBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, errBindOpen
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.conn = c
	receive := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0], eps[0] = n, &conn.StdNetEndpoint{AddrPort: netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

// Close closes the socket.
func (b *NoOffloadBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}

// SetMark is a no-op (the lab sets no fwmark).
func (b *NoOffloadBind) SetMark(uint32) error { return nil }

// Send sends each datagram with its own sendto.
func (b *NoOffloadBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	to := netip.AddrPortFrom(ep.DstIP(), ep.(*conn.StdNetEndpoint).Port())
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, to); err != nil {
			return err
		}
	}
	return nil
}

// ParseEndpoint parses an "ip:port" endpoint.
func (b *NoOffloadBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}

// BatchSize is 1: one datagram per read and per send.
func (b *NoOffloadBind) BatchSize() int { return 1 }
