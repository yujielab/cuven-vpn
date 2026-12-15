package wg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// perfNoOffloadBind is the cost cell's bare WireGuard client bind (R18 efficiency): one plain UDP socket, one
// datagram per read and per send, no UDP GSO, GRO, sendmmsg or recvmmsg, as wireguard-go runs on iOS (its StdNetBind
// takes the non-batching path there, BatchSize 1; fieldlab's NoOffloadBind is the same idea behind build tags).
// conn.NewDefaultBind on Linux batches and segments, which made the WireGuard row's client look about 1.6 times
// cheaper than an iPhone's would be while Solomon's own client already ran without GSO. CUVEN_COST_WG_OFFLOAD=1
// restores the default bind for an A/B.
type perfNoOffloadBind struct {
	mu   sync.Mutex
	conn *net.UDPConn
}

func perfWireGuardBind() conn.Bind {
	if os.Getenv("CUVEN_COST_WG_OFFLOAD") == "1" {
		return conn.NewDefaultBind()
	}
	return &perfNoOffloadBind{}
}

func (b *perfNoOffloadBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, errors.New("perf bind already open")
	}
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp4", net.JoinHostPort("", strconv.Itoa(int(port))))
	if err != nil {
		return nil, 0, err
	}
	c := pc.(*net.UDPConn)
	_ = c.SetReadBuffer(7 << 20) // wireguard-go's socket buffer size
	_ = c.SetWriteBuffer(7 << 20)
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

func (b *perfNoOffloadBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}

func (b *perfNoOffloadBind) SetMark(uint32) error { return nil }

func (b *perfNoOffloadBind) Send(bufs [][]byte, ep conn.Endpoint) error {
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

func (b *perfNoOffloadBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}

func (b *perfNoOffloadBind) BatchSize() int { return 1 }
