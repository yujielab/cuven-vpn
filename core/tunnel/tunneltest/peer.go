// Package tunneltest builds the far side of the tunnel for tests of the core's client stack: a gVisor stack that
// owns the remote addresses, wired packet for packet to a tunnel.Client. It is for tests only; nothing in a
// framework links it.
package tunneltest

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/yujielab/cuven-vpn/core/tunnel"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

var (
	Local4 = netip.MustParseAddr("10.7.0.2")
	Local6 = netip.MustParseAddr("fd00:7::2")
)

// Peer is the far side: it owns its addresses and answers what the client stack sends.
type Peer struct {
	Stack *stack.Stack
	link  *channel.Endpoint
	nic   tcpip.NICID

	// Drop, when set, decides whether a packet in either direction is lost (true) on the wire.
	Drop atomic.Pointer[func(toPeer bool, packet []byte) bool]
	// ToPeer counts packets the client sent; ToDevice counts the peer's packets the client refused.
	ToPeer, ToDevice atomic.Int64
	mu               sync.Mutex
	// Sent records every packet the client stack sent, when Record is set.
	Record bool
	Sent   [][]byte
}

// NewPeer returns a peer owning remotes, closed with the test. Packets reach it with Inject and leave it through
// ReadPacket.
func NewPeer(t testing.TB, remotes ...netip.Addr) *Peer {
	t.Helper()
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	p := &Peer{Stack: st, link: channel.New(512, 1500, ""), nic: 1}
	if err := st.CreateNIC(p.nic, p.link); err != nil {
		t.Fatal(err)
	}
	for _, remote := range remotes {
		address := tcpip.ProtocolAddress{Protocol: protoOf(remote), AddressWithPrefix: tcpip.AddrFromSlice(remote.AsSlice()).WithPrefix()}
		if err := st.AddProtocolAddress(p.nic, address, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: p.nic}, {Destination: header.IPv6EmptySubnet, NIC: p.nic}})
	t.Cleanup(func() {
		p.link.Close()
		st.Close()
		st.Wait()
	})
	return p
}

// Inject hands the peer a packet (a copy is taken).
func (p *Peer) Inject(packet []byte) {
	if len(packet) == 0 {
		return
	}
	p.inject(packet)
}

// ReadPacket waits for the peer's next packet, or returns nil when ctx ends.
func (p *Peer) ReadPacket(ctx context.Context) []byte {
	pkt := p.link.ReadContext(ctx)
	if pkt == nil {
		return nil
	}
	defer pkt.DecRef()
	return append([]byte(nil), pkt.ToView().AsSlice()...)
}

// Pair returns a client stack wired to a new peer owning remotes. Both close with the test.
func Pair(t testing.TB, remotes ...netip.Addr) (*tunnel.Client, *Peer) {
	t.Helper()
	p := NewPeer(t, remotes...)
	client, err := tunnel.NewClient(tunnel.ClientOptions{
		Local4: Local4, Local6: Local6,
		Output: func(packets [][]byte) error {
			for _, packet := range packets {
				p.ToPeer.Add(1)
				if p.Record {
					p.mu.Lock()
					p.Sent = append(p.Sent, append([]byte(nil), packet...))
					p.mu.Unlock()
				}
				if drop := p.Drop.Load(); drop != nil && (*drop)(true, packet) {
					continue
				}
				p.inject(packet)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			packet := p.ReadPacket(ctx)
			if packet == nil {
				return
			}
			if drop := p.Drop.Load(); drop != nil && (*drop)(false, packet) {
				continue
			}
			if !client.Deliver(packet) {
				p.ToDevice.Add(1)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
	})
	return client, p
}

func protoOf(a netip.Addr) tcpip.NetworkProtocolNumber {
	if a.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func (p *Peer) inject(packet []byte) {
	proto := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber)
	if packet[0]>>4 == 6 {
		proto = ipv6.ProtocolNumber
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), packet...))})
	p.link.InjectInbound(proto, pkt)
	pkt.DecRef()
}

// SentPackets returns a copy of the recorded packets.
func (p *Peer) SentPackets() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.Sent...)
}

// ListenTCP listens on the peer at addr.
func (p *Peer) ListenTCP(t testing.TB, addr netip.AddrPort) net.Listener {
	t.Helper()
	l, err := gonet.ListenTCP(p.Stack, tcpip.FullAddress{NIC: p.nic, Addr: tcpip.AddrFromSlice(addr.Addr().AsSlice()), Port: addr.Port()}, protoOf(addr.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// ListenUDP binds a UDP socket on the peer at addr.
func (p *Peer) ListenUDP(t testing.TB, addr netip.AddrPort) net.PacketConn {
	t.Helper()
	conn, err := gonet.DialUDP(p.Stack, &tcpip.FullAddress{NIC: p.nic, Addr: tcpip.AddrFromSlice(addr.Addr().AsSlice()), Port: addr.Port()}, nil, protoOf(addr.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}
