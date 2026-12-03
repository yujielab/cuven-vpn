package tunneltest

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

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

// Pipe is the packet side of a tunnel.Tunnel: what the device writes and what returns to it.
type Pipe interface {
	WritePacket(packet []byte) error
	ReadPacket(ctx context.Context) ([]byte, error)
}

// Device is the device side of a Hysteria 2 packet pipeline: a gVisor stack with one address whose every route
// goes into the pipe, as the apps' connections do through the tunnel interface.
type Device struct {
	Stack *stack.Stack
	nic   tcpip.NICID
	proto tcpip.NetworkProtocolNumber
}

// NewDevice returns a device with address source wired to pipe, stopped with the test.
func NewDevice(t testing.TB, pipe Pipe, source netip.Addr) *Device {
	t.Helper()
	d := &Device{Stack: stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	}), proto: protoOf(source)}
	link := channel.New(512, 1280, "")
	d.nic = d.Stack.NextNICID()
	if err := d.Stack.CreateNIC(d.nic, link); err != nil {
		t.Fatal(err)
	}
	if err := d.Stack.AddProtocolAddress(d.nic, tcpip.ProtocolAddress{Protocol: d.proto, AddressWithPrefix: tcpip.AddressWithPrefix{
		Address: tcpip.AddrFromSlice(source.AsSlice()), PrefixLen: source.BitLen()}}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	route := header.IPv4EmptySubnet
	if source.Is6() {
		route = header.IPv6EmptySubnet
	}
	d.Stack.SetRouteTable([]tcpip.Route{{Destination: route, NIC: d.nic}})
	ctx, cancel := context.WithCancel(context.Background())
	var pumps sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		link.Close()
		pumps.Wait()
		d.Stack.Destroy()
	})
	pumps.Go(func() {
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			_ = pipe.WritePacket(view.AsSlice())
			view.Release()
			pkt.DecRef()
		}
	})
	pumps.Go(func() {
		for {
			data, err := pipe.ReadPacket(ctx)
			if err != nil {
				return
			}
			if (data[0]>>4 == 4) != (d.proto == ipv4.ProtocolNumber) {
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			link.InjectInbound(d.proto, pkt)
			pkt.DecRef()
		}
	})
	return d
}

// DialTCP connects from the device to to through the pipe, as an app's connect() does.
func (d *Device) DialTCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return gonet.DialTCPWithBind(ctx, d.Stack, tcpip.FullAddress{},
		tcpip.FullAddress{NIC: d.nic, Addr: tcpip.AddrFromSlice(to.Addr().AsSlice()), Port: to.Port()}, d.proto)
}
