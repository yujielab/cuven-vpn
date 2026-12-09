package tunneltest

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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
	// synAcks counts the SYN-ACKs that reached the device, by the remote port they came from: what the wire says
	// about a handshake, whatever the app's connect() later reports.
	synAcks sync.Map // uint16 -> *atomic.Int32
}

// SYNACKs returns how many SYN-ACKs reached the device from remote port port.
func (d *Device) SYNACKs(port uint16) int {
	if n, ok := d.synAcks.Load(port); ok {
		return int(n.(*atomic.Int32).Load())
	}
	return 0
}

// noteSYNACK records a SYN-ACK in a packet toward the device.
func (d *Device) noteSYNACK(packet []byte) {
	var proto byte
	var tcp []byte
	switch {
	case packet[0]>>4 == 4 && len(packet) >= header.IPv4MinimumSize:
		ihl := int(packet[0]&0x0f) * 4
		proto, tcp = packet[9], packet[min(ihl, len(packet)):]
	case packet[0]>>4 == 6 && len(packet) >= header.IPv6MinimumSize:
		proto, tcp = packet[6], packet[header.IPv6MinimumSize:]
	default:
		return
	}
	if proto != 6 || len(tcp) < header.TCPMinimumSize || tcp[13]&0x12 != 0x12 { // SYN and ACK
		return
	}
	port := uint16(tcp[0])<<8 | uint16(tcp[1])
	n, _ := d.synAcks.LoadOrStore(port, new(atomic.Int32))
	n.(*atomic.Int32).Add(1)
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
			d.noteSYNACK(data)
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

// DialUDP opens a UDP socket on the device connected to to through the pipe, as an app's connect() on a UDP socket
// does. The result is also a net.PacketConn (gonet.UDPConn), so a QUIC client can run on it.
func (d *Device) DialUDP(to netip.AddrPort) (*gonet.UDPConn, error) {
	return gonet.DialUDP(d.Stack, nil,
		&tcpip.FullAddress{NIC: d.nic, Addr: tcpip.AddrFromSlice(to.Addr().AsSlice()), Port: to.Port()}, d.proto)
}

// ListenUDP opens an unconnected UDP socket on the device (a QUIC client's), bound to an ephemeral port.
func (d *Device) ListenUDP() (*gonet.UDPConn, error) {
	return gonet.DialUDP(d.Stack, &tcpip.FullAddress{NIC: d.nic}, nil, d.proto)
}
