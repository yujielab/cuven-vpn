package tunnel

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	testLocal4  = netip.MustParseAddr("10.7.0.2")
	testLocal6  = netip.MustParseAddr("fd00:7::2")
	testRemote4 = netip.MustParseAddr("192.0.2.53")
	testRemote6 = netip.MustParseAddr("2001:db8::53")
)

// testPeer is a gVisor stack standing for the far side of the tunnel: it owns the remote addresses, and the packets
// it sends go through deliver, which a test can filter.
type testPeer struct {
	stack *stack.Stack
	link  *channel.Endpoint
	nic   tcpip.NICID
}

func newTestPeer(t *testing.T, remotes ...netip.Addr) *testPeer {
	t.Helper()
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	p := &testPeer{stack: st, link: channel.New(256, 1500, ""), nic: 1}
	if err := st.CreateNIC(p.nic, p.link); err != nil {
		t.Fatal(err)
	}
	for _, remote := range remotes {
		proto := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber)
		if remote.Is6() {
			proto = ipv6.ProtocolNumber
		}
		address := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(remote.AsSlice()).WithPrefix()}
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

// inject hands the peer a packet the client stack sent.
func (p *testPeer) inject(packet []byte) {
	proto := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber)
	if packet[0]>>4 == 6 {
		proto = ipv6.ProtocolNumber
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), packet...))})
	p.link.InjectInbound(proto, pkt)
	pkt.DecRef()
}

// pump sends the peer's packets to deliver until ctx ends.
func (p *testPeer) pump(ctx context.Context, deliver func([]byte)) {
	go func() {
		for {
			pkt := p.link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			deliver(copyPacket(pkt))
		}
	}()
}

// pair builds a client stack wired to a peer: the client's output goes to the peer; the peer's packets go to the
// client's Deliver, and the ones it refuses are counted as reaching the device.
type pair struct {
	client  *Client
	peer    *testPeer
	toPeer  atomic.Int64
	toDev   atomic.Int64
	devMu   sync.Mutex
	devSeen [][]byte
}

func newPair(t *testing.T, opts ClientOptions) *pair {
	t.Helper()
	pr := &pair{peer: newTestPeer(t, testRemote4, testRemote6)}
	if !opts.Local4.IsValid() && !opts.Local6.IsValid() {
		opts.Local4, opts.Local6 = testLocal4, testLocal6
	}
	opts.Output = func(packets [][]byte) error {
		for _, p := range packets {
			pr.toPeer.Add(1)
			pr.peer.inject(p)
		}
		return nil
	}
	client, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	pr.client = client
	ctx, cancel := context.WithCancel(context.Background())
	pr.peer.pump(ctx, func(packet []byte) {
		if !client.Deliver(packet) {
			pr.toDev.Add(1)
			pr.devMu.Lock()
			pr.devSeen = append(pr.devSeen, packet)
			pr.devMu.Unlock()
		}
	})
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
	})
	return pr
}

func echoTCP(t *testing.T, p *testPeer, at netip.AddrPort) {
	t.Helper()
	proto := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber)
	if at.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	l, err := gonet.ListenTCP(p.stack, tcpip.FullAddress{NIC: p.nic, Addr: tcpip.AddrFromSlice(at.Addr().AsSlice()), Port: at.Port()}, proto)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
}

func TestClientTCPRoundTrip(t *testing.T) {
	for _, remote := range []netip.Addr{testRemote4, testRemote6} {
		pr := newPair(t, ClientOptions{})
		at := netip.AddrPortFrom(remote, 443)
		echoTCP(t, pr.peer, at)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := pr.client.DialTCP(ctx, at)
		cancel()
		if err != nil {
			t.Fatalf("%s: dial: %v", remote, err)
		}
		local := conn.LocalAddr().(*net.TCPAddr)
		if local.Port < ClientPortFirst || local.Port >= ClientPortFirst+ClientPortCount {
			t.Errorf("%s: local port %d outside the client range", remote, local.Port)
		}
		message := make([]byte, 40_000)
		for i := range message {
			message[i] = byte(i)
		}
		go func() { _, _ = conn.Write(message) }()
		got := make([]byte, len(message))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("%s: read: %v", remote, err)
		}
		for i := range got {
			if got[i] != message[i] {
				t.Fatalf("%s: byte %d differs", remote, i)
			}
		}
		_ = conn.Close()
		if pr.toDev.Load() != 0 {
			t.Errorf("%s: %d of the peer's packets reached the device", remote, pr.toDev.Load())
		}
		if c := pr.client.Counters(); c.Sent == 0 || c.Diverted == 0 {
			t.Errorf("%s: counters %+v", remote, c)
		}
	}
}

func TestClientUDPRoundTrip(t *testing.T) {
	pr := newPair(t, ClientOptions{})
	at := netip.AddrPortFrom(testRemote4, 53)
	server, err := gonet.DialUDP(pr.peer.stack, &tcpip.FullAddress{NIC: pr.peer.nic, Addr: tcpip.AddrFromSlice(at.Addr().AsSlice()), Port: 53}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = server.WriteTo(buf[:n], from)
		}
	}()
	conn, err := pr.client.DialUDP(at)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "query" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
}

// TestClientOwnsExactTuple: only packets from the exact remote of a reserved port, to the stack's own address, are
// the stack's; a device flow sharing the address, port or remote is not taken.
func TestClientOwnsExactTuple(t *testing.T) {
	pr := newPair(t, ClientOptions{})
	at := netip.AddrPortFrom(testRemote4, 443)
	echoTCP(t, pr.peer, at)
	conn, err := pr.client.DialTCP(context.Background(), at)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
	base := func() []byte { return testIPv4TCP(testRemote4, testLocal4, 443, port) }
	if !pr.client.Owns(base()) {
		t.Fatal("the connection's own reply is not owned")
	}
	cases := map[string][]byte{
		"other remote address": testIPv4TCP(netip.MustParseAddr("192.0.2.54"), testLocal4, 443, port),
		"other remote port":    testIPv4TCP(testRemote4, testLocal4, 444, port),
		"other local address":  testIPv4TCP(testRemote4, netip.MustParseAddr("10.7.0.3"), 443, port),
		"other local port":     testIPv4TCP(testRemote4, testLocal4, 443, port+1),
		"outside the range":    testIPv4TCP(testRemote4, testLocal4, 443, 50000),
		"UDP on the TCP port":  setProto(base(), 17),
		"short":                base()[:22],
		"fragment":             setFragment(base()),
	}
	for name, packet := range cases {
		if pr.client.Owns(packet) {
			t.Errorf("%s: owned", name)
		}
	}
}

func testIPv4TCP(src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	p := make([]byte, 40)
	p[0] = 0x45
	p[2], p[3] = 0, 40
	p[8] = 64
	p[9] = 6
	copy(p[12:16], src.AsSlice())
	copy(p[16:20], dst.AsSlice())
	p[20], p[21] = byte(srcPort>>8), byte(srcPort)
	p[22], p[23] = byte(dstPort>>8), byte(dstPort)
	p[32] = 5 << 4
	return p
}

func setProto(p []byte, proto byte) []byte { p[9] = proto; return p }
func setFragment(p []byte) []byte          { p[7] = 8; return p }

// TestClientSkipsDevicePorts: a port a device flow uses is never taken.
func TestClientSkipsDevicePorts(t *testing.T) {
	var asked atomic.Int64
	pr := newPair(t, ClientOptions{InUse: func(proto uint8, port uint16) bool {
		asked.Add(1)
		return port%2 == 0
	}})
	at := netip.AddrPortFrom(testRemote4, 443)
	echoTCP(t, pr.peer, at)
	for range 6 {
		conn, err := pr.client.DialTCP(context.Background(), at)
		if err != nil {
			t.Fatal(err)
		}
		if port := conn.LocalAddr().(*net.TCPAddr).Port; port%2 == 0 {
			t.Errorf("took port %d, which a device flow uses", port)
		}
		defer conn.Close()
	}
	if asked.Load() == 0 {
		t.Error("InUse was never asked")
	}
}

// TestClientIdleSilent: with no connection the stack sends nothing (no NDP, DAD, MLD or IGMP).
func TestClientIdleSilent(t *testing.T) {
	pr := newPair(t, ClientOptions{})
	time.Sleep(1500 * time.Millisecond)
	if n := pr.toPeer.Load(); n != 0 {
		t.Fatalf("idle stack sent %d packets", n)
	}
}

func TestClientOwnsDoesNotAllocate(t *testing.T) {
	pr := newPair(t, ClientOptions{})
	packet := testIPv4TCP(testRemote4, testLocal4, 443, 20001)
	other := testIPv4TCP(testRemote4, testLocal4, 443, 50000)
	if n := testing.AllocsPerRun(1000, func() {
		_ = pr.client.Deliver(packet)
		_ = pr.client.Deliver(other)
	}); n != 0 {
		t.Fatalf("Deliver of foreign packets allocates %v times", n)
	}
}

func TestClientClose(t *testing.T) {
	pr := newPair(t, ClientOptions{})
	at := netip.AddrPortFrom(testRemote4, 443)
	echoTCP(t, pr.peer, at)
	conn, err := pr.client.DialTCP(context.Background(), at)
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
	_ = pr.client.Close()
	// Late segments of a connection the closed stack had stay the stack's: dropped, never the device's.
	if !pr.client.Deliver(testIPv4TCP(testRemote4, testLocal4, 443, port)) {
		t.Error("a late segment after Close went to the device")
	}
	if _, err := pr.client.DialTCP(context.Background(), at); err == nil {
		t.Error("dial after Close succeeded")
	}
	_ = pr.client.Close()
}

func TestNewClientRefuses(t *testing.T) {
	out := func([][]byte) error { return nil }
	for name, opts := range map[string]ClientOptions{
		"no output":  {Local4: testLocal4},
		"no address": {Output: out},
		"mapped v6":  {Local6: netip.MustParseAddr("::ffff:10.0.0.1"), Output: out},
		"small MTU":  {Local4: testLocal4, Output: out, MTU: 576},
	} {
		if c, err := NewClient(opts); err == nil {
			_ = c.Close()
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := NewClient(ClientOptions{Local4: testLocal4, Output: out})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.DialUDP(netip.AddrPortFrom(testRemote6, 53)); err == nil {
		t.Error("IPv6 dial without an IPv6 address succeeded")
	}
}
