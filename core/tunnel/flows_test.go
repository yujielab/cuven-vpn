package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// fakeRelay records every relay the tunnel opens. UDP sessions echo payloads
// and TCP flows go to a local echo server.
type fakeRelay struct {
	t    *testing.T
	echo string // TCP echo server address

	mu       sync.Mutex
	sessions []*recordingSession
	tcpDials []string
	remotes  []*trackedConn
}

func newFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var served sync.WaitGroup
	t.Cleanup(func() {
		_ = listener.Close()
		served.Wait()
	})
	served.Go(func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			served.Go(func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			})
		}
	})
	return &fakeRelay{t: t, echo: listener.Addr().String()}
}

func (r *fakeRelay) transport() relayTransport {
	return relayTransport{
		openTCP: func(ctx context.Context, address string) (net.Conn, error) {
			connection, err := (&net.Dialer{}).DialContext(ctx, "tcp4", r.echo)
			if err != nil {
				return nil, err
			}
			tracked := &trackedConn{Conn: connection, closed: make(chan struct{})}
			r.mu.Lock()
			r.tcpDials = append(r.tcpDials, address)
			r.remotes = append(r.remotes, tracked)
			r.mu.Unlock()
			return tracked, nil
		},
		openUDP: func() (udpSession, error) {
			session := &recordingSession{queue: make(chan echoDatagram, 8), closed: make(chan struct{})}
			r.mu.Lock()
			r.sessions = append(r.sessions, session)
			r.mu.Unlock()
			return session, nil
		},
	}
}

func (r *fakeRelay) udpCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

func (r *fakeRelay) tcpCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.tcpDials)
}

// session returns the UDP session whose first payload was label.
func (r *fakeRelay) session(label string) *recordingSession {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, session := range r.sessions {
		if session.label() == label {
			return session
		}
	}
	r.t.Fatalf("no UDP session carried %q", label)
	return nil
}

func (r *fakeRelay) remote(index int) *trackedConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.remotes[index]
}

type recordingSession struct {
	queue     chan echoDatagram
	closed    chan struct{}
	closeOnce sync.Once

	mu    sync.Mutex
	first string
}

func (s *recordingSession) label() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.first
}

func (s *recordingSession) Send(payload []byte, address string) error {
	s.mu.Lock()
	if s.first == "" {
		s.first = string(payload)
	}
	s.mu.Unlock()
	select {
	case s.queue <- echoDatagram{address, bytes.Clone(payload)}:
	default:
	}
	return nil
}

func (s *recordingSession) Receive(ctx context.Context) ([]byte, string, error) {
	select {
	case packet := <-s.queue:
		return packet.payload, packet.address, nil
	case <-s.closed:
		return nil, "", net.ErrClosed
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

func (s *recordingSession) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func (s *recordingSession) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

type trackedConn struct {
	net.Conn
	closeOnce sync.Once
	closed    chan struct{}
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *trackedConn) CloseWrite() error { return c.Conn.(*net.TCPConn).CloseWrite() }

func (c *trackedConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// poolState reports the flows holding slots in pool and how many of them were
// evicted and are still being torn down.
func (t *Tunnel) poolState(pool *flowPool) (flows, evicted int) {
	t.flowMu.Lock()
	defer t.flowMu.Unlock()
	for f := range pool.flows {
		if f.evicted {
			evicted++
		}
	}
	return len(pool.flows), evicted
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func testLimits() flowLimits {
	limits := defaultFlowLimits
	limits.tcp, limits.udp, limits.dns = 2, 2, 1
	return limits
}

type packetPeer struct {
	t     *testing.T
	app   *stack.Stack
	nic   tcpip.NICID
	proto tcpip.NetworkProtocolNumber
}

func startPeer(t *testing.T, pipe *Tunnel) packetPeer {
	t.Helper()
	app, nic := connectPacketPeer(t, t.Context(), pipe, ipv4.ProtocolNumber, header.IPv4EmptySubnet, netip.MustParseAddr("198.18.0.1"))
	return packetPeer{t: t, app: app, nic: nic, proto: ipv4.ProtocolNumber}
}

func startPeer6(t *testing.T, pipe *Tunnel) packetPeer {
	t.Helper()
	app, nic := connectPacketPeer(t, t.Context(), pipe, ipv6.ProtocolNumber, header.IPv6EmptySubnet, netip.MustParseAddr("fd00:1::1"))
	return packetPeer{t: t, app: app, nic: nic, proto: ipv6.ProtocolNumber}
}

func (p packetPeer) address(target netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: p.nic, Addr: tcpip.AddrFromSlice(target.Addr().AsSlice()), Port: target.Port()}
}

func (p packetPeer) udp(target string) *gonet.UDPConn {
	p.t.Helper()
	address := p.address(netip.MustParseAddrPort(target))
	socket, err := gonet.DialUDP(p.app, nil, &address, p.proto)
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { _ = socket.Close() })
	return socket
}

func (p packetPeer) tcp(target string, timeout time.Duration) (*gonet.TCPConn, error) {
	ctx, cancel := context.WithTimeout(p.t.Context(), timeout)
	defer cancel()
	connection, err := gonet.DialTCPWithBind(ctx, p.app, tcpip.FullAddress{}, p.address(netip.MustParseAddrPort(target)), p.proto)
	if err == nil {
		p.t.Cleanup(func() { _ = connection.Close() })
	}
	return connection, err
}

func roundTrip(t *testing.T, connection net.Conn, payload string) {
	t.Helper()
	_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := connection.Write([]byte(payload)); err != nil {
		t.Fatalf("write %q: %v", payload, err)
	}
	got := make([]byte, len(payload)+1)
	n, err := io.ReadAtLeast(connection, got, len(payload))
	if err != nil || string(got[:n]) != payload {
		t.Fatalf("echo of %q = %q: %v", payload, got[:n], err)
	}
}

func TestAlwaysBlockedWithoutBlockLAN(t *testing.T) {
	relay := newFakeRelay(t)
	pipe, err := open(t.Context(), relay.transport(), Options{BlockLAN: false})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })

	// Each peer reads every packet the tunnel emits, so run them one at a time.
	t.Run("IPv4", func(t *testing.T) {
		peer := startPeer(t, pipe)
		for _, target := range []string{"169.254.169.254:80", "0.0.0.7:80"} {
			start := time.Now()
			if connection, err := peer.tcp(target, 2*time.Second); err == nil {
				_ = connection.Close()
				t.Fatalf("TCP to %s was admitted", target)
			}
			if time.Since(start) > time.Second {
				t.Fatalf("TCP to %s was not reset promptly", target)
			}
		}
		for _, target := range []string{"169.254.169.254:53", "224.0.0.251:5353"} {
			if _, err := peer.udp(target).Write([]byte("blocked")); err != nil {
				t.Fatal(err)
			}
		}
		// The peer stack refuses to broadcast, so inject the datagram directly.
		if err := pipe.WritePacket(rawUDPv4(netip.MustParseAddrPort("198.18.0.1:68"),
			netip.MustParseAddrPort("255.255.255.255:67"), []byte("blocked"))); err != nil {
			t.Fatal(err)
		}
		// A private destination is still relayed while BlockLAN is off.
		connection, err := peer.tcp("10.0.0.1:80", 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, connection, "private")
		roundTrip(t, peer.udp("10.0.0.1:443"), "private-udp")
		if got := relay.tcpCount(); got != 1 {
			t.Fatalf("opened %d TCP relays, want only the private one", got)
		}
		if got := relay.udpCount(); got != 1 {
			t.Fatalf("opened %d UDP relays, want only the private one", got)
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		peer := startPeer6(t, pipe)
		for _, target := range []string{"[fe80::1]:80", "[::ffff:169.254.169.254]:80", "[64:ff9b::a9fe:a9fe]:80"} {
			if connection, err := peer.tcp(target, 2*time.Second); err == nil {
				_ = connection.Close()
				t.Fatalf("TCP to %s was admitted", target)
			}
		}
		if _, err := peer.udp("[ff02::fb]:5353").Write([]byte("blocked")); err != nil {
			t.Fatal(err)
		}
		roundTrip(t, peer.udp("[2001:db8::1]:443"), "public-udp6")
		connection, err := peer.tcp("[fd00::1]:80", 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, connection, "private6")
		if got := relay.tcpCount(); got != 2 {
			t.Fatalf("opened %d TCP relays, want 2", got)
		}
		if got := relay.udpCount(); got != 2 {
			t.Fatalf("opened %d UDP relays, want 2", got)
		}
	})
}

func rawUDPv4(source, target netip.AddrPort, payload []byte) []byte {
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4(source.Addr().As4()), DstAddr: tcpip.AddrFrom4(target.Addr().As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	transport := header.UDP(packet[header.IPv4MinimumSize:])
	transport.Encode(&header.UDPFields{
		SrcPort: source.Port(), DstPort: target.Port(), Length: uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(transport.Payload(), payload)
	sum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), transport.Length())
	transport.SetChecksum(^transport.CalculateChecksum(checksum.Checksum(payload, sum)))
	return packet
}

func TestUDPEvictsLeastRecentlyActiveFlow(t *testing.T) {
	relay := newFakeRelay(t)
	pipe, err := openWithLimits(t.Context(), relay.transport(), Options{}, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })
	peer := startPeer(t, pipe)

	first, second := peer.udp("192.0.2.1:443"), peer.udp("192.0.2.2:443")
	roundTrip(t, first, "first")
	roundTrip(t, second, "second")
	// The first flow becomes the most recently active one.
	roundTrip(t, first, "first-again")

	third := peer.udp("192.0.2.3:443")
	roundTrip(t, third, "third")
	waitFor(t, "the least recently active flow to be evicted", relay.session("second").isClosed)
	if relay.session("first").isClosed() {
		t.Fatal("the most recently active flow was evicted")
	}
	roundTrip(t, first, "first-still-works")
	waitFor(t, "the evicted flow to release its slot", func() bool {
		flows, evicted := pipe.poolState(&pipe.udpFlows)
		return flows == 2 && evicted == 0
	})

	// The evicted 4-tuple starts a new relay session and evicts the
	// third flow, which is now the least recently active.
	roundTrip(t, second, "second-returns")
	waitFor(t, "the third flow to be evicted", relay.session("third").isClosed)
	if relay.session("first").isClosed() || relay.session("second-returns").isClosed() {
		t.Fatal("an active flow was evicted")
	}
	if got := relay.udpCount(); got != 4 {
		t.Fatalf("opened %d UDP sessions, want 4", got)
	}
}

func TestDNSFlowsUseSeparatePool(t *testing.T) {
	relay := newFakeRelay(t)
	pipe, err := openWithLimits(t.Context(), relay.transport(), Options{}, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })
	peer := startPeer(t, pipe)

	roundTrip(t, peer.udp("192.0.2.1:443"), "quic-1")
	roundTrip(t, peer.udp("192.0.2.2:443"), "quic-2")
	// The full general pool does not keep DNS out, and DNS does not
	// evict other UDP flows.
	roundTrip(t, peer.udp("192.0.2.53:53"), "dns-1")
	if relay.session("quic-1").isClosed() || relay.session("quic-2").isClosed() {
		t.Fatal("a DNS flow evicted a general UDP flow")
	}
	// A second DNS flow evicts the first one, not a general flow.
	roundTrip(t, peer.udp("192.0.2.53:53"), "dns-2")
	waitFor(t, "the older DNS flow to be evicted", relay.session("dns-1").isClosed)
	if relay.session("quic-1").isClosed() || relay.session("quic-2").isClosed() {
		t.Fatal("a DNS flow evicted a general UDP flow")
	}
	// A general flow evicts a general flow, not DNS.
	roundTrip(t, peer.udp("192.0.2.3:443"), "quic-3")
	waitFor(t, "a general flow to be evicted", relay.session("quic-1").isClosed)
	if relay.session("dns-2").isClosed() {
		t.Fatal("a general UDP flow evicted a DNS flow")
	}
	if flows, _ := pipe.poolState(&pipe.dnsFlows); flows != 1 {
		t.Fatalf("DNS pool holds %d flows, want 1", flows)
	}
}

func TestDNSFlowIdleTimeout(t *testing.T) {
	relay := newFakeRelay(t)
	limits := testLimits()
	limits.dnsIdle = 150 * time.Millisecond
	limits.udpIdle = time.Hour
	pipe, err := openWithLimits(t.Context(), relay.transport(), Options{}, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })
	peer := startPeer(t, pipe)

	roundTrip(t, peer.udp("192.0.2.53:53"), "dns")
	roundTrip(t, peer.udp("192.0.2.1:443"), "quic")
	start := time.Now()
	waitFor(t, "the idle DNS flow to close", relay.session("dns").isClosed)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("DNS flow closed after %v", elapsed)
	}
	waitFor(t, "the DNS slot to be released", func() bool {
		flows, _ := pipe.poolState(&pipe.dnsFlows)
		return flows == 0
	})
	if relay.session("quic").isClosed() {
		t.Fatal("the general UDP flow used the DNS idle timeout")
	}
}

func TestTCPEvictsOnlyIdleFlowsAtLimit(t *testing.T) {
	relay := newFakeRelay(t)
	limits := testLimits()
	limits.tcpEvictIdle = time.Second
	pipe, err := openWithLimits(t.Context(), relay.transport(), Options{}, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })
	peer := startPeer(t, pipe)

	first, err := peer.tcp("192.0.2.1:443", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, first, "first")
	second, err := peer.tcp("192.0.2.2:443", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, second, "second")

	// Neither flow has been idle long enough, so a new flow is reset.
	if connection, err := peer.tcp("192.0.2.3:443", 3*time.Second); err == nil {
		_ = connection.Close()
		t.Fatal("a TCP flow over the limit was admitted while no flow was idle")
	}
	if got := relay.tcpCount(); got != 2 {
		t.Fatalf("opened %d TCP relays, want 2", got)
	}

	time.Sleep(limits.tcpEvictIdle + 200*time.Millisecond)
	roundTrip(t, second, "second-active")
	third, err := peer.tcp("192.0.2.3:443", 3*time.Second)
	if err != nil {
		t.Fatalf("a new TCP flow was rejected although an idle flow could be evicted: %v", err)
	}
	roundTrip(t, third, "third")
	roundTrip(t, second, "second-still-works")

	waitFor(t, "the idle flow's relay to close", relay.remote(0).isClosed)
	if relay.remote(1).isClosed() {
		t.Fatal("the active TCP flow was evicted")
	}
	_ = first.SetDeadline(time.Now().Add(3 * time.Second))
	var netErr net.Error
	if _, err := first.Read(make([]byte, 1)); err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
		t.Fatalf("the evicted flow was not reset: %v", err)
	}
	waitFor(t, "the evicted flow to release its slot", func() bool {
		flows, evicted := pipe.poolState(&pipe.tcpFlows)
		return flows == 2 && evicted == 0
	})
}

// Repeated eviction must not leave goroutines or slots behind, and closing
// the tunnel must stop every flow.
func TestFlowEvictionDoesNotLeakGoroutines(t *testing.T) {
	relay := newFakeRelay(t)
	limits := testLimits()
	limits.tcpEvictIdle = 0
	pipe, err := openWithLimits(t.Context(), relay.transport(), Options{}, limits)
	if err != nil {
		t.Fatal(err)
	}
	peer := startPeer(t, pipe)

	churn := func(round int) {
		for i := range 4 {
			socket := peer.udp("192.0.2.1:443")
			roundTrip(t, socket, fmt.Sprintf("udp-%d-%d", round, i))
			_ = socket.Close()
			dns := peer.udp("192.0.2.53:53")
			roundTrip(t, dns, fmt.Sprintf("dns-%d-%d", round, i))
			_ = dns.Close()
			connection, err := peer.tcp("192.0.2.1:443", 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			roundTrip(t, connection, "tcp")
		}
		waitFor(t, "evicted flows to finish", func() bool {
			_, udp := pipe.poolState(&pipe.udpFlows)
			_, dns := pipe.poolState(&pipe.dnsFlows)
			_, tcp := pipe.poolState(&pipe.tcpFlows)
			return udp+dns+tcp == 0
		})
	}
	churn(0)
	baseline := runtime.NumGoroutine()
	for round := 1; round <= 5; round++ {
		churn(round)
	}
	waitFor(t, "goroutines to settle after eviction", func() bool { return runtime.NumGoroutine() <= baseline })
	for _, pool := range []*flowPool{&pipe.udpFlows, &pipe.dnsFlows, &pipe.tcpFlows} {
		if flows, _ := pipe.poolState(pool); flows > pool.limit {
			t.Fatalf("pool holds %d flows over its limit of %d", flows, pool.limit)
		}
	}

	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
	for _, pool := range []*flowPool{&pipe.udpFlows, &pipe.dnsFlows, &pipe.tcpFlows} {
		if flows, _ := pipe.poolState(pool); flows != 0 {
			t.Fatalf("%d flows remain after Close", flows)
		}
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	for _, session := range relay.sessions {
		if !session.isClosed() {
			t.Fatal("a UDP session was left open after Close")
		}
	}
	for _, remote := range relay.remotes {
		if !remote.isClosed() {
			t.Fatal("a TCP relay was left open after Close")
		}
	}
}

func TestDefaultFlowLimitsKeepMemoryBounds(t *testing.T) {
	limits := defaultFlowLimits
	if limits.tcp != 96 || limits.udp+limits.dns != 64 {
		t.Fatalf("flow limits TCP %d, UDP %d + DNS %d; want the previous 96 TCP and 64 UDP", limits.tcp, limits.udp, limits.dns)
	}
	if limits.dns != 16 || limits.dnsIdle != 10*time.Second {
		t.Fatalf("DNS pool %d flows, %v idle; want 16 flows, 10s idle", limits.dns, limits.dnsIdle)
	}
	if limits.tcpEvictIdle < 30*time.Second {
		t.Fatalf("TCP flows may be evicted after %v idle, want at least 30s", limits.tcpEvictIdle)
	}
}
