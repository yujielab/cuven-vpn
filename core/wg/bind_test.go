package wg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func socketError(errno syscall.Errno) error {
	return &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", errno)}
}

func TestReadSkipsTransientErrors(t *testing.T) {
	transient := []syscall.Errno{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.ENETDOWN}
	var calls int
	read := func(buffer []byte) (int, error) {
		calls++
		if calls <= len(transient) {
			return 0, socketError(transient[calls-1])
		}
		return copy(buffer, "data"), nil
	}
	buffer := make([]byte, 16)
	start := time.Now()
	n, err := readSkippingTransient(read, buffer, make(chan struct{}))
	elapsed := time.Since(start)
	if err != nil || string(buffer[:n]) != "data" {
		t.Fatalf("read returned %q, %v", buffer[:n], err)
	}
	// The first retry is immediate and each further one waits.
	if want := time.Duration(len(transient)-1) * transientBackoff; elapsed < want {
		t.Fatalf("%d consecutive transient errors took only %v, want at least %v", len(transient), elapsed, want)
	}

	for _, fatal := range []error{net.ErrClosed, socketError(syscall.EBADF), errors.New("other")} {
		_, err := readSkippingTransient(func([]byte) (int, error) { return 0, fatal }, buffer, make(chan struct{}))
		if !errors.Is(err, fatal) {
			t.Fatalf("read returned %v, want %v", err, fatal)
		}
	}
}

func TestReadTransientBackoffStopsOnClose(t *testing.T) {
	var calls atomic.Int32
	read := func([]byte) (int, error) {
		calls.Add(1)
		return 0, socketError(syscall.EHOSTUNREACH)
	}
	done := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, err := readSkippingTransient(read, make([]byte, 16), done)
		result <- err
	}()
	time.Sleep(350 * time.Millisecond)
	// About four reads, not a busy loop.
	if n := calls.Load(); n < 2 || n > 6 {
		t.Fatalf("%d reads in 350 ms of persistent errors", n)
	}
	close(done)
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read returned %v after close", err)
		}
	case <-time.After(time.Second):
		t.Fatal("backoff did not stop when the carrier closed")
	}
}

// An ICMP port unreachable from a stopped relay must not end the WireGuard
// receive loop, so the tunnel recovers once the relay is back.
func TestUDPCarrierSurvivesICMPErrors(t *testing.T) {
	port := freeUDPPort(t)
	target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	requireICMPErrors(t, target)
	carrier, err := dialUDPRelay(target, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	if err := carrier.writePacket([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		packet, err := carrier.readPacket(make([]byte, 64))
		if err == nil && string(packet) != "reply" {
			err = errors.New("unexpected packet " + string(packet))
		}
		result <- err
	}()
	time.Sleep(100 * time.Millisecond) // Let the read consume the ICMP error.
	select {
	case err := <-result:
		t.Fatalf("read ended after an ICMP error: %v", err)
	default:
	}
	relay, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(target))
	if err != nil {
		t.Skipf("relay port was reused: %v", err)
	}
	defer relay.Close()
	local := netip.AddrPortFrom(target.Addr(), carrier.localPort())
	if _, err := relay.WriteToUDPAddrPort([]byte("reply"), local); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no packet after the ICMP error")
	}
}

// requireICMPErrors skips the test unless the kernel reports ICMP port
// unreachable messages on connected UDP sockets.
func requireICMPErrors(t *testing.T, target netip.AddrPort) {
	t.Helper()
	socket, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if _, err := socket.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	_ = socket.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := socket.Read(make([]byte, 16)); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Skipf("connected UDP socket did not report ICMP port unreachable: %v", err)
	}
}

func TestTunnelSurvivesRelayRestart(t *testing.T) {
	env := newTestEnv(t, false, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	health := defaultHealth
	health.minInterval, health.maxInterval = time.Minute, time.Minute
	client, err := open(ctx, env.cfg, 1280, health)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)

	env.stopRelay()
	for range 4 {
		// Each packet to the closed port draws an ICMP port unreachable.
		_ = client.WritePacket(makeTestPacket("192.0.2.2", "198.51.100.8", 200))
		time.Sleep(50 * time.Millisecond)
	}
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(env.relayAddr))
	if err != nil {
		t.Skipf("relay port was reused: %v", err)
	}
	env.startRelay(t, listener)
	eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)
	select {
	case <-client.Done():
		t.Fatal("tunnel closed")
	default:
	}
}

// maxPolicy pads every envelope to the largest allowed size and records its
// calls.
type maxPolicy struct {
	mu    sync.Mutex
	calls []policyCall
}

type policyCall struct {
	direction        cuventransport.Direction
	kind             cuventransport.Kind
	minWire, maxWire int
}

func (p *maxPolicy) TargetSize(direction cuventransport.Direction, kind cuventransport.Kind, minWire, maxWire int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, policyCall{direction, kind, minWire, maxWire})
	return maxWire
}

func (p *maxPolicy) snapshot() []policyCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]policyCall(nil), p.calls...)
}

func TestCustomSizePolicyRaw(t *testing.T) {
	env := newTestEnv(t, false, 0)
	sniffer := startSniffer(t, env.relayAddr)
	policy := &maxPolicy{}
	cfg := env.cfg
	cfg.Endpoint = sniffer.addr().String()
	cfg.SizePolicy = policy
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, size := range []int{40, 300, 1280} {
		assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", size)
	}

	sizes := sniffer.sizes()
	if len(sizes) < 5 {
		t.Fatalf("observed only %d client datagrams", len(sizes))
	}
	for _, size := range sizes {
		if size != cuventransport.MaxDatagramSize {
			t.Fatalf("client sent a %d-byte datagram; the policy asked for %d", size, cuventransport.MaxDatagramSize)
		}
	}
	kinds := map[cuventransport.Kind]bool{}
	for _, call := range policy.snapshot() {
		if call.direction != cuventransport.ClientToServer || call.maxWire != cuventransport.MaxDatagramSize || call.minWire > call.maxWire {
			t.Fatalf("unexpected policy call %+v", call)
		}
		kinds[call.kind] = true
	}
	if !kinds[cuventransport.Probe] || !kinds[cuventransport.Data] {
		t.Fatalf("policy was not used for probes and data: %v", kinds)
	}
}

// The default policy pads to buckets, so the wire sizes of a default client
// must not all be one length.
func TestDefaultSizePolicyRaw(t *testing.T) {
	env := newTestEnv(t, false, 0)
	sniffer := startSniffer(t, env.relayAddr)
	cfg := env.cfg
	cfg.Endpoint = sniffer.addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 40)
	buckets := map[int]bool{96: true, 128: true, 192: true, 256: true, 384: true, 512: true, 768: true, 1024: true, 1232: true, 1360: true, 1452: true}
	distinct := map[int]bool{}
	for _, size := range sniffer.sizes() {
		if !buckets[size] {
			t.Fatalf("client sent a %d-byte datagram outside the default buckets", size)
		}
		distinct[size] = true
	}
	if len(distinct) < 2 {
		t.Fatalf("default policy produced only sizes %v", distinct)
	}
}

// udpSniffer forwards one client's datagrams to a relay and records the
// length of each datagram the client sends. Setting blackhole drops every
// datagram in both directions, like a path that died silently.
type udpSniffer struct {
	front     *net.UDPConn
	blackhole atomic.Bool
	mu        sync.Mutex
	seen      []int
}

func startSniffer(t *testing.T, target netip.AddrPort) *udpSniffer {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		t.Fatal(err)
	}
	s := &udpSniffer{front: front}
	var client atomic.Pointer[netip.AddrPort]
	var workers sync.WaitGroup
	workers.Go(func() {
		buffer := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			s.mu.Lock()
			s.seen = append(s.seen, n)
			s.mu.Unlock()
			client.Store(&from)
			if !s.blackhole.Load() {
				_, _ = back.Write(buffer[:n])
			}
		}
	})
	workers.Go(func() {
		buffer := make([]byte, 2048)
		for {
			n, err := back.Read(buffer)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if to := client.Load(); err == nil && to != nil && !s.blackhole.Load() {
				_, _ = front.WriteToUDPAddrPort(buffer[:n], *to)
			}
		}
	})
	t.Cleanup(func() {
		front.Close()
		back.Close()
		workers.Wait()
	})
	return s
}

func (s *udpSniffer) addr() netip.AddrPort {
	return s.front.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (s *udpSniffer) sizes() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.seen...)
}

// fakeDatagramStream accepts datagrams up to a fixed QUIC payload size.
type fakeDatagramStream struct {
	maxPayload int
	prefix     int
	datagrams  [][]byte
	capsules   int
}

func (s *fakeDatagramStream) SendDatagram(data []byte) error {
	if len(data)+s.prefix-1 > s.maxPayload {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(s.maxPayload)}
	}
	s.datagrams = append(s.datagrams, append([]byte(nil), data...))
	return nil
}

func (s *fakeDatagramStream) TryWriteAll([]byte) error {
	s.capsules++
	return nil
}

func TestDatagramLimiter(t *testing.T) {
	for _, test := range []struct {
		id     quic.StreamID
		prefix int
	}{{0, 2}, {4 * 63, 2}, {4 * 64, 3}, {4 * 16383, 3}, {4 * 16384, 5}} {
		if got := newDatagramLimiter(&fakeDatagramStream{}, test.id).prefix; got != test.prefix {
			t.Fatalf("stream %d: prefix %d, want %d", test.id, got, test.prefix)
		}
	}

	const maxPayload = 1200
	stream := &fakeDatagramStream{maxPayload: maxPayload, prefix: 1}
	limiter := newDatagramLimiter(stream, 0)
	now := time.Now()
	if got := limiter.maxEnvelope(now); got != cuventransport.MaxDatagramSize {
		t.Fatalf("initial limit %d", got)
	}
	codec, err := cuventransport.NewCodecVersion(make32(1), cuventransport.Version3)
	if err != nil {
		t.Fatal(err)
	}
	codec = codec.WithSizePolicy(&maxPolicy{})
	payload := make([]byte, 600)
	send := func() {
		t.Helper()
		envelope, err := codec.SealLimit(cuventransport.ClientToServer, cuventransport.Data, payload, limiter.maxEnvelope(time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		if err := cuventransport.SendConnectUDP(limiter, envelope); err != nil {
			t.Fatal(err)
		}
	}
	send()
	if stream.capsules != 1 || len(stream.datagrams) != 0 {
		t.Fatalf("first full-size envelope: %d capsules, %d datagrams", stream.capsules, len(stream.datagrams))
	}
	want := maxPayload - limiter.prefix
	if got := limiter.maxEnvelope(time.Now()); got != want {
		t.Fatalf("learned limit %d, want %d", got, want)
	}
	for range 10 {
		send()
	}
	if stream.capsules != 1 || len(stream.datagrams) != 10 {
		t.Fatalf("after learning: %d capsules, %d datagrams", stream.capsules, len(stream.datagrams))
	}
	for _, datagram := range stream.datagrams {
		if len(datagram)-1 != want {
			t.Fatalf("padded envelope of %d bytes, want %d", len(datagram)-1, want)
		}
	}
	if got := limiter.maxEnvelope(time.Now().Add(datagramLimitLifetime)); got != cuventransport.MaxDatagramSize {
		t.Fatalf("learned limit did not expire: %d", got)
	}
}

// Envelopes that cannot fit a datagram at the learned limit go to the capsule
// fallback, and are padded as usual there instead of sent at their exact size.
func TestOversizedEnvelopeKeepsPadding(t *testing.T) {
	policy := &maxPolicy{}
	codec, err := cuventransport.NewCodecVersion(make32(2), cuventransport.Version3)
	if err != nil {
		t.Fatal(err)
	}
	carrier := &fixedLimitCarrier{limit: 1000}
	bind := &relayBind{socket: &relaySession{relayCarrier: carrier, codec: codec.WithSizePolicy(policy)}}
	if err := bind.send(cuventransport.Data, make([]byte, 1000-envelopeOverhead+1)); err != nil {
		t.Fatal(err)
	}
	if err := bind.send(cuventransport.Data, make([]byte, 1000-envelopeOverhead)); err != nil {
		t.Fatal(err)
	}
	if len(carrier.sent) != 2 || carrier.sent[0] != cuventransport.MaxDatagramSize || carrier.sent[1] != 1000 {
		t.Fatalf("sent envelopes of %v bytes", carrier.sent)
	}
}

type fixedLimitCarrier struct {
	limit int
	sent  []int
}

func (c *fixedLimitCarrier) readPacket([]byte) ([]byte, error) { return nil, net.ErrClosed }
func (c *fixedLimitCarrier) writePacket(packet []byte) error {
	c.sent = append(c.sent, len(packet))
	return nil
}
func (c *fixedLimitCarrier) maxEnvelope() int        { return c.limit }
func (c *fixedLimitCarrier) localPort() uint16       { return 0 }
func (c *fixedLimitCarrier) done() <-chan struct{}   { return nil }
func (c *fixedLimitCarrier) packetsReceived() uint64 { return 0 }
func (c *fixedLimitCarrier) Close() error            { return nil }

func make32(seed byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}
