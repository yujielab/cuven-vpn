package cuventransport

import (
	"context"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// Every shaped size is a target (or max), never below the natural size, and
// a nondecreasing function of the natural size alone: the wire size is a
// coarsening of the unshaped one, so H(payload | wire) ≥ H(payload |
// unshaped wire) for any payload (data processing), per direction.
func TestWirePolicyIsACoarsening(t *testing.T) {
	p := NewWirePolicy()
	for _, max := range []int{1200, 1252, 1452, 1472} {
		prev := 0
		for size := 1; size <= max; size++ {
			got := p.PacketSize(size, max, false)
			if got < size || got > max {
				t.Fatalf("max %d: size %d → %d", max, size, got)
			}
			if got != max && !slices.Contains(wireTargets, got) {
				t.Fatalf("max %d: size %d → %d, not a target", max, size, got)
			}
			if got < prev {
				t.Fatalf("max %d: not monotone at %d", max, size)
			}
			prev = got
		}
	}
	if got := p.PacketSize(45, 1452, true); got != 45 {
		t.Fatalf("ACK-only padded to %d", got)
	}
	// One bucketed envelope per packet lands exactly on a target.
	for _, b := range wireBuckets {
		if got := p.PacketSize(b+WireOverhead, 1500, false); got != b+WireOverhead {
			t.Fatalf("bucket %d: %d", b, got)
		}
	}
}

// TestWirePolicyOverhead reports the policy's overhead on a mixed workload of
// already bucketed envelopes, one or two per packet (DESIGN14 P5a's budget:
// overhead per MB no worse than today's 3.96 % mean at equal leak).
func TestWirePolicyOverhead(t *testing.T) {
	p := NewWirePolicy()
	rng := rand.New(rand.NewPCG(1, 1))
	var natural, wire int
	// The real framing of a one-envelope packet (TestWirePolicyEnvelopeOverhead):
	// 2-byte packet number, no length on the last frame.
	const typical = WireOverhead - 4
	for range 100000 {
		size := typical + wireBuckets[rng.IntN(len(wireBuckets))]
		if rng.IntN(4) == 0 { // a second, small envelope coalesced
			size += wireBuckets[rng.IntN(3)] + 4
		}
		size = min(size, 1452)
		natural += size
		wire += p.PacketSize(size, 1452, false)
	}
	overhead := float64(wire-natural) / float64(natural)
	t.Logf("wire shaping overhead on bucketed envelopes, 1/4 coalesced: %.2f %%", 100*overhead)
	// Small envelopes alone (TCP ACKs upstream of a download) pay more.
	var smallNatural, smallWire int
	for _, b := range wireBuckets[:3] {
		smallNatural += typical + b
		smallWire += p.PacketSize(typical+b, 1452, false)
	}
	t.Logf("on the three smallest buckets alone: %.2f %%", 100*float64(smallWire-smallNatural)/float64(smallNatural))
	if overhead > 0.15 {
		t.Fatalf("overhead %.2f %%", 100*overhead)
	}
}

// TestWirePolicyEnvelopeOverhead (review of 6785864): measures, on a real
// connection without a policy, what a packet carrying one envelope framed as
// the HTTP/3 carrier frames it adds (the quarter stream ID and context ID are
// in the DATAGRAM payload): typically 26 bytes (a 2-byte packet number, no
// length on the last frame), never more than WireOverhead. So a one-envelope
// packet gets at most 4 bytes of padding and never overshoots its target.
func TestWirePolicyEnvelopeOverhead(t *testing.T) {
	cert := newTestCertificate(t)
	server := cert.server.Clone()
	server.NextProtos = []string{"wire"}
	ln, err := quic.ListenAddr("127.0.0.1:0", server, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			if _, err := c.ReceiveDatagram(context.Background()); err != nil {
				return
			}
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordConn{PacketConn: udp}
	tr := &quic.Transport{Conn: rec}
	defer udp.Close()
	defer tr.Close()
	conn, err := tr.Dial(t.Context(), ln.Addr(), cert.client("wire"), &quic.Config{EnableDatagrams: true, DisablePathMTUDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	time.Sleep(50 * time.Millisecond) // the handshake's own packets are done
	rec.mu.Lock()
	rec.sizes = nil
	rec.mu.Unlock()
	var payloads []int
	for _, b := range wireBuckets {
		if b < 64 || b+WireOverhead > 1200 {
			continue
		}
		payloads = append(payloads, 2+b) // quarter stream ID and context ID, then the envelope
		_ = conn.SendDatagram(make([]byte, 2+b))
		time.Sleep(3 * time.Millisecond) // one envelope per packet
	}
	time.Sleep(20 * time.Millisecond)
	rec.mu.Lock()
	var sizes []int
	for _, n := range rec.sizes {
		if n > 64 { // not an ACK-only packet
			sizes = append(sizes, n)
		}
	}
	rec.mu.Unlock()
	if len(sizes) != len(payloads) {
		t.Fatalf("%d datagram packets for %d datagrams: %v", len(sizes), len(payloads), sizes)
	}
	var overheads []int
	for i, n := range sizes {
		overheads = append(overheads, n-payloads[i]+2) // what the packet adds to the envelope
	}
	slices.Sort(overheads)
	median := overheads[len(overheads)/2]
	t.Logf("per-packet overhead around one envelope: median %d bytes, range %d–%d; WireOverhead %d", median, overheads[0], overheads[len(overheads)-1], WireOverhead)
	if median > WireOverhead || median < WireOverhead-4 {
		t.Fatalf("median overhead %d bytes: WireOverhead %d does not match the framing", median, WireOverhead)
	}
}

// recordConn records the sizes of the short-header datagrams a client writes.
type recordConn struct {
	net.PacketConn
	mu    sync.Mutex
	sizes []int
}

func (c *recordConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if b[0]&0x80 == 0 {
		c.mu.Lock()
		c.sizes = append(c.sizes, len(b))
		c.mu.Unlock()
	}
	return c.PacketConn.WriteTo(b, addr)
}

// TestWirePolicyOnTheWire sends datagrams of random sizes, in bursts that
// quic-go coalesces, through a client with a WirePolicy: every 1-RTT datagram
// on the wire is a target, the path maximum, or an ACK-only packet.
func TestWirePolicyOnTheWire(t *testing.T) {
	cert := newTestCertificate(t)
	server := cert.server.Clone()
	server.NextProtos = []string{"wire"}
	ln, err := quic.ListenAddr("127.0.0.1:0", server, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			if _, err := c.ReceiveDatagram(context.Background()); err != nil {
				return
			}
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordConn{PacketConn: udp}
	tr := &quic.Transport{Conn: rec}
	defer udp.Close()
	defer tr.Close()
	policy := NewWirePolicy()
	conn, err := tr.Dial(t.Context(), ln.Addr(), cert.client("wire"),
		&quic.Config{EnableDatagrams: true, PacketSizePolicy: policy})
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(2, 2))
	for range 200 {
		for range 1 + rng.IntN(4) {
			_ = conn.SendDatagram(make([]byte, 20+rng.IntN(1100)))
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	conn.CloseWithError(0, "")
	rec.mu.Lock()
	defer rec.mu.Unlock()
	maxSeen, other := 0, 0
	for _, n := range rec.sizes {
		maxSeen = max(maxSeen, n)
	}
	for _, n := range rec.sizes {
		if !slices.Contains(wireTargets, n) && n != maxSeen && n > 80 {
			other++
		}
	}
	if padded, packets := policy.Overhead(); packets == 0 || other != 0 {
		t.Fatalf("%d of %d datagrams off the targets (%d shaped, %d bytes added): %v", other, len(rec.sizes), packets, padded, rec.sizes)
	}
}
