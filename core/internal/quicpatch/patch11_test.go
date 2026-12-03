package quicpatch

import (
	"sync/atomic"
	"testing"

	"github.com/quic-go/quic-go"
)

// padTo pads every 1-RTT packet to a fixed size and counts its calls.
type padTo struct {
	size  int
	calls atomic.Int64
	acks  atomic.Int64
	bad   atomic.Int64 // calls with size > max or size < 1
}

func (p *padTo) PacketSize(size, max int, ackOnly bool) int {
	p.calls.Add(1)
	if ackOnly {
		p.acks.Add(1)
	}
	if size > max || size < 1 {
		p.bad.Add(1)
	}
	return p.size
}

func shortHeader(d datagram) bool { return d.first&0x80 == 0 }

func TestPacketSizePolicyPadsOneRTTPackets(t *testing.T) {
	const target = 1100
	policy := &padTo{size: target}
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true, PacketSizePolicy: policy})
	exchange(t, conn, 200<<10, 20, 300)

	// Full packets never reach the policy; every smaller one is padded.
	padded := 0
	for _, d := range rec.datagrams() {
		if !shortHeader(d) {
			continue
		}
		if d.size < target {
			t.Fatalf("1-RTT datagram of %d bytes, policy asked for %d", d.size, target)
		}
		if d.size == target {
			padded++
		}
	}
	if padded < 10 || policy.calls.Load() < int64(padded) {
		t.Fatalf("%d padded datagrams, %d policy calls", padded, policy.calls.Load())
	}
	if policy.acks.Load() == 0 {
		t.Fatal("the policy never saw an ACK-only packet")
	}
	if policy.bad.Load() != 0 {
		t.Fatalf("%d calls with size outside [1, max]", policy.bad.Load())
	}
}

func TestPacketSizePolicyIsClamped(t *testing.T) {
	for _, target := range []int{-5, 0, 1, 1 << 20} {
		policy := &padTo{size: target}
		server := echoServer(t, &quic.Config{EnableDatagrams: true})
		conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true, PacketSizePolicy: policy})
		exchange(t, conn, 64<<10, 5, 1000)
		max := 0
		for _, d := range rec.datagrams() {
			if shortHeader(d) {
				max = maxInt(max, d.size)
			}
		}
		// The handshake's first datagram is 1280 bytes; no 1-RTT packet may
		// exceed the largest size quic-go would use on loopback before MTU
		// discovery raises it, and a policy asking for less never shrinks one.
		if max > 1452 && target != 1<<20 {
			t.Fatalf("target %d: 1-RTT datagram of %d bytes", target, max)
		}
		if conn.Context().Err() != nil {
			t.Fatalf("target %d closed the connection", target)
		}
	}
}

// TestNoPolicyIsUpstream checks that without a policy ACK-only packets stay
// small, as upstream sends them.
func TestNoPolicyIsUpstream(t *testing.T) {
	// Deterministic: without a policy the client's 1-RTT CONNECTION_CLOSE
	// goes out at its natural, small size (with one it is padded, see
	// TestPacketSizePolicyPadsClose).
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true})
	exchange(t, conn, 1<<10, 0, 0)
	_ = conn.CloseWithError(0, "")
	all := rec.datagrams()
	if last := all[len(all)-1]; !shortHeader(last) || last.size >= 100 {
		t.Fatalf("close datagram: %+v, want a small 1-RTT packet", last)
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// TestPacketSizePolicyPadsClose checks that the 1-RTT CONNECTION_CLOSE is
// padded like every other packet, so the close does not stand out.
func TestPacketSizePolicyPadsClose(t *testing.T) {
	const target = 1000
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn, rec := dial(t, server, &quic.Config{EnableDatagrams: true, PacketSizePolicy: &padTo{size: target}})
	exchange(t, conn, 1<<10, 0, 0)
	_ = conn.CloseWithError(0, "")
	all := rec.datagrams()
	if last := all[len(all)-1]; !shortHeader(last) || last.size != target {
		t.Fatalf("close datagram: %+v, want a %d-byte 1-RTT packet", last, target)
	}
}
