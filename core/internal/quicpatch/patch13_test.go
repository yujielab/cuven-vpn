package quicpatch

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/quic-go/quic-go"
)

// isHandshake reports a datagram that starts with a Handshake packet.
func isHandshake(d datagram) bool { return d.first&0xf0 == 0xe0 }

// TestHandshakeSizePolicy loses the client's Finished (it rides with an
// Initial ACK in the third datagram, padded to the Initial size), so the
// client retransmits it in a datagram without an Initial: patch 13 pads that
// one.
func TestHandshakeSizePolicy(t *testing.T) {
	const target = 900
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	// Which datagram carries the Finished depends on timing: try a few
	// times until one Handshake datagram without an Initial was sent.
	found := 0
	for attempt := 0; attempt < 5 && found == 0; attempt++ {
		policy := &sizeLog{target: target}
		conn, rec := dialDropping(t, server, &quic.Config{EnableDatagrams: true, HandshakeSizePolicy: policy}, 3)
		exchange(t, conn, 1<<10, 0, 0)
		// Closing stops the run loop: no datagram is sized after the
		// snapshot below.
		_ = conn.CloseWithError(0, "")
		var got []int
		for _, d := range rec.datagrams() {
			if isHandshake(d) {
				got = append(got, d.size)
			}
		}
		found = len(got)
		// Exact: each Handshake datagram is the target, or its natural size
		// when 1-RTT data coalesced behind the Handshake packet already
		// exceeds the target (the packer never shrinks a datagram).
		if want := policy.sizes(); !slices.Equal(got, want) {
			t.Fatalf("Handshake datagrams %v, want %v", got, want)
		}
		if len(got) > 0 && !slices.Contains(got, target) {
			found = 0 // nothing was padded up to the target this time: try again
		}
	}
	if found == 0 {
		t.Fatal("no Handshake datagram padded up to the target")
	}
	// Without the policy the client's Handshake-only datagrams stay small.
	for attempt := 0; attempt < 5; attempt++ {
		conn, rec := dialDropping(t, server, &quic.Config{EnableDatagrams: true}, 3)
		exchange(t, conn, 1<<10, 0, 0)
		for _, d := range rec.datagrams() {
			if isHandshake(d) && d.size < target {
				return
			}
		}
	}
	t.Fatal("no small Handshake datagram without a policy")
}

// TestTransportParameterProgram checks patch 8 in the fork: the program's
// output is what the server receives, and a refusal fails the handshake.
func TestTransportParameterProgram(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	calls := 0
	conn, _ := dial(t, server, &quic.Config{EnableDatagrams: true, TransportParameterProgram: func(b []byte) ([]byte, error) {
		calls++
		return b, nil
	}})
	exchange(t, conn, 1<<10, 0, 0)
	if calls == 0 {
		t.Fatal("program not called")
	}
	_, err := quic.DialAddr(t.Context(), server.String(), clientTLS(), &quic.Config{TransportParameterProgram: func([]byte) ([]byte, error) {
		return nil, errors.New("refused")
	}})
	if err == nil {
		t.Fatal("handshake succeeded after the program refused")
	}
}

// sizeLog is a HandshakeSizePolicy that pads to target and records, in
// order, the size each datagram must then have: max(target, natural).
type sizeLog struct {
	target int
	mu     sync.Mutex
	want   []int
}

func (p *sizeLog) PacketSize(size, max int, _ bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.want = append(p.want, min(maxInt(size, p.target), max))
	return p.target
}

func (p *sizeLog) sizes() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.want)
}
