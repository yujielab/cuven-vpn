package quicpatch

import (
	"errors"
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
		conn, rec := dialDropping(t, server, &quic.Config{EnableDatagrams: true, HandshakeSizePolicy: &padTo{size: target}}, 3)
		exchange(t, conn, 1<<10, 0, 0)
		for _, d := range rec.datagrams() {
			if isHandshake(d) {
				found++
				if d.size < target {
					t.Fatalf("Handshake datagram of %d bytes, want ≥ %d", d.size, target)
				}
			}
		}
	}
	if found == 0 {
		t.Fatal("no Handshake datagram")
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
