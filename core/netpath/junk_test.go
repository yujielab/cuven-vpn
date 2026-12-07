package netpath

import (
	"context"
	"testing"
	"time"
)

// A7: the junk datagram is 16 to JunkMaxSize bytes in the short-header form (no stateless reset, no Version
// Negotiation from a QUIC server), and a dial that sends it still connects.
func TestDialQUICJunk(t *testing.T) {
	for range 1000 {
		b := junkDatagram()
		if len(b) < 16 || len(b) > JunkMaxSize || b[0]&0x80 != 0 {
			t.Fatalf("junk of %d bytes, first byte %#x", len(b), b[0])
		}
	}
	server := startQUICServerAt(t, "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := DialQUICJunk(ctx, server.addr, Hint{}, server.tlsConfig, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close(0, "")
}
