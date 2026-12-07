package quicpatch

import (
	"context"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// Patch 27: Conn.RaiseMaxIncomingStreams grants the peer more concurrent bidirectional streams than
// MaxIncomingStreams advertised, at once; without it the peer stays at the advertised limit.
func TestPatch27RaiseMaxIncomingStreams(t *testing.T) {
	for _, raise := range []bool{false, true} {
		ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), &quic.Config{MaxIncomingStreams: 16})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			if raise {
				conn.RaiseMaxIncomingStreams(128)
				conn.RaiseMaxIncomingStreams(64) // never shrinks
			}
		}()
		client, _ := dial(t, ln.Addr(), &quic.Config{})
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		opened := 0
		for opened < 128 {
			if _, err := client.OpenStreamSync(ctx); err != nil {
				break
			}
			opened++
		}
		cancel()
		want := 16
		if raise {
			want = 128
		}
		if opened != want {
			t.Fatalf("raise %v: opened %d streams, want %d", raise, opened, want)
		}
		_ = client.CloseWithError(0, "")
	}
}
