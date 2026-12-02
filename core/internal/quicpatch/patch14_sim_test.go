//go:build sim

package quicpatch

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestPinClock pins the clock 30 s ahead of real time: a connection still
// handshakes, and a stream deadline set from the wall clock fires after its
// real duration. Without patch 14's conversions it would read as 30 s in the
// past and fire at once.
func TestPinClock(t *testing.T) {
	start := time.Now()
	quic.PinClock(func() time.Duration { return time.Since(start) + 30*time.Second })
	t.Cleanup(func() { quic.PinClock(nil) })

	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn, _ := dial(t, server, &quic.Config{EnableDatagrams: true})
	exchange(t, conn, 16<<10, 3, 100)

	// A read deadline 200 ms ahead (wall clock) must fire after about
	// 200 ms, not 30 s early or late: patch 14 converts deadlines by their
	// distance from now.
	stream, err := conn.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	stream.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	_, err = stream.Read(make([]byte, 1))
	elapsed := time.Since(began)
	if !errors.Is(err, os.ErrDeadlineExceeded) || elapsed < 150*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("read deadline: %v after %v", err, elapsed)
	}
}
