//go:build sim

package quicpatch

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestPinClock runs a connection on a clock 1000 times faster than real
// time: the loopback round trip (well under a millisecond) then reads as
// tens of milliseconds, which only the pinned clock can produce.
func TestPinClock(t *testing.T) {
	start := time.Now()
	quic.PinClock(func() time.Duration { return time.Since(start) * 1000 })
	t.Cleanup(func() { quic.PinClock(nil) })

	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn, _ := dial(t, server, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: time.Hour})
	exchange(t, conn, 16<<10, 3, 100)
	if rtt := conn.ConnectionStats().SmoothedRTT; rtt < 5*time.Millisecond {
		t.Fatalf("smoothed RTT %v on the pinned clock", rtt)
	}

	quic.PinClock(nil)
	conn2, _ := dial(t, server, &quic.Config{EnableDatagrams: true})
	exchange(t, conn2, 16<<10, 3, 100)
	if rtt := conn2.ConnectionStats().SmoothedRTT; rtt > 5*time.Millisecond {
		t.Fatalf("smoothed RTT %v on the real clock", rtt)
	}
}
