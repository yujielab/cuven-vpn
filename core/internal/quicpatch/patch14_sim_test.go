//go:build sim

package quicpatch

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestPinClock runs a connection on a clock 1000 times faster than real
// time: the loopback round trip (well under a millisecond) then reads as
// tens of milliseconds, which only the pinned clock can produce. Timeouts are
// in pinned time, so both ends get long ones.
func TestPinClock(t *testing.T) {
	start := time.Now()
	quic.PinClock(func() time.Duration { return time.Since(start) * 1000 })
	t.Cleanup(func() { quic.PinClock(nil) })

	long := &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 24 * time.Hour, MaxIdleTimeout: 24 * time.Hour}
	server := echoServer(t, long)
	conn, _ := dial(t, server, long)
	exchange(t, conn, 16<<10, 3, 100)
	if rtt := conn.ConnectionStats().SmoothedRTT; rtt < 2*time.Millisecond {
		t.Fatalf("smoothed RTT %v on the pinned clock", rtt)
	}
}
