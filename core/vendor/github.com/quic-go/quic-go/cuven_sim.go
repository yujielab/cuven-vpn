//go:build sim

package quic

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
)

// Cuven: patch 14 (builds tagged sim only, core/internal/sim). PinClock makes
// every connection of the process read time from source, the simulated time
// elapsed since the simulation started, instead of the monotonic clock; nil
// restores the real clock. Timers keep firing on the real clock, so the
// simulator advances source in step with real time or wakes connections
// itself. It is never compiled into the app or the relay.
func PinClock(source func() time.Duration) {
	monotime.Pin(source)
}
