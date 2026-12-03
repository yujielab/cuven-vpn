//go:build sim

package monotime

import (
	"sync/atomic"
	"time"
)

// Cuven: patch 14 (Cuven Sim only). Pin replaces the clock that Now reads,
// for every connection of the process, so a simulator can drive quic-go's
// loss detection, pacing and idle timers from simulated time. Timers still
// fire on the real clock: a simulator that pins the clock advances it in step
// with real time (for example real time scaled by a constant), or wakes the
// connection itself. Pin(nil) restores the real clock. Pin before the first
// connection and unpin after the last: switching clocks under an open
// connection makes its time jump, possibly backwards.
func Pin(source func() time.Duration) {
	if source == nil {
		pinned.Store(nil)
		return
	}
	pinned.Store(&source)
}

var pinned atomic.Pointer[func() time.Duration]

func now() Time {
	if source := pinned.Load(); source != nil {
		// The hour keeps every pinned timestamp non-zero, as start does.
		return Time(((*source)() + time.Hour).Nanoseconds())
	}
	return Time(time.Since(start).Nanoseconds())
}
