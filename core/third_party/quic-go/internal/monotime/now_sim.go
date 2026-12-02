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

// toTime and fromTime convert between wall-clock deadlines and the pinned
// clock by their distance from now, so a deadline set with time.Now() plus
// a duration fires that duration later on the pinned clock.
func toTime(t Time) time.Time {
	if pinned.Load() == nil {
		return start.Add(time.Duration(t))
	}
	return time.Now().Add(t.Sub(now()))
}

func fromTime(t time.Time) Time {
	if pinned.Load() == nil {
		return Time(t.Sub(start).Nanoseconds())
	}
	return now() + Time(time.Until(t))
}
