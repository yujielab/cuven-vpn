//go:build !sim

package monotime

import "time"

// Cuven: patch 14. Outside builds tagged sim the clock is the real monotonic
// clock, exactly as upstream.
func now() Time {
	return Time(time.Since(start).Nanoseconds())
}

func toTime(t Time) time.Time { return start.Add(time.Duration(t)) }

func fromTime(t time.Time) Time { return Time(t.Sub(start).Nanoseconds()) }
