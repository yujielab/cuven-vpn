//go:build !sim

package monotime

import "time"

// Cuven: patch 14. Outside builds tagged sim the clock is the real monotonic
// clock, exactly as upstream.
func now() Time {
	return Time(time.Since(start).Nanoseconds())
}
