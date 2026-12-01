package cover

import (
	"testing"
	"time"
)

func TestCongested(t *testing.T) {
	ms := time.Millisecond
	for _, tc := range []struct {
		srtt, minRTT time.Duration
		want         bool
	}{
		{0, 0, false},
		{200 * ms, 0, false}, // minimum unknown
		{172 * time.Microsecond, 113 * time.Microsecond, false}, // loopback jitter
		{9 * ms, 4 * ms, false},                                 // LAN jitter below the floor
		{30 * ms, 10 * ms, true},                                // 20 ms of queueing on a short path
		{140 * ms, 100 * ms, false},                             // below 1.5 × minimum
		{151 * ms, 100 * ms, true},                              // above 1.5 × minimum
		{200 * ms, 100 * ms, true},
		{90 * ms, 100 * ms, false}, // a new minimum, not yet recorded
	} {
		if got := Congested(tc.srtt, tc.minRTT); got != tc.want {
			t.Errorf("Congested(%v, %v) = %v, want %v", tc.srtt, tc.minRTT, got, tc.want)
		}
	}
}
