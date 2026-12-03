package cover

import "time"

// CongestionFloor is the smallest queueing delay (smoothed RTT minus minimum
// RTT) that counts as congestion. Without it, on paths with a sub-millisecond
// or few-millisecond RTT (loopback, a LAN, a nearby server) ordinary jitter
// alone pushes the smoothed RTT past 1.5 times the minimum and cover would
// never be sent.
const CongestionFloor = 15 * time.Millisecond

// Congested reports whether a path's RTT signals queueing: the smoothed RTT is
// above 1.5 times the minimum RTT and at least CongestionFloor above it. Cover
// is skipped while this holds (SPEC4 §7.2). An unknown minimum (0) is never
// congested.
func Congested(srtt, minRTT time.Duration) bool {
	if minRTT <= 0 || srtt <= minRTT {
		return false
	}
	return 2*srtt > 3*minRTT && srtt-minRTT >= CongestionFloor
}
