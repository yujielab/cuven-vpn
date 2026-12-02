package pathclass

import (
	"math/bits"
	"time"
)

// The U3 classifier's input (DESIGN12 U3): integer features of the latest closed window and the two before it,
// computed from the counters the controller already keeps. No address, name, payload or timing beyond the windows'
// own RTT figures. Values are clamped to [0, 4096] (Q8 fixed point where noted), so a tinynn integer layer takes them
// as they are.

// SketchSize is the number of features.
const SketchSize = 20

// Feature indices. The monotone ones (more evidence of throttling never lowers the suspect score) are listed in
// MonotoneFeatures.
const (
	FUpLossPermille     = iota // lost / sent, ‰, this window
	FDownLossPermille          // missing / (received + missing), ‰
	FUpLost                    // log2(lost + 1), Q8
	FDownMissing               // log2(missing + 1), Q8
	FPrevDownLoss              // FDownLossPermille of the window before
	FPrev2DownLoss             // and the one before that
	FPrevUpLoss                // FUpLossPermille of the window before
	FLossWindows               // windows of the three with any loss in either direction
	FRateLog                   // log2(bytes per second + 1), Q8
	FRateFlat                  // 1024 − |rate − previous rate| / max(rate, previous) × 1024 (flat rate: a policer)
	FRateFlat2                 // the same against the window before the previous
	FQueueMs                   // SRTT − MinRTT, ms
	FQueueRatio                // SRTT / MinRTT, Q8
	FMinRTTMs                  // MinRTT, ms
	FSentLog                   // log2(sent + 1), Q8
	FReceivedLog               // log2(received + 1), Q8
	FAckRatio                  // sent / received, Q8 (asymmetry of a download)
	FPrevQueueMs               // FQueueMs of the window before
	FQueueGrowthMs             // FQueueMs − FPrevQueueMs, offset by 1024
	FWindowsSeen               // windows available, 1–3
)

// MonotoneFeatures are the inputs a classifier's suspect score must be non-decreasing in (sign-constrained weights,
// checked at load): loss and loss persistence, and rate flatness.
var MonotoneFeatures = []int{FUpLossPermille, FDownLossPermille, FUpLost, FDownMissing, FPrevDownLoss, FPrev2DownLoss,
	FPrevUpLoss, FLossWindows, FRateFlat, FRateFlat2}

const featureMax = 4096

func clampFeature(v int64) int16 {
	return int16(min(max(v, 0), featureMax))
}

// log2Q8 is log2(v + 1) in Q8 fixed point, by integer arithmetic only: the exponent and the mantissa's top eight
// bits, interpolated linearly (monotone, at most 0.086 below the exact logarithm).
func log2Q8(v uint64) int64 {
	v++
	n := bits.Len64(v) - 1
	// The fraction from the eight bits below the leading one.
	var frac uint64
	if n >= 8 {
		frac = (v >> (n - 8)) & 0xff
	} else {
		frac = (v << (8 - n)) & 0xff
	}
	return int64(n)<<8 | int64(frac)
}

// The sum v+1 above wraps for the largest uint64; log2Q8 then reads 0, which no counter reaches.

// permille is a/b in ‰, at most 1000 (counts from a confused counter never wrap).
func permille(a, b uint64) int64 {
	if b == 0 {
		return 0
	}
	if a >= b {
		return 1000
	}
	hi, lo := bits.Mul64(a, 1000)
	q, _ := bits.Div64(hi, lo, b)
	return int64(q)
}

func rate(w Window) uint64 {
	if w.Elapsed <= 0 {
		return 0
	}
	return uint64(float64(w.Bytes) / w.Elapsed.Seconds())
}

func flatness(a, b uint64) int64 {
	hi := max(a, b)
	if hi == 0 {
		return 0
	}
	diff := a - b
	if b > a {
		diff = b - a
	}
	return 1024 - int64(diff*1024/hi)
}

// Sketch returns the features of windows, oldest first, the last being the window just closed; only the last three
// are read. It panics on no window.
func Sketch(windows []Window) [SketchSize]int16 {
	n := len(windows)
	cur := windows[n-1]
	at := func(back int) (Window, bool) {
		if n-1-back < 0 {
			return Window{}, false
		}
		return windows[n-1-back], true
	}
	prev, hasPrev := at(1)
	prev2, hasPrev2 := at(2)
	var f [SketchSize]int16
	down := func(w Window) int64 { return permille(w.Missing, w.Received+w.Missing) }
	up := func(w Window) int64 { return permille(w.Lost, w.Sent) }
	queue := func(w Window) int64 {
		if w.MinRTT <= 0 || w.SRTT < w.MinRTT {
			return 0
		}
		return int64((w.SRTT - w.MinRTT) / time.Millisecond)
	}
	f[FUpLossPermille] = clampFeature(up(cur))
	f[FDownLossPermille] = clampFeature(down(cur))
	f[FUpLost] = clampFeature(log2Q8(cur.Lost))
	f[FDownMissing] = clampFeature(log2Q8(cur.Missing))
	loss := 0
	for i, w := range []Window{cur, prev, prev2} {
		if i == 1 && !hasPrev || i == 2 && !hasPrev2 {
			continue
		}
		if w.Lost+w.Missing > 0 {
			loss++
		}
	}
	f[FLossWindows] = int16(loss)
	f[FRateLog] = clampFeature(log2Q8(rate(cur)) / 4) // Q6 effectively: up to 2^64 B/s fits under 4096
	f[FQueueMs] = clampFeature(queue(cur))
	if cur.MinRTT > 0 {
		f[FQueueRatio] = clampFeature(int64(cur.SRTT * 256 / cur.MinRTT))
	}
	f[FMinRTTMs] = clampFeature(int64(cur.MinRTT / time.Millisecond))
	f[FSentLog] = clampFeature(log2Q8(cur.Sent))
	f[FReceivedLog] = clampFeature(log2Q8(cur.Received))
	if cur.Received > 0 {
		f[FAckRatio] = clampFeature(int64(cur.Sent * 256 / cur.Received))
	}
	f[FQueueGrowthMs] = 1024
	f[FWindowsSeen] = int16(min(n, 3))
	if hasPrev {
		f[FPrevDownLoss] = clampFeature(down(prev))
		f[FPrevUpLoss] = clampFeature(up(prev))
		f[FRateFlat] = clampFeature(flatness(rate(cur), rate(prev)))
		f[FPrevQueueMs] = clampFeature(queue(prev))
		f[FQueueGrowthMs] = clampFeature(1024 + queue(cur) - queue(prev))
	}
	if hasPrev2 {
		f[FPrev2DownLoss] = clampFeature(down(prev2))
		f[FRateFlat2] = clampFeature(flatness(rate(cur), rate(prev2)))
	}
	return f
}
