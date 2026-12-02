package speedtest

import (
	"math"
	"slices"
)

// The statistics of the speed test, as ios/App/SpeedTest/SpeedStats.swift.
// Values that are not finite are ignored.
const (
	// SamplesForReadingP90 is the number of samples from which the reading
	// is the p90 instead of the latest sample.
	SamplesForReadingP90 = 3
	// SamplesForLine is the number of samples from which the 「第 90 百分位」
	// line shows.
	SamplesForLine = 5
)

func isFinite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// Percentile returns the percentile fraction (0 to 1) of values,
// interpolating linearly between the closest ranks (rank = fraction × (n −
// 1)); false when there is no finite value.
func Percentile(values []float64, fraction float64) (float64, bool) {
	sorted := make([]float64, 0, len(values))
	for _, v := range values {
		if isFinite(v) {
			sorted = append(sorted, v)
		}
	}
	if len(sorted) == 0 {
		return 0, false
	}
	slices.Sort(sorted)
	if !isFinite(fraction) {
		fraction = 0
	}
	rank := min(max(fraction, 0), 1) * float64(len(sorted)-1)
	lower := int(math.Floor(rank))
	upper := min(lower+1, len(sorted)-1)
	weight := rank - float64(lower)
	return sorted[lower] + (sorted[upper]-sorted[lower])*weight, true
}

// Median returns the middle value, the mean of the two middle values for an
// even count.
func Median(values []float64) (float64, bool) { return Percentile(values, 0.5) }

// P90 returns the 90th percentile.
func P90(values []float64) (float64, bool) { return Percentile(values, 0.9) }

// Jitter returns the mean absolute difference between consecutive values, in
// their order; false with fewer than two finite values.
func Jitter(values []float64) (float64, bool) {
	finite := make([]float64, 0, len(values))
	for _, v := range values {
		if isFinite(v) {
			finite = append(finite, v)
		}
	}
	if len(finite) < 2 {
		return 0, false
	}
	var sum float64
	for i := 1; i < len(finite); i++ {
		sum += math.Abs(finite[i] - finite[i-1])
	}
	return sum / float64(len(finite)-1), true
}

// LiveReading is what the big number shows while a phase runs: the latest
// sample until there are SamplesForReadingP90, then the p90 of all samples
// so far.
func LiveReading(samples []Sample) (float64, bool) {
	if len(samples) == 0 {
		return 0, false
	}
	if len(samples) < SamplesForReadingP90 {
		return samples[len(samples)-1].Mbps, true
	}
	return P90(mbps(samples))
}

// FinalReading is a phase's result: the p90 of the samples that end after
// the first slowStart seconds (TCP slow start), or of all samples when none
// do.
func FinalReading(samples []Sample, slowStart float64) (float64, bool) {
	var settled []float64
	for _, s := range samples {
		// The tolerance keeps the window that ends exactly at slowStart
		// inside it.
		if s.Time > slowStart+1e-9 {
			settled = append(settled, s.Mbps)
		}
	}
	if len(settled) == 0 {
		return P90(mbps(samples))
	}
	return P90(settled)
}

func mbps(samples []Sample) []float64 {
	values := make([]float64, len(samples))
	for i, s := range samples {
		values[i] = s.Mbps
	}
	return values
}
