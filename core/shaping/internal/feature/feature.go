// Package feature defines the model input encoding, the size bins and the
// random sampling shared by the shaping policy and its trainer. Keeping one
// definition guarantees that a model is evaluated offline exactly as it runs
// in the tunnel.
package feature

import (
	"math"
	"math/bits"
	"math/rand/v2"
	"time"

	"github.com/yujielab/cuven-vpn/core/shaping/internal/detmath"
)

const (
	// HistoryLength is the number of earlier bins, per direction, the model sees.
	HistoryLength = 4
	// InterArrivalBuckets is the number of inter-arrival time classes.
	InterArrivalBuckets = 8

	directions = 2
	kinds      = 3
)

// interArrivalLimits are the exclusive upper bounds of all but the last
// inter-arrival class; the classes are roughly logarithmic.
var interArrivalLimits = [InterArrivalBuckets - 1]time.Duration{
	100 * time.Microsecond,
	time.Millisecond,
	5 * time.Millisecond,
	20 * time.Millisecond,
	100 * time.Millisecond,
	500 * time.Millisecond,
	2 * time.Second,
}

// InputSize returns the length of the input vector for a model with k bins:
// a one-hot minimum-size bin (k), a one-hot direction (2), a one-hot kind (3),
// the last HistoryLength chosen bins of the same direction scaled to (0, 1]
// with 0 for none, and a one-hot inter-arrival class.
func InputSize(k int) int { return k + directions + kinds + HistoryLength + InterArrivalBuckets }

// DirectionOffset returns the index of the first direction input.
func DirectionOffset(k int) int { return k }

// KindOffset returns the index of the first kind input.
func KindOffset(k int) int { return k + directions }

// HistoryOffset returns the index of the first history input.
func HistoryOffset(k int) int { return k + directions + kinds }

// InterArrivalOffset returns the index of the first inter-arrival input.
func InterArrivalOffset(k int) int { return HistoryOffset(k) + HistoryLength }

// InterArrivalClass maps the time since the previous envelope of the same
// direction to a class. The first envelope of a direction uses the last class.
func InterArrivalClass(elapsed time.Duration, first bool) int {
	if first {
		return InterArrivalBuckets - 1
	}
	for i, limit := range interArrivalLimits {
		if elapsed < limit {
			return i
		}
	}
	return InterArrivalBuckets - 1
}

// Bin returns the index of the bin holding size. Bins are given by their
// inclusive upper bounds in increasing order; bin 0 starts at 1. Sizes below
// 1 map to bin 0 and sizes above the last bound to the last bin.
func Bin(bounds []int, size int) int {
	lo, hi := 0, len(bounds)-1
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if bounds[mid] < size {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// Feasible returns the part of bin i that lies in [minWire, maxWire].
func Feasible(bounds []int, i, minWire, maxWire int) (lo, hi int, ok bool) {
	lo = 1
	if i > 0 {
		lo = bounds[i-1] + 1
	}
	lo = max(lo, minWire)
	hi = min(bounds[i], maxWire)
	return lo, hi, lo <= hi
}

// History holds the most recent chosen bins of one direction, newest first,
// each stored as bin+1 so that zero means "no envelope yet".
type History [HistoryLength]int

// Push records a newly chosen bin.
func (h *History) Push(bin int) {
	copy(h[1:], h[:HistoryLength-1])
	h[0] = bin + 1
}

// Value returns history entry i scaled for a model with k bins.
func (h *History) Value(i, k int) float64 {
	return float64(h[i]) / float64(k)
}

// KindIndex returns the kind input index for a Cuven kind value (1, 2 or 3),
// or -1 for any other value.
func KindIndex(k int, kind uint8) int {
	if kind < 1 || kind > kinds {
		return -1
	}
	return KindOffset(k) + int(kind) - 1
}

// Encode writes the dense input vector into dst, which must have length
// InputSize(k). It is used by the trainer; the policy computes the same
// first layer sparsely.
func Encode(dst []float64, k, minBin int, direction, kind uint8, history *History, interArrival int) {
	clear(dst)
	dst[minBin] = 1
	dst[DirectionOffset(k)+int(direction)] = 1
	if index := KindIndex(k, kind); index >= 0 {
		dst[index] = 1
	}
	for i := range HistoryLength {
		dst[HistoryOffset(k)+i] = history.Value(i, k)
	}
	dst[InterArrivalOffset(k)+interArrival] = 1
}

// Uniform returns a uniformly distributed integer in [0, n) for n > 0 using
// Lemire's multiply-and-reject method.
func Uniform(src *rand.ChaCha8, n uint64) uint64 {
	hi, lo := bits.Mul64(src.Uint64(), n)
	if lo < n {
		threshold := -n % n
		for lo < threshold {
			hi, lo = bits.Mul64(src.Uint64(), n)
		}
	}
	return hi
}

// Unit returns a uniformly distributed float64 in [0, 1).
func Unit(src *rand.ChaCha8) float64 {
	return float64(src.Uint64()>>11) * 0x1p-53
}

// Sample is the outcome of one draw.
type Sample struct {
	Bin, Size int
	// First and Last delimit the feasible bins; Total is the sum of their
	// unnormalised probabilities.
	First, Last int
	Total       float64
}

// Draw samples a bin from the softmax of scores over the bins that intersect
// [minWire, maxWire] (1 <= minWire <= maxWire <= the last bound), then a
// uniform size inside that intersection. weights receives the unnormalised
// probability of each feasible bin. ok is false if a feasible score is not
// finite; nothing is drawn then.
func Draw(bounds []int, scores, weights []float64, src *rand.ChaCha8, minWire, maxWire int) (s Sample, ok bool) {
	k := len(bounds)
	s.First = Bin(bounds, minWire)
	best := math.Inf(-1)
	s.Last = s.First
	for i := s.First; i < k; i++ {
		if _, _, fits := Feasible(bounds, i, minWire, maxWire); !fits {
			break // Bounds increase, so no later bin fits either.
		}
		v := scores[i]
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return s, false
		}
		best = max(best, v)
		s.Last = i
	}
	for i := s.First; i <= s.Last; i++ {
		w := detmath.Exp(scores[i] - best)
		weights[i] = w
		s.Total += w
	}
	if !(s.Total > 0) || math.IsInf(s.Total, 0) {
		return s, false
	}
	threshold := float64(Unit(src) * s.Total)
	s.Bin = s.Last
	cumulative := 0.0
	for i := s.First; i < s.Last; i++ {
		cumulative += weights[i]
		if threshold < cumulative {
			s.Bin = i
			break
		}
	}
	lo, hi, _ := Feasible(bounds, s.Bin, minWire, maxWire)
	s.Size = lo + int(Uniform(src, uint64(hi-lo+1)))
	return s, true
}
