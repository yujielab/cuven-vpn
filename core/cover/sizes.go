package cover

import (
	"math"
	"math/rand/v2"
	"time"
)

// sizeEdges are the upper bounds of the histogram bins, in dataLen bytes.
// They follow the default size policy's buckets (bucket - 47), with the
// 32-byte WireGuard keepalive in a bin of its own.
var sizeEdges = [...]int{32, 49, 81, 145, 209, 337, 465, 721, 977, 1185, 1313, 1405}

// sizeHalfLife is the half-life of the histogram's exponential decay.
const sizeHalfLife = 10 * time.Second

// Sizes is a histogram of recent real dataLen values of one direction, with
// exponential decay. The zero value is empty. It is not safe for concurrent
// use.
type Sizes struct {
	weights [len(sizeEdges)]float64
	at      time.Time
}

func (s *Sizes) decay(now time.Time) {
	if s.at.IsZero() {
		s.at = now
		return
	}
	elapsed := now.Sub(s.at)
	if elapsed <= 0 {
		return
	}
	factor := math.Exp2(-float64(elapsed) / float64(sizeHalfLife))
	for i := range s.weights {
		s.weights[i] *= factor
	}
	s.at = now
}

// Observe records a real envelope carrying dataLen bytes.
func (s *Sizes) Observe(now time.Time, dataLen int) {
	if dataLen < 1 {
		return
	}
	s.decay(now)
	for i, edge := range sizeEdges {
		if dataLen <= edge || i == len(sizeEdges)-1 {
			s.weights[i]++
			return
		}
	}
}

// Sample draws a dataLen from the recent sizes: a bin by weight, then a size
// uniformly inside it. It reports false before any real traffic.
func (s *Sizes) Sample(r *rand.Rand, now time.Time) (int, bool) {
	s.decay(now)
	var total float64
	for _, w := range s.weights {
		total += w
	}
	if total < 1e-9 {
		return 0, false
	}
	pick := r.Float64() * total
	bin := -1
	for i, w := range s.weights {
		if w <= 0 {
			continue
		}
		bin = i
		if pick < w {
			break
		}
		pick -= w
	}
	lo := 1
	if bin > 0 {
		lo = sizeEdges[bin-1] + 1
	}
	return UniformInt(r, lo, sizeEdges[bin]), true
}
