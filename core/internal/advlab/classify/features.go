//go:build advlab

// Package classify is the Adversary Lab's passive battery (DESIGN15 §6.2), in-house: feature sets from traces and
// two classifiers (L2 logistic regression; AdaBoost on decision stumps), evaluated with stratified k-fold
// cross-validation and a bootstrap interval on the out-of-fold AUC. Larger models (k-FP random forests, DF-style
// networks on core/tinynn) plug in through Model. Every number is the lab's own classifier's.
package classify

import (
	"math"
	"slices"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// Features turns a trace into a fixed-length vector.
type Features func(t *trace.Trace) []float64

// cumulPoints is CUMUL's number of interpolation points (Panchenko et al. use 100).
const cumulPoints = 100

// CUMUL is the cumulative representation of Panchenko et al. (NDSS 2016), rebuilt: packet and byte counts per
// direction, then the cumulative sum of signed sizes sampled at cumulPoints evenly spaced points of the packet
// sequence.
func CUMUL(t *trace.Trace) []float64 {
	var inPkts, outPkts, inBytes, outBytes float64
	cum := make([]float64, 0, len(t.Records)+1)
	cum = append(cum, 0)
	sum := 0.0
	for _, r := range t.Records {
		if r.Dir == trace.Up {
			outPkts++
			outBytes += float64(r.Size)
			sum += float64(r.Size)
		} else {
			inPkts++
			inBytes += float64(r.Size)
			sum -= float64(r.Size)
		}
		cum = append(cum, sum)
	}
	v := []float64{inPkts, outPkts, inBytes, outBytes}
	for i := range cumulPoints {
		pos := float64(i+1) / cumulPoints * float64(len(cum)-1)
		lo := int(math.Floor(pos))
		hi := min(lo+1, len(cum)-1)
		frac := pos - float64(lo)
		v = append(v, cum[lo]*(1-frac)+cum[hi]*frac)
	}
	return v
}

// burstGap ends a burst: records of one direction closer than this belong to one burst.
const burstGap = 20 * time.Millisecond

// Bursts summarises bursts per direction: count, mean and maximum burst bytes, mean burst packets.
func Bursts(t *trace.Trace) []float64 {
	type acc struct{ n, bytes, maxBytes, pkts float64 }
	var up, down acc
	var cur struct {
		dir   trace.Dir
		bytes float64
		pkts  float64
		at    time.Duration
	}
	flush := func() {
		if cur.pkts == 0 {
			return
		}
		a := &up
		if cur.dir == trace.Down {
			a = &down
		}
		a.n++
		a.bytes += cur.bytes
		a.pkts += cur.pkts
		a.maxBytes = max(a.maxBytes, cur.bytes)
	}
	for _, r := range t.Records {
		if cur.pkts > 0 && (r.Dir != cur.dir || r.T-cur.at > burstGap) {
			flush()
			cur.bytes, cur.pkts = 0, 0
		}
		cur.dir, cur.at = r.Dir, r.T
		cur.bytes += float64(r.Size)
		cur.pkts++
	}
	flush()
	mean := func(a, b float64) float64 {
		if b == 0 {
			return 0
		}
		return a / b
	}
	return []float64{up.n, mean(up.bytes, up.n), up.maxBytes, mean(up.pkts, up.n),
		down.n, mean(down.bytes, down.n), down.maxBytes, mean(down.pkts, down.n)}
}

// Flow is the is-VPN flow feature set: duration, packet and byte counts, up/down byte ratio, size quantiles per
// direction, inter-arrival mean and deviation, the share of idle gaps over a second, and the strongest periodicity
// of small packets (keepalives, the ~120 s WireGuard rekey cadence) as an autocorrelation peak.
func Flow(t *trace.Trace) []float64 {
	up, down := t.Bytes()
	var upSizes, downSizes, gaps []float64
	var smallTimes []float64
	for i, r := range t.Records {
		if r.Dir == trace.Up {
			upSizes = append(upSizes, float64(r.Size))
		} else {
			downSizes = append(downSizes, float64(r.Size))
		}
		if i > 0 {
			gaps = append(gaps, (r.T - t.Records[i-1].T).Seconds())
		}
		if r.Size <= 200 {
			smallTimes = append(smallTimes, r.T.Seconds())
		}
	}
	idle := 0.0
	for _, g := range gaps {
		if g > 1 {
			idle++
		}
	}
	ratio := 0.0
	if up+down > 0 {
		ratio = float64(up) / float64(up+down)
	}
	gm, gs := meanStd(gaps)
	v := []float64{t.Duration().Seconds(), float64(len(t.Records)), float64(up), float64(down), ratio, gm, gs,
		share(idle, float64(len(gaps))), periodicity(smallTimes)}
	v = append(v, quantiles(upSizes)...)
	return append(v, quantiles(downSizes)...)
}

// openingRecords is how much of the opening the Opening features read (DESIGN15 §6.2: the first 30 records).
const openingRecords = 30

// Opening is the opening-sequence feature set: signed sizes and inter-arrival times of the first 30 records,
// zero-padded.
func Opening(t *trace.Trace) []float64 {
	v := make([]float64, 2*openingRecords)
	for i, r := range t.Records {
		if i == openingRecords {
			break
		}
		v[i] = float64(r.Size) * float64(r.Dir)
		if i > 0 {
			v[openingRecords+i] = (r.T - t.Records[i-1].T).Seconds() * 1000
		}
	}
	return v
}

// Concat joins feature sets.
func Concat(sets ...Features) Features {
	return func(t *trace.Trace) []float64 {
		var v []float64
		for _, f := range sets {
			v = append(v, f(t)...)
		}
		return v
	}
}

func meanStd(x []float64) (float64, float64) {
	if len(x) == 0 {
		return 0, 0
	}
	m := 0.0
	for _, v := range x {
		m += v
	}
	m /= float64(len(x))
	s := 0.0
	for _, v := range x {
		s += (v - m) * (v - m)
	}
	return m, math.Sqrt(s / float64(len(x)))
}

func share(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b
}

// quantiles returns the 10th, 50th and 90th percentiles.
func quantiles(x []float64) []float64 {
	if len(x) == 0 {
		return []float64{0, 0, 0}
	}
	s := slices.Clone(x)
	slices.Sort(s)
	q := func(p float64) float64 { return s[int(p*float64(len(s)-1))] }
	return []float64{q(0.1), q(0.5), q(0.9)}
}

// periodicity returns the highest normalised autocorrelation of the small-packet count series (1 s bins) over lags
// 2 to 180 s: near 1 for a strict cadence, near 0 for none.
func periodicity(times []float64) float64 {
	if len(times) < 4 {
		return 0
	}
	n := int(times[len(times)-1]) + 1
	if n < 8 {
		return 0
	}
	series := make([]float64, n)
	for _, t := range times {
		series[int(t)]++
	}
	m, s := meanStd(series)
	if s == 0 {
		return 0
	}
	best := 0.0
	for lag := 2; lag <= min(180, n/2); lag++ {
		c := 0.0
		for i := 0; i+lag < n; i++ {
			c += (series[i] - m) * (series[i+lag] - m)
		}
		best = max(best, c/float64(n-lag)/(s*s))
	}
	return best
}
