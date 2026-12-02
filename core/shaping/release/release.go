// Package release is DESIGN12-U7, the release scheduler for real packets at
// 强: it decides when each packet leaves the order-preserving delay line,
// inside the same cap as today's uniform jitter (cover.DelayLine, 0-20 ms).
//
// Today packet i leaves at max(release(i-1), arrival(i) + U_i), U_i uniform in
// [0, Max]. A policy (a tinynn model, site release) may pick one of Slots
// offsets after the previous release, or "now"; it reads only release
// times and inter-release gaps, never sizes, kinds or payload (its inputs
// are built here from times alone, so isolation holds by construction).
//
// U7-P (provable): release = max(previous, arrival + U_i, target), where
// target = previous + chosen offset, and a target beyond arrival + Max is
// replaced by arrival + V_i with V_i fresh and uniform in [U_i, Max] (a
// clamp would leave an atom at arrival + Max that reveals the arrival).
// Proven by construction and tested: never earlier than today's draw with the
// same U_i, never later than arrival + Max, order kept, nothing dropped.
// Whether it hides interactive timing at least as well as uniform jitter is
// NOT proven; that is measured (EXP).
//
// U7-E (free): release = max(previous, target or arrival + U_i), which may
// leave earlier than today's draw (lower latency). EXP only, never in 智能
// or 高安全模式.
//
// With no policy, both variants are exactly today's uniform jitter.
package release

import (
	"math/rand/v2"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/tinynn"
)

// Max is the delay cap of 强, the same as cover's delay line.
const Max = 20 * time.Millisecond

// Slots is the number of release offsets a policy chooses among; output
// Slots is "now" (no target).
const Slots = 16

// Inputs is the policy's input count: the time since the previous release
// and the last four inter-release gaps (classes, U7-P); U7-E adds the queue
// depth and the position in the current burst.
const (
	InputsP = 5
	InputsE = 7
)

// Variant selects U7-P or U7-E.
type Variant uint8

const (
	Provable Variant = iota
	Free
)

// gapClass maps a duration to one of 16 log-spaced classes: [0, 0.25 ms),
// then doubling up to 4 s and beyond.
func gapClass(d time.Duration) int {
	c := 0
	for edge := 250 * time.Microsecond; c < 15 && d >= edge; edge *= 2 {
		c++
	}
	return c
}

// Scheduler computes release times for one delay line. It is safe for
// concurrent use.
type Scheduler struct {
	variant Variant
	policy  *tinynn.Model

	mu      sync.Mutex
	jitter  *rand.Rand // U_i only: the same stream as today's draw
	rng     *rand.Rand // the policy's choices and V_i
	sc      *tinynn.Scratch
	in      []int16
	out     []int32
	last    time.Time
	gaps    [4]int
	burst   int
	faults  int
	disable bool
}

// MaxFaults is how many invalid policy results a scheduler tolerates before
// using uniform jitter for the rest of the tunnel.
const MaxFaults = 16

// New returns a scheduler. policy may be nil (today's uniform jitter); a
// non-nil policy must be a loaded model of site release with the variant's
// input count and Slots+1 outputs, or it is ignored. jitter draws only the
// U_i, so a scheduler with no policy is today's delay line draw for draw;
// choice draws everything else.
func New(variant Variant, policy *tinynn.Model, jitter, choice *rand.Rand) *Scheduler {
	s := &Scheduler{variant: variant, jitter: jitter, rng: choice}
	want := InputsP
	if variant == Free {
		want = InputsE
	}
	if policy != nil && policy.Site == tinynn.SiteRelease && !policy.Layers[0].Sparse &&
		policy.Inputs() == want && policy.Outputs() == Slots+1 {
		s.policy = policy
		s.sc = policy.NewScratch()
		s.in = make([]int16, want)
		s.out = make([]int32, Slots+1)
	}
	return s
}

// Release returns the release time of a packet arriving at arrival while
// depth packets wait in the line. Arrivals must not go backwards.
func (s *Scheduler) Release(arrival time.Time, depth int) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := uniform(s.jitter, 0, Max)
	base := arrival.Add(u)
	if base.Before(s.last) {
		base = s.last
	}
	at := base
	if target, ok := s.target(arrival, depth); ok {
		switch s.variant {
		case Provable:
			if target.After(arrival.Add(Max)) {
				target = arrival.Add(uniform(s.rng, u, Max))
			}
			if target.After(at) {
				at = target
			}
		case Free:
			at = target
			if at.After(arrival.Add(Max)) {
				at = arrival.Add(Max)
			}
			if at.Before(arrival) {
				at = arrival
			}
			if at.Before(s.last) {
				at = s.last
			}
		}
	}
	s.record(at)
	return at
}

// target asks the policy for an offset after the previous release.
func (s *Scheduler) target(arrival time.Time, depth int) (time.Time, bool) {
	if s.policy == nil || s.disable || s.last.IsZero() {
		return time.Time{}, false
	}
	s.in[0] = int16(gapClass(arrival.Sub(s.last)) * 16)
	for i, g := range s.gaps {
		s.in[1+i] = int16(g * 16)
	}
	if s.variant == Free {
		s.in[5] = int16(min(depth, 15) * 16)
		s.in[6] = int16(min(s.burst, 15) * 16)
	}
	if !s.policy.InferDense(s.sc, s.in, s.out) {
		s.fault()
		return time.Time{}, false
	}
	k := tinynn.SampleLogits(s.out, s.rng.Uint64())
	if k < 0 || k > Slots {
		s.fault()
		return time.Time{}, false
	}
	if k == Slots {
		return time.Time{}, false // "now": today's draw
	}
	return s.last.Add(time.Duration(k) * Max / (Slots - 1)), true
}

func (s *Scheduler) fault() {
	if s.faults++; s.faults >= MaxFaults {
		s.disable = true
	}
}

func (s *Scheduler) record(at time.Time) {
	if !s.last.IsZero() {
		gap := at.Sub(s.last)
		copy(s.gaps[1:], s.gaps[:3])
		s.gaps[0] = gapClass(gap)
		if gap < time.Millisecond {
			s.burst++
		} else {
			s.burst = 0
		}
	}
	s.last = at
}

// Faults returns how many policy results were refused.
func (s *Scheduler) Faults() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.faults
}

func uniform(r *rand.Rand, lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(r.Int64N(int64(hi-lo)+1))
}
