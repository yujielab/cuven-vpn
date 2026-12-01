package cover

import (
	"math/rand/v2"
	"time"
)

// AGFState is the state of the adaptive gap filler.
type AGFState uint8

const (
	AGFIdle AGFState = iota
	AGFBurst
	AGFGap
)

// agfBins is the number of histogram bins: [1,2) [2,4) … [256,512) ms and ∞.
const (
	agfBins     = 10
	agfInfinity = agfBins - 1
)

// Initial token histograms (O §6.4).
var (
	agfBurstTokens = [agfBins]int{8, 8, 6, 4, 2, 1, 0, 0, 0, 10}
	agfGapTokens   = [agfBins]int{0, 1, 2, 4, 6, 6, 4, 2, 1, 12}
)

// AGF is the adaptive gap filler of one sending direction (强 only), a
// WTF-PAD-style state machine on the timeline of envelopes as they leave.
// A real packet moves it to Burst and draws a timeout from the burst
// histogram; when the timeout passes before the next real packet a dummy is
// due, the machine moves to Gap and draws from the gap histogram; drawing
// the infinity bin returns it to Idle. Real packets remove the token of the
// gap they fill, dummies the token they were drawn from, and a histogram
// whose finite bins are empty is refilled. It is not safe for concurrent use.
type AGF struct {
	state    AGFState
	tokens   [2][agfBins]int // AGFBurst-1, AGFGap-1.
	last     time.Time       // Previous packet, real or dummy.
	deadline time.Time       // Zero while no dummy is pending.
	drawn    int             // Bin of the pending timeout.
}

// NewAGF returns an idle gap filler with full histograms.
func NewAGF() *AGF {
	return &AGF{tokens: [2][agfBins]int{agfBurstTokens, agfGapTokens}}
}

// State returns the current state.
func (a *AGF) State() AGFState { return a.state }

// Tokens returns the token counts of the burst or gap histogram.
func (a *AGF) Tokens(s AGFState) [agfBins]int {
	if s == AGFIdle {
		return [agfBins]int{}
	}
	return a.tokens[s-1]
}

// Deadline returns when a dummy is due.
func (a *AGF) Deadline() (time.Time, bool) {
	return a.deadline, !a.deadline.IsZero()
}

// Real records a real packet sent at now.
func (a *AGF) Real(r *rand.Rand, now time.Time) {
	if a.state != AGFIdle && !a.last.IsZero() {
		a.remove(a.state, agfBin(now.Sub(a.last)))
	}
	a.last = now
	a.state = AGFBurst
	a.draw(r, now)
}

// Fire reports whether a dummy is due at now; when it is, the caller sends
// one and the machine moves to Gap.
func (a *AGF) Fire(r *rand.Rand, now time.Time) bool {
	if a.deadline.IsZero() || now.Before(a.deadline) {
		return false
	}
	a.remove(a.state, a.drawn)
	a.last = now
	a.state = AGFGap
	a.draw(r, now)
	return true
}

func (a *AGF) remove(s AGFState, bin int) {
	if s == AGFIdle || bin < 0 || bin >= agfInfinity {
		return
	}
	h := &a.tokens[s-1]
	if h[bin] > 0 {
		h[bin]--
	}
	for _, n := range h[:agfInfinity] {
		if n > 0 {
			return
		}
	}
	if s == AGFBurst {
		*h = agfBurstTokens
	} else {
		*h = agfGapTokens
	}
}

func (a *AGF) draw(r *rand.Rand, now time.Time) {
	h := &a.tokens[a.state-1]
	total := 0
	for _, n := range h {
		total += n
	}
	pick := r.IntN(total)
	bin := 0
	for ; bin < agfBins; bin++ {
		if pick < h[bin] {
			break
		}
		pick -= h[bin]
	}
	if bin >= agfInfinity {
		a.state, a.deadline, a.drawn = AGFIdle, time.Time{}, -1
		return
	}
	lo := time.Duration(1<<bin) * time.Millisecond
	a.drawn = bin
	a.deadline = now.Add(Uniform(r, lo, 2*lo-1))
}

// agfBin returns the bin of a gap; gaps below 1 ms count as the first bin.
func agfBin(gap time.Duration) int {
	ms := gap / time.Millisecond
	bin := 0
	for ms >= 2 && bin < agfInfinity {
		ms >>= 1
		bin++
	}
	return bin
}
