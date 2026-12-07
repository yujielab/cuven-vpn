package wg

// DESIGN19 LOSSY-1, the codec-independent half of the repair controller (shield's simulation, handoff/shield.md §8):
// the receiving side estimates the loss of the SeqData stream it receives and reports it every 50 ms (SeqData TLV
// type 2); the sending side picks the repair schedule from the reported loss, with hysteresis both ways, starting
// off. Clean paths therefore cost no repair bytes.

// fecLossTau is the estimator's time constant in sequence numbers.
const fecLossTau = 256

// fecReorderWindow is how far behind the highest sequence number a late arrival still counts as delivered: a
// sequence number is judged (delivered or lost) only when it leaves this window. It is the NACK mask's width.
const fecReorderWindow = 32

// fecLossEstimator is an EWMA of the loss of a sequence-numbered stream. Each sequence number is sampled once, when it
// leaves the reorder window behind the highest one seen: lost if it never arrived, delivered otherwise. So reordering
// within the window costs nothing, and the estimate decays to 0 on a lossless path whatever its reordering. A jump
// forward (an outage) is bounded to one time constant of losses; a jump of 2^31 or more reads as a late arrival and
// is ignored, which is harmless for one session's sequence numbers. Not safe for concurrent use.
type fecLossEstimator struct {
	started bool
	highest uint32
	seen    uint64 // bit i: highest-i arrived (i < fecReorderWindow)
	ewma    float64
}

// observe records the arrival of seq.
func (e *fecLossEstimator) observe(seq uint32) {
	if !e.started {
		// Nothing before the first arrival counts as lost.
		e.started, e.highest, e.seen = true, seq, ^uint64(0)
		return
	}
	d := int32(seq - e.highest)
	if d <= 0 {
		if back := -d; back < fecReorderWindow {
			e.seen |= 1 << back
		}
		return
	}
	k := int(d)
	// Positions i of the window that shift out (i+k ≥ window) are judged now, oldest first.
	for i := fecReorderWindow - 1; i >= 0 && i+k >= fecReorderWindow; i-- {
		if e.seen>>i&1 == 0 {
			e.sample(1)
		} else {
			e.sample(0)
		}
	}
	// Sequence numbers skipped past the whole window never arrived: lost, bounded to one time constant.
	for range min(max(k-fecReorderWindow, 0), fecLossTau) {
		e.sample(1)
	}
	if k >= 64 {
		e.seen = 0
	} else {
		e.seen <<= k
	}
	e.seen = (e.seen | 1) & (1<<fecReorderWindow - 1)
	e.highest = seq
}

func (e *fecLossEstimator) sample(lost float64) { e.ewma += (lost - e.ewma) / fecLossTau }

// basisPoints is the estimate for the loss TLV: 0 to 10000.
func (e *fecLossEstimator) basisPoints() uint16 {
	return uint16(min(max(e.ewma, 0), 1)*10000 + 0.5)
}

// fecLevel is one repair schedule: a burst of repairs after every step sources; step 0 is off.
type fecLevel struct {
	ceiling float64 // the loss (fraction) up to which this level is chosen
	step    int
	repairs int
}

// fecLevels are shield's levels for W = 32.
var fecLevels = [...]fecLevel{
	{ceiling: 0.003},
	{ceiling: 0.015, step: 32, repairs: 2},
	{ceiling: 0.04, step: 16, repairs: 2},
	{ceiling: 0.08, step: 8, repairs: 2},
	{ceiling: 2, step: 8, repairs: 3},
}

const (
	fecUpFactor   = 1.25 // move up only at 1.25 × the current level's ceiling or more
	fecDownFactor = 0.7  // a lower level j is allowed only under 70 % of its own ceiling
)

// fecController picks the level from the reported loss. Not safe for concurrent use.
type fecController struct {
	level int
}

// report takes a loss report in basis points and returns the level now in effect and whether it changed.
func (c *fecController) report(bp uint16) (fecLevel, bool) {
	loss := float64(bp) / 10000
	target := 0
	for target < len(fecLevels)-1 && loss >= fecLevels[target].ceiling {
		target++
	}
	previous := c.level
	switch {
	case target > c.level:
		if loss >= fecUpFactor*fecLevels[c.level].ceiling {
			c.level = target
		}
	case target < c.level:
		// Down to the lowest level the hysteresis allows, not all-or-nothing to the target: a loss between two
		// lower levels' bands must still leave a costly level (shield's adapt, core/internal/fec/sim).
		for j := target; j < c.level; j++ {
			if loss < fecDownFactor*fecLevels[j].ceiling {
				c.level = j
				break
			}
		}
	}
	return fecLevels[c.level], c.level != previous
}
