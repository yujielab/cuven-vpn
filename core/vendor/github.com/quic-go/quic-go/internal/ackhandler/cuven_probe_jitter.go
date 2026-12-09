package ackhandler

import (
	"math/rand/v2"
	"time"
)

// Cuven: patch 45, a jittered probe ceiling (Config.ProbeCeilingJitter).
//
// Patch 37's ceiling makes a silent path see one probe exactly every ceiling: a fixed period that an observer who
// blackholes a flow can read. With a jitter each capped interval is drawn again after every PTO, uniformly over
// [max(PTO, ceiling − jitter), ceiling + jitter] (jitter at most half the ceiling), so the series has no fixed period.
// The range starts at the path's own unscaled PTO rather than clamping a lower draw to it: a clamp would land every
// such draw on one exact interval (at an 80 ms RTT the PTO sits inside 150–250 ms, so about half the probes), the
// fixed period the jitter is there to hide. A PTO at or above ceiling + jitter draws over [PTO, PTO + 2·jitter].

// SetProbeJitter sets the jitter of the probe ceiling; zero is patch 37's fixed ceiling.
func (h *sentPacketHandler) SetProbeJitter(jitter time.Duration) {
	c := &h.cuvenProbe
	c.jitter = min(max(jitter, 0), c.ceiling/2)
}

// cuvenDraw is one capped interval: uniform over [max(pto, ceiling−j), ceiling+j], or over [pto, pto+2j] when the
// PTO is at or above ceiling+j; the ceiling itself without a jitter.
func cuvenDraw(ceiling, j, pto time.Duration) time.Duration {
	if j <= 0 {
		return ceiling
	}
	lo, hi := max(pto, ceiling-j), ceiling+j
	if hi <= lo {
		hi = lo + 2*j
	}
	return lo + time.Duration(rand.Int64N(int64(hi-lo)+1))
}
