package ackhandler

import (
	"math/rand/v2"
	"time"
)

// Cuven: patch 45, a jittered probe ceiling (Config.ProbeCeilingJitter).
//
// Patch 37's ceiling makes a silent path see one probe exactly every ceiling: a fixed period that an observer who
// blackholes a flow can read. With a jitter each capped interval is drawn again after every PTO, uniformly over
// ceiling ± jitter (jitter at most half the ceiling), so the series has the same mean rate without a fixed period.
// Never below the path's own unscaled PTO, as before.

// SetProbeJitter sets the jitter of the probe ceiling; zero is patch 37's fixed ceiling.
func (h *sentPacketHandler) SetProbeJitter(jitter time.Duration) {
	c := &h.cuvenProbe
	c.jitter = min(max(jitter, 0), c.ceiling/2)
}

// cuvenJitter is a uniform draw from [-j, j].
func cuvenJitter(j time.Duration) time.Duration {
	if j <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(2*j)+1)) - j
}
