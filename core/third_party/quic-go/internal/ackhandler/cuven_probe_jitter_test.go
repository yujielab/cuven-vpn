package ackhandler

import (
	"sync/atomic"
	"testing"
	"time"
)

// Cuven: patch 45. With a jitter the intervals held at the ceiling spread over ceiling ± jitter: no fixed period, the
// same mean; without it they are patch 37's ceiling exactly; the jitter is at most half the ceiling.
func TestProbeJitter(t *testing.T) {
	const ceiling, jitter, window = 200 * time.Millisecond, 50 * time.Millisecond, 10 * time.Second
	var demand atomic.Bool
	demand.Store(true)
	gaps := func(j time.Duration) []time.Duration {
		_, run, _ := probeOutage(t, func(h *sentPacketHandler) {
			h.SetProbeCeiling(ceiling, window, &demand)
			h.SetProbeJitter(j)
		})
		sent := run(8 * time.Second)
		var out []time.Duration
		for i := 1; i < len(sent); i++ {
			if g := sent[i] - sent[i-1]; sent[i-1] > 2*time.Second && g > 0 { // past upstream's first doublings
				out = append(out, g)
			}
		}
		if len(out) < 20 {
			t.Fatalf("jitter %v: %d capped intervals: %v", j, len(out), sent)
		}
		return out
	}
	for _, g := range gaps(0) {
		if g != ceiling {
			t.Fatalf("without jitter an interval of %v", g)
		}
	}
	got := gaps(jitter)
	distinct := map[time.Duration]bool{}
	var sum time.Duration
	for _, g := range got {
		if g < ceiling-jitter || g > ceiling+jitter {
			t.Fatalf("interval %v outside %v ± %v", g, ceiling, jitter)
		}
		distinct[g] = true
		sum += g
	}
	// No fixed period. A draw below the path's unscaled PTO is held at it (about 203 ms in probeOutage, above
	// ceiling−jitter), so about half the intervals repeat that floor by design; the rest spread over the range above it.
	if len(distinct) < 5 {
		t.Fatalf("only %d distinct intervals of %d: %v", len(distinct), len(got), got)
	}
	if mean := sum / time.Duration(len(got)); mean < ceiling-jitter/2 || mean > ceiling+jitter/2 {
		t.Fatalf("mean interval %v", mean)
	}
	h, _, _ := probeOutage(t, func(h *sentPacketHandler) { h.SetProbeCeiling(ceiling, window, &demand) })
	h.SetProbeJitter(time.Second)
	if h.cuvenProbe.jitter != ceiling/2 {
		t.Fatalf("jitter %v, want at most half the ceiling", h.cuvenProbe.jitter)
	}
}
