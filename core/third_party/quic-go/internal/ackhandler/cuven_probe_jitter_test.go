package ackhandler

import (
	"sync/atomic"
	"testing"
	"time"
)

// Cuven: patch 45. With a jitter the intervals held at the ceiling spread over [max(PTO, ceiling−jitter),
// ceiling+jitter]: no fixed period (no interval repeats, the PTO included), the range's mean; without it they are
// patch 37's ceiling exactly; the jitter is at most half the ceiling.
func TestProbeJitter(t *testing.T) {
	const ceiling, jitter, window = 200 * time.Millisecond, 50 * time.Millisecond, 10 * time.Second
	var demand atomic.Bool
	demand.Store(true)
	var pto time.Duration
	gaps := func(j time.Duration) []time.Duration {
		h, run, _ := probeOutage(t, func(h *sentPacketHandler) {
			h.SetProbeCeiling(ceiling, window, &demand)
			h.SetProbeJitter(j)
		})
		sent := run(8 * time.Second)
		pto = h.rttStats.PTO(true)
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
	lo, hi := max(pto, ceiling-jitter), ceiling+jitter
	distinct := map[time.Duration]int{}
	var sum time.Duration
	for _, g := range got {
		if g < lo || g > hi {
			t.Fatalf("interval %v outside [%v, %v] (PTO %v)", g, lo, hi, pto)
		}
		distinct[g]++
		sum += g
	}
	for g, n := range distinct { // a continuous draw: no interval repeats, the PTO floor included
		if n > 2 {
			t.Fatalf("interval %v repeats %d times of %d (PTO %v): a fixed period", g, n, len(got), pto)
		}
	}
	if len(distinct) < len(got)*9/10 {
		t.Fatalf("only %d distinct intervals of %d: %v", len(distinct), len(got), got)
	}
	if mean, mid := sum/time.Duration(len(got)), (lo+hi)/2; mean < mid-(hi-lo)/4 || mean > mid+(hi-lo)/4 {
		t.Fatalf("mean interval %v, range [%v, %v]", mean, lo, hi)
	}
	h, _, _ := probeOutage(t, func(h *sentPacketHandler) { h.SetProbeCeiling(ceiling, window, &demand) })
	h.SetProbeJitter(time.Second)
	if h.cuvenProbe.jitter != ceiling/2 {
		t.Fatalf("jitter %v, want at most half the ceiling", h.cuvenProbe.jitter)
	}
}

// Cuven: patch 45. cuvenDraw starts its range at the PTO instead of clamping to it: with the PTO inside
// ceiling ± jitter no draw lands on the PTO exactly more than by chance; with the PTO above the range the draws spread
// over [PTO, PTO+2·jitter]; without a jitter it is the ceiling.
func TestProbeJitterDraw(t *testing.T) {
	const ceiling, j = 200 * time.Millisecond, 50 * time.Millisecond
	if d := cuvenDraw(ceiling, 0, 300*time.Millisecond); d != ceiling {
		t.Fatalf("no jitter: %v", d)
	}
	for _, c := range []struct{ pto, lo, hi time.Duration }{
		{100 * time.Millisecond, 150 * time.Millisecond, 250 * time.Millisecond},
		{203 * time.Millisecond, 203 * time.Millisecond, 250 * time.Millisecond},
		{300 * time.Millisecond, 300 * time.Millisecond, 400 * time.Millisecond},
	} {
		atPTO := 0
		for range 2000 {
			d := cuvenDraw(ceiling, j, c.pto)
			if d < c.lo || d > c.hi {
				t.Fatalf("PTO %v: draw %v outside [%v, %v]", c.pto, d, c.lo, c.hi)
			}
			if d == c.pto {
				atPTO++
			}
		}
		if atPTO > 2 {
			t.Fatalf("PTO %v: %d of 2000 draws at the PTO exactly", c.pto, atPTO)
		}
	}
}
