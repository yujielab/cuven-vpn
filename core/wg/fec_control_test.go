package wg

import (
	"math"
	"math/rand/v2"
	"testing"
)

// TestFECLossEstimator: the estimate converges to the stream's loss rate, ignores duplicates, and survives wrapping
// sequence numbers.
func TestFECLossEstimator(t *testing.T) {
	for _, rate := range []float64{0, 0.01, 0.03, 0.10} {
		var e fecLossEstimator
		rng := rand.New(rand.NewPCG(1, uint64(rate*1000)))
		seq := uint32(math.MaxUint32 - 5000) // wraps during the run
		for range 20000 {
			seq++
			if rng.Float64() < rate {
				continue
			}
			e.observe(seq)
			e.observe(seq) // a duplicate: ignored
		}
		got := float64(e.basisPoints()) / 10000
		if math.Abs(got-rate) > 0.01+rate/3 {
			t.Errorf("loss %.2f: estimate %.4f", rate, got)
		}
	}
	// A long outage counts as at most one time constant of losses.
	var e fecLossEstimator
	e.observe(1)
	e.observe(1_000_000)
	if bp := e.basisPoints(); bp < 6000 || bp > 6400 {
		t.Fatalf("after an outage: %d bp, want about 63 %% (one time constant of losses)", bp)
	}
}

// TestFECController: starts off, moves up only at 1.25 × the current ceiling, and steps down to the lowest level the
// hysteresis allows (a level j under 70 % of its ceiling), several levels at once when the band allows. The table is
// shield's TestAdaptStepsDown (core/internal/fec/sim), so the two stay the same rule.
func TestFECController(t *testing.T) {
	var c fecController
	if level, changed := c.report(0); changed || level != fecLevels[0] || level.step != 0 {
		t.Fatal("the controller does not start off")
	}
	for _, tc := range []struct {
		loss  float64
		level int
	}{
		{0.07, 3},   // up at once from off: 7 % is past 1.25 × 0.3 %
		{0.014, 2},  // 1.4 %: level 1's band, but over 70 % of its ceiling: the lowest allowed is 2
		{0.011, 2},  // still over 70 % of 1.5 %
		{0.009, 1},  // under 70 % of 1.5 %
		{0.0025, 1}, // over 70 % of 0.3 %: stays at 1
		{0.001, 0},  // off
		{0.0034, 0}, // under 1.25 × 0.3 %: no step up
		{0.005, 1},  // past it
		{0.045, 3},  // straight to level 3 (4 %–8 %), past 1.25 × 1.5 %
		{0.0035, 1}, // down two levels at once when the band allows it
		{0.12, 4},   // (8, 3)
	} {
		previous := c.level
		level, changed := c.report(uint16(tc.loss*10000 + 0.5))
		if c.level != tc.level || level != fecLevels[tc.level] || changed != (previous != tc.level) {
			t.Fatalf("after %.2f %%: level %d, want %d", 100*tc.loss, c.level, tc.level)
		}
	}
}

// TestFECLossReorderNoLoss is R1's probe: no loss, every 100th packet swapped with the next, 20 000 packets. The
// estimate must stay at 0 (it read 82 bp and held the controller at (32,2) before the reorder window), and so must
// the controller.
func TestFECLossReorderNoLoss(t *testing.T) {
	var e fecLossEstimator
	var c fecController
	for i := uint32(0); i < 20000; i++ {
		seq := i
		switch {
		case i%100 == 0:
			seq = i + 1
		case i%100 == 1:
			seq = i - 1
		}
		e.observe(seq)
		if i%64 == 0 {
			c.report(e.basisPoints())
		}
	}
	if bp := e.basisPoints(); bp != 0 {
		t.Fatalf("lossless reordered stream: %d bp", bp)
	}
	if c.level != 0 {
		t.Fatalf("controller at level %d on a lossless path", c.level)
	}
	// Reordering beyond the window is loss, as a NACK would see it.
	var far fecLossEstimator
	for i := uint32(0); i < 20000; i++ {
		seq := i
		if i%100 == 50 {
			continue // sent 40 later
		}
		if i%100 == 90 {
			far.observe(i - 40)
		}
		far.observe(seq)
	}
	if bp := far.basisPoints(); bp == 0 {
		t.Fatal("a 40-packet reordering past the window counted as no loss")
	}
}
