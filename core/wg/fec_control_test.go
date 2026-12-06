package wg

import (
	"math"
	"math/rand/v2"
	"testing"
)

// TestFECLossEstimator: the estimate converges to the stream's loss rate, ignores duplicates and late arrivals, and
// survives wrapping sequence numbers.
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
			e.observe(seq - 3) // late or duplicate: ignored
		}
		got := float64(e.basisPoints()) / 10000
		if math.Abs(got-rate) > 0.01+rate/3 {
			t.Errorf("loss %.2f: estimate %.4f", rate, got)
		}
	}
	// A long outage counts as at most one window of losses.
	var e fecLossEstimator
	e.observe(1)
	e.observe(1_000_000)
	if bp := e.basisPoints(); bp < 6000 || bp > 6400 {
		t.Fatalf("after an outage: %d bp, want about 63 %% (one time constant of losses)", bp)
	}
}

// TestFECController: starts off, moves up only past 1.25 × the current ceiling and down only under 70 % of the lower
// level's ceiling, and can jump several levels.
func TestFECController(t *testing.T) {
	var c fecController
	for _, step := range []struct {
		bp      uint16
		level   int
		changed bool
	}{
		{0, 0, false},
		{35, 0, false},  // 0.35 %: above 0.3 % but not past 1.25 × 0.3 % = 0.375 %
		{40, 1, true},   // 0.40 %: up to (32, 2)
		{25, 1, false},  // 0.25 %: not under 0.7 × 0.3 % = 0.21 %
		{20, 0, true},   // 0.20 %: off again
		{500, 3, true},  // 5 %: straight to (8, 2)
		{350, 3, false}, // 3.5 %: not under 0.7 × 4 % = 2.8 %
		{270, 2, true},  // 2.7 %: down to (16, 2)
		{1200, 4, true}, // 12 %: (8, 3)
		{10000, 4, false},
	} {
		level, changed := c.report(step.bp)
		if c.level != step.level || changed != step.changed || level != fecLevels[step.level] {
			t.Fatalf("report %d bp: level %d (changed %v), want %d (%v)", step.bp, c.level, changed, step.level, step.changed)
		}
	}
	if fecLevels[0].step != 0 {
		t.Fatal("level 0 must be off")
	}
}
