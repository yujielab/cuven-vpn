package losstol

import (
	"math"
	"testing"
)

func TestBinomialCDF(t *testing.T) {
	for _, tc := range []struct {
		k, n int
		p    float64
		want float64
	}{
		{0, 10, 0.5, 1.0 / 1024}, {10, 10, 0.5, 1}, {5, 10, 0.5, 638.0 / 1024},
		{0, 64, 0.1, math.Pow(0.9, 64)}, {2, 133, 0.03, 0.2351}, // a probe at the old rule's least size, 3 %
	} {
		if got := binomialCDF(tc.k, tc.n, tc.p); math.Abs(got-tc.want) > 1e-3 {
			t.Errorf("P(Bin(%d, %v) ≤ %d) = %.5f, want %.5f", tc.n, tc.p, tc.k, got, tc.want)
		}
	}
	if got := binomialCDF(20, 20000, 0.03); got != 0 && got > 1e-100 {
		t.Errorf("deep tail: %g", got)
	}
}

// The loss probe's verdicts at a floor of f: a probe low by chance resets the floor without ProbeTest, not with
// it (it waits for more probes); a probe that shows the floor was the sender's own overshoot resets it either way.
func TestProbeVerdicts(t *testing.T) {
	verdict := func(test bool, f float64, n, lost int) (floor float64, kept bool) {
		b := NewBBR1(Config{ProbeTest: test})
		b.floor, b.probeAcked, b.probeLost = f, n-lost, lost
		b.checkProbe(n)
		return b.floor, b.probeAcked+b.probeLost > 0
	}
	for _, tc := range []struct {
		name          string
		f             float64
		n, lost       int
		test          bool
		wantReset     bool
		wantKept      bool
		wantFloorBelw float64
	}{
		{"3 %, two losses in 134, old rule", 0.03, 134, 2, false, true, false, 0.02},
		{"3 %, two losses in 134, test", 0.03, 134, 2, true, false, true, 1},
		{"3 %, four losses in 134, test", 0.03, 134, 4, true, false, false, 1},
		{"10 %, none in 64 (overshoot), test", 0.10, 64, 0, true, true, false, 1e-9},
		{"10 %, 4 in 128 (path 3 %), test", 0.10, 128, 4, true, true, false, 0.04},
		{"3 %, one in 2200 (path 0), test", 0.03, 2200, 1, true, true, false, 0.001},
		{"3 %, consistent after many probes, test", 0.03, 2134, 55, true, false, false, 1},
	} {
		floor, kept := verdict(tc.test, tc.f, tc.n, tc.lost)
		if reset := floor != tc.f; reset != tc.wantReset || kept != tc.wantKept || (reset && floor >= tc.wantFloorBelw) {
			t.Errorf("%s: floor %.4f kept %v, want reset %v kept %v", tc.name, floor, kept, tc.wantReset, tc.wantKept)
		}
	}
}
