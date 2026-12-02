//go:build advlab

package classify

import (
	"math"
	"math/rand/v2"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

func TestAUC(t *testing.T) {
	if a := AUC([]float64{1, 2, 3, 4}, []int{0, 0, 1, 1}); a != 1 {
		t.Fatalf("perfect: %v", a)
	}
	if a := AUC([]float64{4, 3, 2, 1}, []int{0, 0, 1, 1}); a != 0 {
		t.Fatalf("inverted: %v", a)
	}
	if a := AUC([]float64{1, 1, 1, 1}, []int{0, 1, 0, 1}); a != 0.5 {
		t.Fatalf("ties: %v", a)
	}
	if a := AUC([]float64{1, 2, 3, 4}, []int{0, 1, 0, 1}); a != 0.75 {
		t.Fatalf("mixed: %v", a)
	}
}

func TestFeatureLengths(t *testing.T) {
	tr := Synthesize(SynthBrowse, 1, 1)[0]
	if err := tr.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		f Features
		n int
	}{"CUMUL": {CUMUL, 104}, "Bursts": {Bursts, 8}, "Flow": {Flow, 15}, "Opening": {Opening, 60}} {
		v := c.f(tr)
		if len(v) != c.n {
			t.Fatalf("%s: %d features, want %d", name, len(v), c.n)
		}
		for _, x := range v {
			if math.IsNaN(x) || math.IsInf(x, 0) {
				t.Fatalf("%s: %v", name, v)
			}
		}
		if len(c.f(&trace.Trace{})) != c.n {
			t.Fatalf("%s: empty trace length", name)
		}
	}
	// A strict 25 s cadence of small packets shows as periodicity.
	if p := Flow(Synthesize(SynthTunnel, 1, 2)[0])[8]; p < 0.3 {
		t.Fatalf("tunnel periodicity %.2f", p)
	}
}

// TestOracleOfTheOracle is DESIGN14 P0's check of the battery itself: disjoint halves of one model are
// indistinguishable by every classifier, and different models are told apart by the battery's best.
func TestOracleOfTheOracle(t *testing.T) {
	features := Concat(CUMUL, Bursts, Flow, Opening)
	browse := Synthesize(SynthBrowse, 120, 3)
	for name, newModel := range Battery {
		same, err := CrossValidate(Samples(features, browse[:60], browse[60:]), newModel, 5, 200, 1)
		if err != nil {
			t.Fatal(err)
		}
		if same.Lo > 0.5 || same.AUC > 0.62 {
			t.Fatalf("%s: halves of one model AUC %.3f [%.3f, %.3f]", name, same.AUC, same.Lo, same.Hi)
		}
	}
	for _, other := range []string{SynthBulk, SynthTunnel} {
		name, diff, err := Best(Samples(features, browse[:60], Synthesize(other, 60, 4)), 5, 200, 1)
		if err != nil {
			t.Fatal(err)
		}
		if diff.AUC < 0.99 {
			t.Fatalf("browse vs %s: best AUC %.3f (%s)", other, diff.AUC, name)
		}
	}
}

// TestStumpsBruteForce: one AdaBoost round picks the stump with the least weighted error, checked against brute
// force over every threshold and both signs.
func TestStumpsBruteForce(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	for range 200 {
		var samples []Sample
		for range 30 {
			samples = append(samples, Sample{X: []float64{float64(rng.IntN(8)), float64(rng.IntN(8))}, Y: rng.IntN(2)})
		}
		m := &Stumps{Rounds: 1}
		if err := m.Fit(samples, 0); err != nil {
			t.Fatal(err)
		}
		errOf := func(vote func([]float64) float64) int {
			e := 0
			for _, s := range samples {
				if (vote(s.X) > 0) != (s.Y == 1) {
					e++
				}
			}
			return e
		}
		best := len(samples)
		for f := range 2 {
			for th := -1.0; th <= 8; th += 0.5 {
				for _, sign := range []float64{1, -1} {
					st := stump{feature: f, threshold: th, sign: sign}
					best = min(best, errOf(st.vote))
				}
			}
		}
		if len(m.stumps) == 0 {
			if best*2 < len(samples) {
				t.Fatal("no stump although one beats chance")
			}
			continue
		}
		if got := errOf(m.stumps[0].vote); got != best {
			t.Fatalf("stump error %d, brute force %d", got, best)
		}
	}
}
