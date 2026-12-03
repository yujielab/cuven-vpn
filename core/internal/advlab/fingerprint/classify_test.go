//go:build advlab

package fingerprint

import (
	"math"
	"math/rand/v2"
	"testing"
)

func TestAUC(t *testing.T) {
	labels := []int{0, 0, 1, 1}
	for _, c := range []struct {
		scores []float64
		want   float64
	}{
		{[]float64{1, 2, 3, 4}, 1},
		{[]float64{4, 3, 2, 1}, 0},
		{[]float64{1, 1, 1, 1}, 0.5},
		{[]float64{1, 3, 2, 4}, 0.75},
	} {
		if got := AUC(c.scores, labels); got != c.want {
			t.Fatalf("%v: %v, want %v", c.scores, got, c.want)
		}
	}
	if !math.IsNaN(AUC([]float64{1}, []int{1})) {
		t.Fatal("one class: not NaN")
	}
}

// Separate finds a shifted feature and does not find structure in noise.
func TestSeparate(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	sample := func(shift float64) Features {
		return Features{"a": rng.NormFloat64() + shift, "b": rng.NormFloat64()}
	}
	var a, b, c []Features
	for range 100 {
		a, b, c = append(a, sample(0)), append(b, sample(3)), append(c, sample(0))
	}
	s, err := Separate(a, b, newLogistic, 1)
	if err != nil || s.AUC < 0.95 || s.TopWeights[0] != "a" {
		t.Fatalf("shifted: %+v %v", s, err)
	}
	s, err = Separate(a, c, newLogistic, 1)
	if err != nil || s.AUC > 0.6 || s.Low > 0.5 {
		t.Fatalf("noise: %+v %v", s, err)
	}
	if _, err := Separate(a[:4], b, newLogistic, 1); err == nil {
		t.Fatal("4 samples accepted")
	}
}
