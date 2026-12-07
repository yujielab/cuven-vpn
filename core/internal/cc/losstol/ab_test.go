package losstol

import (
	"testing"
	"time"
)

func TestABMatrix(t *testing.T) {
	const rate = 2.5e6
	for _, owd := range []time.Duration{40 * time.Millisecond, 100 * time.Millisecond} {
		for _, p := range []float64{0.01, 0.05, 0.10, 0.20} {
			c := New(Config{})
			got := simulate(t, c, rate, 128*1200, owd, p, 40*time.Second)
			t.Logf("rtt %v loss %.0f%%: %.1f%% floor %.3f", 2*owd, p*100, got/rate*100, c.AmbientLoss())
		}
	}
}
