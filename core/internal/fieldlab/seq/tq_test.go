package seq

import (
	"math"
	"testing"
)

func TestTQuantile(t *testing.T) {
	for _, c := range []struct {
		p    float64
		df   int
		want float64
	}{{0.975, 9, 2.262157}, {0.975, 3, 3.182446}, {0.999, 9, 4.296806}, {0.999, 3, 10.21453}, {0.995, 29, 2.756386}, {0.9964286, 3, 6.5797}} {
		if got := TQuantile(c.p, c.df); math.Abs(got-c.want) > 1e-3*c.want {
			t.Errorf("t(%g, %d) = %g, want %g", c.p, c.df, got, c.want)
		}
	}
}
