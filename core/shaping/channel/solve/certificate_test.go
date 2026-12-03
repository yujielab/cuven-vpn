package solve

import (
	"math"
	"testing"
)

// TestCertificateAgainstGrid checks the solver and its certificate against
// an exhaustive grid over the one row that matters, for small problems:
// no grid channel beats Objective - Gap, and the solve is within Gap (plus
// the grid's resolution) of the best grid channel.
func TestCertificateAgainstGrid(t *testing.T) {
	cases := []struct {
		prior  Prior
		limit  int
		row    int // the only row with more than one output
		lambda float64
		step   float64
	}{
		{Prior{{50, 1}, {100, 1}, {120, 1}}, 128, 96, 0.5, 0.002},
		{Prior{{50, 1}, {100, 1}, {120, 1}}, 128, 96, 3, 0.002},
		{Prior{{1300, 1}, {1361, 1}}, 1400, 1360, 0.2, 0.02},
		{Prior{{1300, 1}, {1361, 1}}, 1400, 1360, 2, 0.02},
	}
	for i, tc := range cases {
		res, err := Solve(tc.prior, tc.limit, Options{Lambda: tc.lambda})
		if err != nil {
			t.Fatal(err)
		}
		sup := Support(tc.row, tc.limit)
		f := func(c Channel) float64 {
			r, err := Evaluate(tc.prior, c)
			if err != nil {
				t.Fatal(err)
			}
			return r.IW + tc.lambda*(r.PadW-r.PadD)
		}
		best := math.Inf(1)
		var walk func(k int, left float64, row []Atom)
		walk = func(k int, left float64, row []Atom) {
			if k == len(sup)-1 {
				row = append(row, Atom{sup[k], left})
				c := Channel{Limit: tc.limit, Rows: map[int][]Atom{}}
				for d, r := range res.Channel.Rows {
					c.Rows[d] = r
				}
				c.Rows[tc.row] = row
				best = min(best, f(c))
				return
			}
			for p := 0.0; p <= left+1e-12; p += tc.step {
				walk(k+1, max(left-p, 0), append(row, Atom{sup[k], min(p, left)}))
			}
		}
		walk(0, 1, nil)
		t.Logf("case %d: solve %.6f gap %.2g, grid best %.6f", i, res.Objective, res.Gap, best)
		if best < res.Objective-res.Gap-1e-9 {
			t.Errorf("case %d: grid channel %.6f below the certified bound %.6f", i, best, res.Objective-res.Gap)
		}
		if res.Objective > best+res.Gap+1e-3 {
			t.Errorf("case %d: solve %.6f worse than grid %.6f", i, res.Objective, best)
		}
	}
}
