package solve

import (
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/train"
)

// gateLimits are the five limits of the U1 oracle.
var gateLimits = []int{1452, 1400, 1350, 1300, 1280}

func priorOf(m map[int]float64) Prior {
	var p Prior
	for s, w := range m {
		p = append(p, Atom{s, w})
	}
	slices.SortFunc(p, func(a, b Atom) int { return a.Size - b.Size })
	return p
}

var labUp = sync.OnceValue(func() Prior {
	return priorOf(train.LabPrior(1, 120_000, cuventransport.ClientToServer))
})

func TestDrawMatchesBucketSize(t *testing.T) {
	limits := []int{63, 96, 100, 1232, 1280, 1300, 1350, 1360, 1400, 1452}
	for _, limit := range limits {
		for minWire := 1; minWire <= limit+1; minWire++ {
			want := Draw(minWire, limit)
			spread := min(unbucketedSpread, max(limit-minWire, 0)) + 1
			got := map[int]float64{}
			total := 4 * spread
			// Every residue of random>>2 modulo spread and every low pair of
			// bits, once each: the exact distribution of BucketSize.
			for h := range spread {
				for lo := range 4 {
					got[cuventransport.BucketSize(uint64(h)<<2|uint64(lo), minWire, limit)] += 1 / float64(total)
				}
			}
			if len(got) != len(want) {
				t.Fatalf("limit %d minWire %d: draw %v, BucketSize %v", limit, minWire, want, got)
			}
			for _, a := range want {
				if math.Abs(got[a.Size]-a.P) > 1e-12 {
					t.Fatalf("limit %d minWire %d: draw %v, BucketSize %v", limit, minWire, want, got)
				}
			}
		}
	}
}

func TestAlphabet(t *testing.T) {
	for _, limit := range gateLimits {
		a := Alphabet(limit)
		if a[0] != 96 || a[len(a)-1] != limit || !slices.IsSorted(a) {
			t.Fatalf("limit %d: alphabet %v", limit, a)
		}
		for _, d := range DrawClasses(limit) {
			if !slices.Contains(a, d) {
				t.Fatalf("limit %d: bucket %d missing", limit, d)
			}
			sup := Support(d, limit)
			if sup[0] != d || sup[len(sup)-1] != limit {
				t.Fatalf("limit %d draw %d: support %v", limit, d, sup)
			}
		}
	}
}

func TestEvaluateHandComputed(t *testing.T) {
	// 143 and 191 share one draw distribution: default padding hides which.
	r, err := Evaluate(Prior{{143, 1}, {191, 1}}, Identity(1452))
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(r.HT-1) > 1e-12 || r.ID > 1e-12 || math.Abs(r.GuessD-0.5) > 1e-12 {
		t.Fatalf("same bucket: %+v", r)
	}
	// 100 draws {128, 192}, 200 draws {256, 384}: fully revealed.
	r, _ = Evaluate(Prior{{100, 1}, {200, 1}}, Identity(1452))
	if math.Abs(r.ID-1) > 1e-12 || math.Abs(r.GuessD-1) > 1e-12 {
		t.Fatalf("disjoint: %+v", r)
	}
	// Padding: 100 -> 0.75*128 + 0.25*192 = 144, 200 -> 0.75*256 + 0.25*384 = 288.
	if want := (144 + 288 - 300.0) / 300; math.Abs(r.PadD-want) > 1e-12 {
		t.Fatalf("PadD %v, want %v", r.PadD, want)
	}
	// A channel sending both draws of 100 and 200 to 1452 hides everything.
	all := Channel{Limit: 1452, Rows: map[int][]Atom{}}
	for _, d := range []int{128, 192, 256, 384} {
		all.Rows[d] = []Atom{{1452, 1}}
	}
	r, _ = Evaluate(Prior{{100, 1}, {200, 1}}, all)
	if r.IW > 1e-12 || math.Abs(r.GuessW-0.5) > 1e-12 {
		t.Fatalf("pad to limit: %+v", r)
	}
}

func TestValidateRejects(t *testing.T) {
	bad := []Channel{
		{Limit: 1452, Rows: map[int][]Atom{100: {{100, 1}}}},               // not a bucket
		{Limit: 1400, Rows: map[int][]Atom{1452: {{1452, 1}}}},             // above limit
		{Limit: 1452, Rows: map[int][]Atom{192: {{128, 1}}}},               // shrinks
		{Limit: 1452, Rows: map[int][]Atom{192: {{192, 0.5}}}},             // not a distribution
		{Limit: 1452, Rows: map[int][]Atom{192: {{192, math.NaN()}}}},      // NaN
		{Limit: 1452, Rows: map[int][]Atom{192: {{192, 1.5}, {256, -.5}}}}, // negative
	}
	for i, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("channel %d accepted", i)
		}
	}
}

// fixtures returns n reproducible priors: random sparse ones, dense ones,
// single-bucket ones and the lab prior's directions.
func fixtures(n int) []Prior {
	r := rand.New(rand.NewPCG(7, 11))
	out := []Prior{labUp(), priorOf(train.LabPrior(2, 60_000, cuventransport.ServerToClient))}
	for len(out) < n {
		var p Prior
		switch len(out) % 3 {
		case 0: // a few random lengths
			for range 2 + r.IntN(12) {
				p = append(p, Atom{63 + r.IntN(1390), r.Float64()})
			}
		case 1: // dense, skewed
			for s := 63; s <= 1452; s += 1 + r.IntN(40) {
				p = append(p, Atom{s, math.Pow(r.Float64(), 3)})
			}
		default: // clustered around a few bucket edges
			for range 6 {
				c := []int{96, 128, 192, 256, 384, 512, 768, 1024, 1232, 1360, 1452}[r.IntN(11)]
				p = append(p, Atom{max(c-r.IntN(20), 1), r.Float64()})
			}
		}
		out = append(out, p)
	}
	return out
}

// TestTheoremOnFixtures is the oracle's first gate: on 30 prior fixtures at
// five limits, solved channels and random channels never leak more than
// default padding (any failure is a bug).
func TestTheoremOnFixtures(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 5))
	for fi, prior := range fixtures(30) {
		for _, limit := range gateLimits {
			channels := []Channel{randomChannel(r, limit)}
			if fi%5 == 0 {
				res, err := Solve(prior, limit, Options{Lambda: 2, MaxIter: 400})
				if err != nil {
					t.Fatal(err)
				}
				channels = append(channels, res.Channel)
			}
			for _, c := range channels {
				rep, err := Evaluate(prior, c)
				if err != nil {
					t.Fatal(err)
				}
				if rep.IW > rep.ID+1e-9 {
					t.Fatalf("fixture %d limit %d: I(T;W) %.12f > I(T;D) %.12f", fi, limit, rep.IW, rep.ID)
				}
				if rep.GuessW > rep.GuessD+1e-9 {
					t.Fatalf("fixture %d limit %d: guess %.12f > default %.12f", fi, limit, rep.GuessW, rep.GuessD)
				}
			}
		}
	}
}

func randomChannel(r *rand.Rand, limit int) Channel {
	c := Channel{Limit: limit, Rows: map[int][]Atom{}}
	for _, d := range DrawClasses(limit) {
		if r.IntN(4) == 0 {
			continue // identity row
		}
		sup := Support(d, limit)
		var row []Atom
		var sum float64
		for _, w := range sup {
			if r.IntN(3) == 0 || w == d {
				p := r.Float64()
				row = append(row, Atom{w, p})
				sum += p
			}
		}
		for i := range row {
			row[i].P /= sum
		}
		c.Rows[d] = row
	}
	return c
}

// TestSameBucketPairsLoseNothing: two lengths with the same draw distribution
// are indistinguishable under default padding, and stay so under the solved
// channel (the hazard that dropped A1-E).
func TestSameBucketPairsLoseNothing(t *testing.T) {
	res, err := SolveForPadding(labUp(), 1452, 0.05, Options{})
	if err != nil {
		t.Fatal(err)
	}
	pairs := 0
	buckets := cuventransport.WireBuckets()
	lo := 1
	for _, b := range buckets {
		for _, pair := range [][2]int{{lo, b}, {lo, (lo + b) / 2}, {(lo + b) / 2, b}, {b - 1, b}} {
			if pair[0] == pair[1] {
				continue
			}
			rep, err := Evaluate(Prior{{pair[0], 1}, {pair[1], 1}}, res.Channel)
			if err != nil {
				t.Fatal(err)
			}
			if rep.ID > 1e-12 || rep.IW > 1e-9 {
				t.Fatalf("pair %v: I(T;D) %g I(T;W) %g", pair, rep.ID, rep.IW)
			}
			pairs++
		}
		lo = b + 1
	}
	t.Logf("%d same-bucket pairs, none loses information", pairs)
}

// TestLabGate solves the lab prior at five limits for +5 points of padding
// and checks the certificate, the padding target and the gain over default
// padding. The absolute figures are logged for the report.
func TestLabGate(t *testing.T) {
	prior := labUp()
	for _, limit := range gateLimits {
		res, err := SolveForPadding(prior, limit, 0.05, Options{})
		if err != nil {
			t.Fatal(err)
		}
		r := res.Report
		added := r.PadW - r.PadD
		t.Logf("limit %d: H(T) %.3f | default H(T|D) %.3f guess %.3f pad %.1f%% | U1 +5: H(T|W) %.3f guess %.3f pad %.1f%% | gap %.4f bit, lambda %.3f",
			limit, r.HT, r.HTD(), r.GuessD, 100*r.PadD, r.HTW(), r.GuessW, 100*r.PadW, res.Gap, res.Lambda)
		if res.Gap > 0.05 {
			t.Errorf("limit %d: optimality gap %.4f > 0.05 bit", limit, res.Gap)
		}
		if math.Abs(added-0.05) > 0.0011 {
			t.Errorf("limit %d: added padding %.4f, want 0.05", limit, added)
		}
		if r.HTW() < r.HTD()+0.25 {
			t.Errorf("limit %d: H(T|W) %.3f gains less than 0.25 bit over %.3f", limit, r.HTW(), r.HTD())
		}
		// DESIGN12-U1 oracle on the lab prior at <= +5 points.
		if r.HTW() < 1.60 {
			t.Errorf("limit %d: H(T|W) %.3f below the oracle's 1.60 bits", limit, r.HTW())
		}
		// KNOWN UNMET: the oracle also asks best guess <= 0.43; on this
		// repository's lab prior the optimal channel reaches about 0.463. It
		// is reported, not asserted (U1 stays EXP; DESIGN12 errata).
		if r.GuessW > 0.43 {
			t.Logf("limit %d: KNOWN UNMET GATE best guess %.3f > 0.43", limit, r.GuessW)
		}
	}
}

func TestSolveDeterministic(t *testing.T) {
	a, err := SolveForPadding(labUp(), 1350, 0.05, Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := SolveForPadding(labUp(), 1350, 0.05, Options{})
	if a.Lambda != b.Lambda || a.Objective != b.Objective || len(a.Channel.Rows) != len(b.Channel.Rows) {
		t.Fatalf("solves differ: %v %v", a.Objective, b.Objective)
	}
	for d, row := range a.Channel.Rows {
		if !slices.Equal(row, b.Channel.Rows[d]) {
			t.Fatalf("row %d differs", d)
		}
	}
}

func TestSolveRejects(t *testing.T) {
	if _, err := Solve(labUp(), 1452, Options{Lambda: -1}); err == nil {
		t.Error("negative lambda accepted")
	}
	if _, err := Solve(labUp(), 1500, Options{Lambda: 1}); err == nil {
		t.Error("limit above 1452 accepted")
	}
	if _, err := Solve(Prior{{100, 0}}, 1452, Options{Lambda: 1}); err == nil {
		t.Error("empty prior accepted")
	}
	if _, err := SolveForPadding(labUp(), 1452, math.NaN(), Options{}); err == nil {
		t.Error("NaN padding accepted")
	}
}

// TestWorstCasePriorSearch is the regression search for a prior on which a
// solved channel leaks more than default padding: random restarts followed
// by coordinate moves that increase I(T;W) - I(T;D). By the theorem it must
// find none.
func TestWorstCasePriorSearch(t *testing.T) {
	res, err := SolveForPadding(labUp(), 1400, 0.05, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(13, 17))
	restarts := 200
	if testing.Short() {
		restarts = 20
	}
	worst := math.Inf(-1)
	for range restarts {
		p := make(Prior, 2+r.IntN(5))
		for i := range p {
			p[i] = Atom{1 + r.IntN(1400), 0.1 + r.Float64()}
		}
		diff := func(p Prior) float64 {
			rep, err := Evaluate(p, res.Channel)
			if err != nil {
				t.Fatal(err)
			}
			return rep.IW - rep.ID
		}
		cur := diff(p)
		for range 30 {
			q := slices.Clone(p)
			i := r.IntN(len(q))
			if r.IntN(2) == 0 {
				q[i].Size = min(max(q[i].Size+r.IntN(129)-64, 1), 1400)
			} else {
				q[i].P *= math.Exp(r.NormFloat64())
			}
			if v := diff(q); v > cur {
				p, cur = q, v
			}
		}
		worst = max(worst, cur)
	}
	if worst > 1e-9 {
		t.Fatalf("found a prior where the channel leaks %.3g bit more than default padding", worst)
	}
	t.Logf("largest I(T;W) - I(T;D) found: %.3g bit", worst)
}
