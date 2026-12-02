package meter

import (
	"go/build"
	"math"
	mathrand "math/rand/v2"
	"slices"
	"testing"
	"unsafe"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
	"github.com/yujielab/cuven-vpn/core/shaping/channel/solve"
)

func TestClasses(t *testing.T) {
	seen := map[int]bool{}
	for _, w := range channel.Alphabet(1452) {
		seen[wireClass(w)] = true
	}
	for _, limit := range solve.GridLimits {
		for _, w := range channel.Alphabet(limit) {
			if c := wireClass(w); c == wireClasses-1 {
				t.Fatalf("alphabet value %d of limit %d in the overflow class", w, limit)
			}
		}
	}
	if len(seen) != len(channel.Alphabet(1452)) {
		t.Fatalf("alphabet of 1452 shares classes: %d classes for %d values", len(seen), len(channel.Alphabet(1452)))
	}
	for _, b := range cuventransport.WireBuckets() {
		if drawClass(b) == drawClasses-1 {
			t.Fatalf("bucket %d unclassified", b)
		}
	}
	if lengthClass(1) != 0 || lengthClass(1452) != Classes-1 || lengthClass(80) != 1 {
		t.Fatal("length classes")
	}
}

func TestSize(t *testing.T) {
	if s := unsafe.Sizeof(Meter{}); s > 4096 {
		t.Fatalf("meter is %d bytes", s)
	}
}

// TestOracle feeds a million envelopes drawn from the lab prior through the
// built-in channel and compares the meter with the exact H(class | W) and
// H(class | D) computed from the channel's rows: within 0.03 bit.
func TestOracle(t *testing.T) {
	f, _, err := channel.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	tb := f.Tables[len(f.Tables)-1] // 1452
	rows := map[int]channel.Row{}
	for _, r := range tb.Rows {
		rows[r.Draw] = r
	}
	prior := testPrior()
	sizes := make([]int, 0, len(prior))
	for s := range prior {
		sizes = append(sizes, s)
	}
	slices.Sort(sizes)
	// Exact joint over (class, W) and (class, D).
	jw := map[[2]int]float64{}
	jd := map[[2]int]float64{}
	for _, s := range sizes {
		c := lengthClass(s)
		for _, d := range solve.Draw(s, 1452) {
			jd[[2]int{c, drawClass(d.Size)}] += prior[s] * d.P
			r, ok := rows[d.Size]
			if !ok {
				jw[[2]int{c, wireClass(d.Size)}] += prior[s] * d.P
				continue
			}
			for i, w := range r.Sizes {
				jw[[2]int{c, wireClass(w)}] += prior[s] * d.P * float64(r.Weights[i]) / channel.WeightTotal
			}
		}
	}
	exactW, exactD := condEntropy(jw), condEntropy(jd)

	// The exact value assumes every output the table draws is sent, so the
	// budget runs at its largest rate here and must refuse nothing.
	f.BetaBP = channel.MaxBetaBP
	p, err := channel.New(f)
	if err != nil {
		t.Fatal(err)
	}
	// Sample true lengths from the prior (inverse CDF).
	cdf := make([]float64, len(sizes))
	var acc float64
	for i, s := range sizes {
		acc += prior[s]
		cdf[i] = acc
	}
	r := mathrand.New(mathrand.NewPCG(1, 2))
	var m Meter
	for range 1_000_000 {
		i, _ := slices.BinarySearch(cdf, r.Float64()*acc)
		tl := sizes[min(i, len(sizes)-1)]
		d, w := p.DrawAndChoose(cuventransport.ClientToServer, tl, 1452)
		m.Record(tl, d, w)
	}
	t.Logf("policy stats %+v", p.Stats())
	e := m.Estimate()
	t.Logf("exact H(class|W) %.4f, meter [%.4f, %.4f]; exact H(class|D) %.4f, meter [%.4f, %.4f]; padding %.3f (default %.3f)",
		exactW, e.WireLow, e.WireHigh, exactD, e.DefaultLow, e.DefaultHigh, e.Padding, e.DefaultPadding)
	if p.Stats().BudgetEmpty != 0 {
		t.Fatal("the budget refused outputs; the exact comparison does not apply")
	}
	if !e.Shown || math.Abs(e.WireLow-exactW) > 0.03 || math.Abs(e.DefaultLow-exactD) > 0.03 {
		t.Fatal("meter differs from the exact value by more than 0.03 bit")
	}
	if e.WireLow < e.DefaultLow {
		t.Fatal("the channel shows less uncertainty than default padding")
	}
}

func condEntropy(j map[[2]int]float64) float64 {
	cols := map[int]float64{}
	var hj float64
	for k, v := range j {
		cols[k[1]] += v
		if v > 0 {
			hj -= v * math.Log2(v)
		}
	}
	var hx float64
	for _, v := range cols {
		if v > 0 {
			hx -= v * math.Log2(v)
		}
	}
	return hj - hx
}

func TestRecordRejectsAndResets(t *testing.T) {
	var m Meter
	m.Record(0, 96, 96)
	m.Record(100, 96, 128) // draw below the true length
	m.Record(100, 128, 96) // wire below the draw
	if m.Estimate().N != 0 {
		t.Fatal("invalid records counted")
	}
	for range 70000 { // forces a halving
		m.Record(100, 128, 128)
	}
	if e := m.Estimate(); e.N != 70000 || e.WireLow != 0 {
		t.Fatalf("%+v", e)
	}
	m.Reset()
	if e := m.Estimate(); e.N != 0 || e.Shown {
		t.Fatalf("after reset %+v", e)
	}
}

// TestNoIO: the meter imports nothing that could persist or send.
func TestNoIO(t *testing.T) {
	p, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range p.Imports {
		if imp != "math" && imp != "sync" {
			t.Fatalf("meter imports %s", imp)
		}
	}
}

func BenchmarkRecord(b *testing.B) {
	var m Meter
	for b.Loop() {
		m.Record(700, 768, 768)
	}
}

// testPrior is a fixed upstream-like prior: acknowledgement-sized envelopes,
// full packets and a spread in between. (The lab prior lives in
// shaping/train, which imports shaping, which imports this package.)
func testPrior() map[int]float64 {
	p := map[int]float64{}
	for s := 79; s <= 1359; s++ {
		p[s] = 0.2 / 1281
	}
	for _, s := range []int{79, 99, 119, 127} {
		p[s] += 0.12
	}
	p[1359] += 0.2
	p[195] += 0.08
	p[600] += 0.04
	return p
}
