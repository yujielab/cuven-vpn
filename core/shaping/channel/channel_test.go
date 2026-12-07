package channel

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"testing"
	"unsafe"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func builtin(t testing.TB) (*File, []byte) {
	t.Helper()
	f, data, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return f, data
}

func TestBuiltinParses(t *testing.T) {
	f, data := builtin(t)
	again, err := f.Encode()
	if err != nil || !bytes.Equal(again, data) {
		t.Fatalf("re-encode differs: %v", err)
	}
	if f.BetaBP != 595 || len(f.Tables) != 8 {
		t.Fatalf("beta %d, %d tables", f.BetaBP, len(f.Tables))
	}
	if len(data) > MaxFileSize {
		t.Fatalf("%d bytes", len(data))
	}
	t.Logf("built-in: %d bytes, digest %x", len(data), Digest(data))
}

// reseal recomputes the trailing digest after a test edits the body.
func reseal(data []byte) []byte {
	body := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(body)
	return append(slices.Clone(body), sum[:]...)
}

func TestParseRejects(t *testing.T) {
	_, data := builtin(t)
	mutate := func(fn func(b []byte) []byte) []byte { return fn(slices.Clone(data)) }
	// Offsets: magic 0-3, version 4, beta 5-6, count 7, first table limit 8-9,
	// unit 10, rows 11, first row draw 12-13, size count 14-15, then pairs.
	cases := map[string][]byte{
		"empty":     nil,
		"magic":     mutate(func(b []byte) []byte { b[0] = 'X'; return reseal(b) }),
		"digest":    mutate(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }),
		"version":   mutate(func(b []byte) []byte { b[4] = 2; return reseal(b) }),
		"beta":      mutate(func(b []byte) []byte { binary.BigEndian.PutUint16(b[5:], 1201); return reseal(b) }),
		"unit":      mutate(func(b []byte) []byte { b[10] = 7; return reseal(b) }),
		"limit":     mutate(func(b []byte) []byte { binary.BigEndian.PutUint16(b[8:], 1500); return reseal(b) }),
		"draw":      mutate(func(b []byte) []byte { binary.BigEndian.PutUint16(b[12:], 100); return reseal(b) }),
		"shrink":    mutate(func(b []byte) []byte { binary.BigEndian.PutUint16(b[16:], 64); return reseal(b) }),
		"offgrid":   mutate(func(b []byte) []byte { binary.BigEndian.PutUint16(b[16:], 129); return reseal(b) }),
		"weights":   mutate(func(b []byte) []byte { binary.BigEndian.PutUint16(b[18:], 1); return reseal(b) }),
		"truncated": mutate(func(b []byte) []byte { return reseal(b[:len(b)-sha256.Size-3]) }),
		"trailing":  mutate(func(b []byte) []byte { return reseal(append(b[:len(b)-sha256.Size], 0)) }),
		"oversize":  make([]byte, MaxFileSize+1),
	}
	for name, b := range cases {
		if _, err := Parse(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateBounds(t *testing.T) {
	row := Row{Draw: 192, Sizes: []int{192, 256}, Weights: []uint32{WeightTotal / 2, WeightTotal / 2}}
	good := File{BetaBP: 400, Tables: []Table{{Limit: 1452, Rows: []Row{row}}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	many := File{BetaBP: 400}
	for i := range MaxTables + 1 {
		many.Tables = append(many.Tables, Table{Limit: 1000 + 40*i, Rows: []Row{row}})
	}
	bad := []File{
		{BetaBP: -1, Tables: good.Tables},
		{BetaBP: 400},
		many,
		{BetaBP: 400, Tables: []Table{{Limit: 1452, Rows: []Row{row}}, {Limit: 1400, Rows: []Row{row}}}},
		{BetaBP: 400, Tables: []Table{{Limit: 1452, Rows: []Row{row, row}}}},
		{BetaBP: 400, Tables: []Table{{Limit: 1452, Rows: []Row{{Draw: 192, Sizes: []int{256, 192}, Weights: []uint32{WeightTotal / 2, WeightTotal / 2}}}}}},
		{BetaBP: 400, Tables: []Table{{Limit: 1452, Rows: []Row{{Draw: 192, Sizes: []int{192}, Weights: []uint32{0}}}}}},
		{BetaBP: 400, Tables: []Table{{Limit: 200, Rows: []Row{{Draw: 192, Sizes: []int{256}, Weights: []uint32{WeightTotal}}}}}},
	}
	for i, f := range bad {
		if err := f.Validate(); err == nil {
			t.Errorf("file %d accepted", i)
		}
	}
}

// TestAliasExact enumerates every column and threshold: the sampled
// distribution is exactly the row's weights.
func TestAliasExact(t *testing.T) {
	f, _ := builtin(t)
	rows := []Row{
		{Draw: 96, Sizes: []int{96, 128, 192}, Weights: []uint32{1, WeightTotal - 2, 1}},
		{Draw: 192, Sizes: []int{192}, Weights: []uint32{WeightTotal}},
	}
	for _, tb := range f.Tables {
		rows = append(rows, tb.Rows...)
	}
	for _, r := range rows {
		a := compile(r)
		n := uint64(len(a.sizes))
		got := map[int]uint64{} // in units of 1/(n * WeightTotal)
		for col := range n {
			got[int(a.sizes[col])] += uint64(a.prob[col])
			got[int(a.sizes[a.other[col]])] += WeightTotal - uint64(a.prob[col])
		}
		for i, s := range r.Sizes {
			if got[s] != uint64(r.Weights[i])*n {
				t.Fatalf("row %d size %d: %d of %d, want %d", r.Draw, s, got[s], n*WeightTotal, uint64(r.Weights[i])*n)
			}
		}
		// The sampler maps the top 32 bits to the column and the low 16 to
		// the threshold.
		for col := range n {
			x := ((col<<32 + n - 1) / n) << 32
			if s := a.sample(x); s != int(a.sizes[col]) && a.prob[col] > 0 {
				t.Fatalf("row %d column %d: sampled %d", r.Draw, col, s)
			}
		}
	}
}

func seeded(t testing.TB, f *File) *Policy {
	t.Helper()
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	return newPolicy(f, [32]byte{1})
}

func TestChooseBounds(t *testing.T) {
	f, _ := builtin(t)
	p := seeded(t, f)
	for _, limit := range []int{1000, 1232, 1290, 1452} {
		for minWire := 48; minWire <= limit; minWire += 7 {
			for range 4 {
				w := p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, minWire, limit)
				if w < minWire || w > limit {
					t.Fatalf("minWire %d limit %d: %d", minWire, limit, w)
				}
			}
		}
		if limit < 1232 {
			if s := p.Stats(); s.Draws != 0 {
				t.Fatalf("limit %d below the grid used a table", limit)
			}
		}
	}
	if w := p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 500, 400); w != 500 {
		t.Fatalf("no room: %d", w)
	}
}

// TestChooseNeverShrinks checks w >= d and w is in the table's support.
func TestChooseNeverShrinks(t *testing.T) {
	f, _ := builtin(t)
	p := seeded(t, f)
	for _, d := range append(cuventransport.WireBuckets(), 100, 1300, 1451) {
		for range 2000 {
			w := p.Choose(cuventransport.ClientToServer, d, 1452)
			if w < d || w > 1452 {
				t.Fatalf("draw %d gave %d", d, w)
			}
			if !slices.Contains(cuventransport.WireBuckets(), d) && w != d {
				t.Fatalf("non-bucket draw %d changed to %d", d, w)
			}
		}
	}
}

func TestLowDataModeAndInvalidDirection(t *testing.T) {
	f, _ := builtin(t)
	p := seeded(t, f)
	p.SetLowDataMode(true)
	for range 1000 {
		if w := p.Choose(cuventransport.ClientToServer, 96, 1452); w != 96 {
			t.Fatalf("low data mode lengthened to %d", w)
		}
	}
	p.SetLowDataMode(false)
	if w := p.Choose(cuventransport.Direction(2), 96, 1452); w != 96 {
		t.Fatal("invalid direction lengthened")
	}
}

// TestBudget: with beta 0 a direction spends its initial depth and then
// returns the draw; the budget never goes negative.
func TestBudget(t *testing.T) {
	always := File{BetaBP: 0, Tables: []Table{{Limit: 1452, Rows: []Row{
		{Draw: 96, Sizes: []int{1452}, Weights: []uint32{WeightTotal}},
	}}}}
	p := seeded(t, &always)
	lengthened := 0
	for range 100 {
		if p.Choose(cuventransport.ClientToServer, 96, 1452) == 1452 {
			lengthened++
		}
	}
	if want := BudgetDepth / (1452 - 96); lengthened != want {
		t.Fatalf("lengthened %d times, want %d", lengthened, want)
	}
	if s := p.Stats(); s.BudgetEmpty != uint64(100-lengthened) || p.credit[0] < 0 {
		t.Fatalf("stats %+v credit %d", s, p.credit[0])
	}
	// The other direction has its own budget.
	if p.Choose(cuventransport.ServerToClient, 96, 1452) != 1452 {
		t.Fatal("downstream budget shared with upstream")
	}
	// Earned at beta of the draws: 4 % of 96 bytes per draw.
	always.BetaBP = 400
	p = seeded(t, &always)
	p.credit[0] = 0
	n := 0
	for range 2000 {
		if p.Choose(cuventransport.ClientToServer, 96, 1452) == 1452 {
			n++
		}
	}
	if want := 2000 * 96 * 4 / 100 / (1452 - 96); n < want-1 || n > want+1 {
		t.Fatalf("lengthened %d, want about %d", n, want)
	}
	// An expensive path halves the rate.
	p = seeded(t, &always)
	p.credit[0] = 0
	p.SetExpensivePath(true)
	m := 0
	for range 2000 {
		if p.Choose(cuventransport.ClientToServer, 96, 1452) == 1452 {
			m++
		}
	}
	if m > n/2+1 {
		t.Fatalf("expensive path lengthened %d, cheap %d", m, n)
	}
}

// TestIsolation is the structural form of the theorem: two traffic
// sequences with equal default draws, seed and switches produce equal wire
// sizes, budget included. Choose has no parameter through which a true
// length or kind could enter; this checks that its state does not either.
func TestIsolation(t *testing.T) {
	f, _ := builtin(t)
	a, b := seeded(t, f), seeded(t, f)
	// Pairs of true lengths with the same draw distribution, and one random
	// word per envelope shared by both runs.
	pairs := [][2]int{{49, 96}, {97, 128}, {150, 191}, {200, 256}, {300, 384}, {1300, 1359}, {1361, 1452}}
	x := uint64(0x9e3779b97f4a7c15)
	for i := range 20000 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		pr := pairs[i%len(pairs)]
		da := cuventransport.BucketSize(x, pr[0], 1452)
		db := cuventransport.BucketSize(x, pr[1], 1452)
		if da != db {
			t.Fatalf("pair %v draws differ: %d %d", pr, da, db)
		}
		if wa, wb := a.Choose(cuventransport.ClientToServer, da, 1452), b.Choose(cuventransport.ClientToServer, db, 1452); wa != wb {
			t.Fatalf("envelope %d: %d != %d", i, wa, wb)
		}
	}
	if a.credit != b.credit || a.Stats() != b.Stats() {
		t.Fatal("budgets diverged")
	}
}

func TestQuantize(t *testing.T) {
	r, err := Quantize(192, []int{192, 256, 384, 512}, []float64{0.5, 0.3, 0.2, 1e-9})
	if err != nil {
		t.Fatal(err)
	}
	var sum uint32
	for _, w := range r.Weights {
		sum += w
	}
	if sum != WeightTotal || len(r.Sizes) != 3 || r.Sizes[2] != 384 {
		t.Fatalf("%+v", r)
	}
	if _, err := Quantize(192, []int{192}, []float64{-1}); err == nil {
		t.Fatal("negative accepted")
	}
}

func TestNoAllocs(t *testing.T) {
	f, _ := builtin(t)
	p := seeded(t, f)
	p.SetFloor(true)
	for _, c := range [][2]int{{100, 1452}, {1370, 1402}} { // bucket draw; non-bucket draw mapped to the limit
		if n := testing.AllocsPerRun(1000, func() { p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, c[0], c[1]) }); n != 0 {
			t.Fatalf("TargetSize(%d, %d) with the floor allocates %v", c[0], c[1], n)
		}
	}
	if n := testing.AllocsPerRun(1000, func() { p.Choose(cuventransport.ClientToServer, 128, 1452) }); n != 0 {
		t.Fatalf("Choose allocates %v", n)
	}
	if n := testing.AllocsPerRun(1000, func() { p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, 1452) }); n != 0 {
		t.Fatalf("TargetSize allocates %v", n)
	}
}

func BenchmarkChoose(b *testing.B) {
	f, _ := builtin(b)
	p := seeded(b, f)
	for b.Loop() {
		p.Choose(cuventransport.ClientToServer, 128, 1452)
	}
}

func BenchmarkTargetSizeFloor(b *testing.B) {
	f, _ := builtin(b)
	p := seeded(b, f)
	p.SetFloor(true)
	for b.Loop() {
		p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 1370, 1402)
	}
}

func BenchmarkTargetSize(b *testing.B) {
	f, _ := builtin(b)
	p := seeded(b, f)
	for b.Loop() {
		p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, 1452)
	}
}

func FuzzParse(f *testing.F) {
	_, data := builtin(f)
	f.Add(data)
	f.Add(data[:40])
	f.Fuzz(func(t *testing.T, b []byte) {
		file, err := Parse(b)
		if err != nil {
			// Also try with a corrected digest so the fuzzer reaches the
			// structural checks.
			if len(b) < sha256.Size {
				return
			}
			if file, err = Parse(reseal(b)); err != nil {
				return
			}
		}
		if err := file.Validate(); err != nil {
			t.Fatalf("parsed file fails validation: %v", err)
		}
		p := newPolicy(file, [32]byte{})
		for _, d := range cuventransport.WireBuckets() {
			if w := p.Choose(cuventransport.ClientToServer, d, 1452); w < d || w > 1452 {
				t.Fatalf("draw %d gave %d", d, w)
			}
		}
	})
}

// TestSessions: sessions over shared tables keep their own budgets and stay
// small (U6: per-session state <= 128 bytes).
func TestSessions(t *testing.T) {
	f, _, err := BuiltinDown()
	if err != nil {
		t.Fatal(err)
	}
	tb := compileSeeded(f, [32]byte{2})
	a, b := tb.NewSession(), tb.NewSession()
	a.credit[1] = 0
	a.Choose(cuventransport.ServerToClient, 96, 1452)
	if b.credit[1] != BudgetDepth*10000 {
		t.Fatal("sessions share a budget")
	}
	if s := unsafe.Sizeof(Policy{}); s > 64 {
		t.Fatalf("a session is %d bytes", s)
	}
}

// TestFullEnvelopeEarnsLikeAnyDraw is the P1 regression: an envelope that
// fills the limit (T = maxWire) and a shorter one with the same draw must
// leave the same budget and counters.
func TestFullEnvelopeEarnsLikeAnyDraw(t *testing.T) {
	f, _ := builtin(t)
	a, b := seeded(t, f), seeded(t, f)
	a.credit[0], b.credit[0] = 0, 0
	for range 400 {
		da, wa := a.DrawAndChoose(cuventransport.ClientToServer, 1452, 1452)
		db, wb := b.DrawAndChoose(cuventransport.ClientToServer, 1400, 1452)
		if da != db || wa != wb {
			t.Fatalf("draws %d/%d, sizes %d/%d", da, db, wa, wb)
		}
	}
	if a.credit != b.credit || a.Stats() != b.Stats() {
		t.Fatalf("budgets differ: %v vs %v, %+v vs %+v", a.credit, b.credit, a.Stats(), b.Stats())
	}
}

// TestIsolationThroughDrawAndChoose: true-length sequences whose default
// draws coincide (same random words, true lengths in the same draw class,
// including T == maxWire) give equal wire sizes and budgets.
func TestIsolationThroughDrawAndChoose(t *testing.T) {
	f, _ := builtin(t)
	a, b := seeded(t, f), seeded(t, f)
	pairs := [][2]int{{49, 96}, {97, 128}, {150, 191}, {200, 256}, {1300, 1359}, {1361, 1452}, {1400, 1452}, {1452, 1452}}
	limits := []int{1452, 1452, 1452, 1452, 1452, 1452, 1452, 1452}
	for i := range 20000 {
		pr := pairs[i%len(pairs)]
		da, wa := a.DrawAndChoose(cuventransport.ClientToServer, pr[0], limits[i%len(limits)])
		db, wb := b.DrawAndChoose(cuventransport.ClientToServer, pr[1], limits[i%len(limits)])
		if da != db || wa != wb {
			t.Fatalf("envelope %d (%v): draws %d/%d, sizes %d/%d", i, pr, da, db, wa, wb)
		}
	}
	if a.credit != b.credit || a.Stats() != b.Stats() {
		t.Fatal("budgets diverged")
	}
}

// BenchmarkSharedTablesParallel measures relay sessions contending on the
// one Tables mutex (U6 CPU line: <= 3 % of a core per 100 Mbit/s, about
// 8,600 full envelopes per second).
func BenchmarkSharedTablesParallel(b *testing.B) {
	f, _, _ := BuiltinDown()
	tb := compileSeeded(f, [32]byte{3})
	b.RunParallel(func(pb *testing.PB) {
		p := tb.NewSession()
		for pb.Next() {
			p.TargetSize(cuventransport.ServerToClient, cuventransport.Data, 1300, 1452)
		}
	})
}

// TestFloorDraw: buckets and draws at or above the limit stay; everything
// else becomes the limit.
func TestFloorDraw(t *testing.T) {
	buckets := cuventransport.WireBuckets()
	for limit := 1; limit <= cuventransport.MaxDatagramSize; limit++ {
		for d := 1; d <= cuventransport.MaxDatagramSize; d++ {
			want := limit
			if d >= limit || slices.Contains(buckets, d) {
				want = d
			}
			if got := FloorDraw(d, limit); got != want {
				t.Fatalf("FloorDraw(%d, %d) = %d, want %d", d, limit, got, want)
			}
		}
	}
}

// TestFloorEveryLimit: with the floor on, for every limit in [48, 1452] and
// every length, no size is below the bucket floor and none with room is
// unpadded, in both directions and with the budget drained or not.
func TestFloorEveryLimit(t *testing.T) {
	f, _ := builtin(t)
	for _, drained := range []bool{false, true} {
		p := seeded(t, f)
		p.SetFloor(true)
		for limit := 48; limit <= cuventransport.MaxDatagramSize; limit++ {
			for minWire := 48; minWire <= limit; minWire++ {
				if drained {
					p.credit = [2]int64{}
				}
				floor := minWire
				for _, b := range cuventransport.WireBuckets() {
					if b >= minWire && b <= limit {
						floor = b
						break
					}
				}
				if floor == minWire && minWire < limit && !slices.Contains(cuventransport.WireBuckets(), minWire) {
					floor = limit
				}
				dir := cuventransport.Direction(minWire & 1)
				_, w := p.DrawAndChoose(dir, minWire, limit)
				if w < floor || w > limit {
					t.Fatalf("limit %d minWire %d: %d outside [%d, %d]", limit, minWire, w, floor, limit)
				}
			}
		}
	}
}
