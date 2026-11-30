package feature

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

func TestBinAndFeasible(t *testing.T) {
	bounds := []int{100, 200, 1451, 1452}
	for _, test := range []struct{ size, bin int }{
		{-5, 0}, {0, 0}, {1, 0}, {100, 0}, {101, 1}, {200, 1}, {201, 2}, {1451, 2}, {1452, 3}, {9000, 3},
	} {
		if got := Bin(bounds, test.size); got != test.bin {
			t.Errorf("Bin(%d) = %d, want %d", test.size, got, test.bin)
		}
	}
	if lo, hi, ok := Feasible(bounds, 1, 150, 1000); !ok || lo != 150 || hi != 200 {
		t.Fatalf("Feasible(1) = %d, %d, %v", lo, hi, ok)
	}
	if lo, hi, ok := Feasible(bounds, 3, 150, 1452); !ok || lo != 1452 || hi != 1452 {
		t.Fatalf("Feasible(3) = %d, %d, %v", lo, hi, ok)
	}
	if _, _, ok := Feasible(bounds, 3, 150, 1451); ok {
		t.Fatal("bin above maxWire reported feasible")
	}
	if _, _, ok := Feasible(bounds, 0, 150, 1451); ok {
		t.Fatal("bin below minWire reported feasible")
	}
}

func TestInterArrivalClass(t *testing.T) {
	if InterArrivalClass(0, true) != InterArrivalBuckets-1 {
		t.Fatal("first envelope must use the last class")
	}
	previous := -1
	for _, d := range []time.Duration{-time.Second, 0, 99 * time.Microsecond, time.Millisecond, 4 * time.Millisecond,
		19 * time.Millisecond, 99 * time.Millisecond, 499 * time.Millisecond, 2 * time.Second, time.Hour} {
		class := InterArrivalClass(d, false)
		if class < 0 || class >= InterArrivalBuckets || class < previous {
			t.Fatalf("InterArrivalClass(%v) = %d after %d", d, class, previous)
		}
		previous = class
	}
	if previous != InterArrivalBuckets-1 {
		t.Fatal("long gaps must reach the last class")
	}
}

func TestHistoryAndEncode(t *testing.T) {
	var h History
	for bin := range 6 {
		h.Push(bin)
	}
	if h != (History{6, 5, 4, 3}) {
		t.Fatalf("history = %v", h)
	}
	k := 10
	x := make([]float64, InputSize(k))
	Encode(x, k, 3, 1, 2, &h, 5)
	sum := 0.0
	for _, v := range x {
		sum += v
	}
	if x[3] != 1 || x[DirectionOffset(k)+1] != 1 || x[KindOffset(k)+1] != 1 || x[InterArrivalOffset(k)+5] != 1 ||
		x[HistoryOffset(k)] != 0.6 || x[HistoryOffset(k)+3] != 0.3 || math.Abs(sum-(4+1.8)) > 1e-12 {
		t.Fatalf("encoding = %v", x)
	}
	Encode(x, k, 0, 0, 9, &History{}, 0)
	for i := KindOffset(k); i < HistoryOffset(k); i++ {
		if x[i] != 0 {
			t.Fatal("an invalid kind must not set a kind input")
		}
	}
}

func TestUniformAndUnit(t *testing.T) {
	src := rand.NewChaCha8([32]byte{1})
	seen := make([]int, 7)
	for range 7000 {
		v := Uniform(src, 7)
		if v >= 7 {
			t.Fatalf("Uniform returned %d", v)
		}
		seen[v]++
		if u := Unit(src); u < 0 || u >= 1 {
			t.Fatalf("Unit returned %v", u)
		}
	}
	for v, n := range seen {
		if n < 800 || n > 1200 {
			t.Fatalf("value %d drawn %d times of 7000", v, n)
		}
	}
	if Uniform(src, 1) != 0 {
		t.Fatal("Uniform(1) must be 0")
	}
}

func TestDraw(t *testing.T) {
	bounds := []int{100, 200, 300, 1452}
	scores := []float64{0, 0, 50, 0}
	weights := make([]float64, len(bounds))
	src := rand.NewChaCha8([32]byte{2})
	for range 1000 {
		s, ok := Draw(bounds, scores, weights, src, 150, 1452)
		if !ok || s.First != 1 || s.Last != 3 || s.Size < 150 || s.Size > 1452 {
			t.Fatalf("Draw = %+v, %v", s, ok)
		}
		lo, hi, _ := Feasible(bounds, s.Bin, 150, 1452)
		if s.Size < lo || s.Size > hi {
			t.Fatalf("size %d outside bin %d", s.Size, s.Bin)
		}
	}
	// A dominant score is almost always chosen.
	hits := 0
	for range 1000 {
		if s, _ := Draw(bounds, scores, weights, src, 150, 1452); s.Bin == 2 {
			hits++
		}
	}
	if hits < 990 {
		t.Fatalf("dominant bin chosen %d of 1000 times", hits)
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, ok := Draw(bounds, []float64{0, bad, 0, 0}, weights, src, 150, 1452); ok {
			t.Fatalf("Draw accepted score %v", bad)
		}
	}
	// A non-finite score outside the feasible range is ignored.
	if _, ok := Draw(bounds, []float64{math.NaN(), 0, 0, 0}, weights, src, 150, 1452); !ok {
		t.Fatal("Draw rejected an infeasible bin's score")
	}
}
