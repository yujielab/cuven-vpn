package release

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/tinynn"
)

// randomPolicy is a structurally valid release model with random weights:
// the properties below must hold for any policy.
func randomPolicy(t testing.TB, seed uint64, inputs int) *tinynn.Model {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, seed))
	hidden := 12
	m := &tinynn.Model{Site: tinynn.SiteRelease}
	sizes := []int{inputs, hidden, Slots + 1}
	for l := range 2 {
		in, out := sizes[l], sizes[l+1]
		layer := tinynn.Layer{In: in, Out: out, Act: tinynn.ReLU, Shift: 8}
		if l == 1 {
			layer.Act = tinynn.Linear
		}
		for range in * out {
			layer.Weights = append(layer.Weights, int16(r.IntN(2049)-1024))
		}
		for range out {
			layer.Biases = append(layer.Biases, int32(r.IntN(1<<16)-1<<15))
		}
		m.Layers = append(m.Layers, layer)
	}
	for range inputs {
		m.Box.Lo = append(m.Box.Lo, 0)
		m.Box.Hi = append(m.Box.Hi, 15*16)
	}
	lo, hi := m.Bounds()
	for i := range lo {
		m.OutLo = append(m.OutLo, int32(lo[i]))
		m.OutHi = append(m.OutHi, int32(hi[i]))
	}
	sc := m.NewScratch()
	for k := range tinynn.MinSelfTests {
		x := make([]int16, inputs)
		for i := range x {
			x[i] = int16((k * (i + 3) % 16) * 16)
		}
		want := make([]int32, Slots+1)
		m.InferDense(sc, x, want)
		m.Tests = append(m.Tests, tinynn.SelfTest{Dense: x, Want: want})
	}
	data, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := tinynn.Load(data, tinynn.SiteRelease)
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

// arrivals returns bursty arrivals: keystroke-like sparse gaps and bulk
// bursts.
func arrivals(r *rand.Rand, n int) []time.Time {
	t := time.Unix(1000, 0)
	out := make([]time.Time, n)
	for i := range out {
		switch r.IntN(4) {
		case 0:
			t = t.Add(time.Duration(r.IntN(300)) * time.Millisecond)
		case 1:
			t = t.Add(time.Duration(r.IntN(5000)) * time.Microsecond)
		default:
			t = t.Add(time.Duration(r.IntN(200)) * time.Microsecond)
		}
		out[i] = t
	}
	return out
}

// TestProvableProperties: for random policies, every release is at or after
// today's draw with the same U_i, at most arrival + Max, and in order.
func TestProvableProperties(t *testing.T) {
	for seed := range uint64(8) {
		policy := randomPolicy(t, seed, InputsP)
		s := New(Provable, policy, rand.New(rand.NewPCG(seed, 1)), rand.New(rand.NewPCG(seed, 2)))
		jitter := rand.New(rand.NewPCG(seed, 1)) // replays the U_i
		var prev time.Time
		targeted := 0
		for _, a := range arrivals(rand.New(rand.NewPCG(seed, 3)), 20000) {
			u := uniform(jitter, 0, Max)
			at := s.Release(a, 0)
			if at.Before(a.Add(u)) {
				t.Fatalf("seed %d: released %v before today's draw %v", seed, at, a.Add(u))
			}
			if at.After(a.Add(Max)) {
				t.Fatalf("seed %d: released %v after the cap %v", seed, at.Sub(a), Max)
			}
			if at.Before(prev) {
				t.Fatal("order broken")
			}
			if base := later(a.Add(u), prev); at.After(base) {
				targeted++
			}
			prev = at
		}
		if s.Faults() != 0 {
			t.Fatalf("seed %d: %d faults", seed, s.Faults())
		}
		t.Logf("seed %d: %d of 20000 releases moved later by the policy", seed, targeted)
	}
}

// TestNoPolicyIsToday: without a policy the scheduler is exactly
// max(previous, arrival + U_i), today's delay line.
func TestNoPolicyIsToday(t *testing.T) {
	for _, v := range []Variant{Provable, Free} {
		s := New(v, nil, rand.New(rand.NewPCG(1, 1)), rand.New(rand.NewPCG(1, 2)))
		jitter := rand.New(rand.NewPCG(1, 1))
		var prev time.Time
		for _, a := range arrivals(rand.New(rand.NewPCG(2, 2)), 5000) {
			want := later(a.Add(uniform(jitter, 0, Max)), prev)
			if got := s.Release(a, 0); !got.Equal(want) {
				t.Fatalf("variant %d: %v, want %v", v, got, want)
			}
			prev = want
		}
	}
}

func TestFreeBounds(t *testing.T) {
	policy := randomPolicy(t, 9, InputsE)
	s := New(Free, policy, rand.New(rand.NewPCG(1, 1)), rand.New(rand.NewPCG(1, 2)))
	var prev time.Time
	for i, a := range arrivals(rand.New(rand.NewPCG(3, 3)), 20000) {
		at := s.Release(a, i%40)
		if at.Before(a) || at.After(a.Add(Max)) || at.Before(prev) {
			t.Fatalf("release %v for arrival %v after %v", at, a, prev)
		}
		prev = at
	}
}

func TestPolicyShapeChecked(t *testing.T) {
	// A U7-E model is refused by a U7-P scheduler: it falls back to today's.
	s := New(Provable, randomPolicy(t, 1, InputsE), rand.New(rand.NewPCG(1, 1)), rand.New(rand.NewPCG(1, 2)))
	if s.policy != nil {
		t.Fatal("wrong input count accepted")
	}
}

func TestGapClass(t *testing.T) {
	for d, want := range map[time.Duration]int{0: 0, 249 * time.Microsecond: 0, 250 * time.Microsecond: 1, time.Millisecond: 3, time.Hour: 15} {
		if got := gapClass(d); got != want {
			t.Errorf("gapClass(%v) = %d, want %d", d, got, want)
		}
	}
}

func BenchmarkRelease(b *testing.B) {
	s := New(Provable, randomPolicy(b, 1, InputsP), rand.New(rand.NewPCG(1, 1)), rand.New(rand.NewPCG(1, 2)))
	t := time.Unix(0, 0)
	for b.Loop() {
		t = t.Add(300 * time.Microsecond)
		s.Release(t, 0)
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
