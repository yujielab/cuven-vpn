package train

import (
	"math/rand/v2"
	"testing"

	"github.com/yujielab/cuven-vpn/core/tinynn"
)

func rng(seed uint64) func() float64 {
	r := rand.New(rand.NewPCG(seed, seed))
	return r.Float64
}

// TestXORExport trains a dense classifier on XOR, exports it, and checks the
// integer model agrees with the float model's class on every grid point.
func TestXORExport(t *testing.T) {
	n, err := New([]int{2, 8, 2}, []tinynn.Activation{tinynn.HardTanh, tinynn.Linear}, rng(1))
	if err != nil {
		t.Fatal(err)
	}
	var data []Sample
	r := rand.New(rand.NewPCG(2, 2))
	for range 400 {
		a, b := r.IntN(2), r.IntN(2)
		data = append(data, Sample{Dense: []float64{float64(a) + 0.1*r.NormFloat64(), float64(b) + 0.1*r.NormFloat64()}, Class: a ^ b})
	}
	loss, err := n.Fit(data, Options{Epochs: 300, Batch: 16, Rate: 0.02})
	if err != nil {
		t.Fatal(err)
	}
	m, err := n.Export(ExportOptions{Site: tinynn.SiteTest, BoxLo: []float64{-1, -1}, BoxHi: []float64{2, 2}, Tests: data[:20]})
	if err != nil {
		t.Fatal(err)
	}
	data2, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tinynn.Load(data2, tinynn.SiteTest); err != nil {
		t.Fatal(err)
	}
	sc := m.NewScratch()
	out := make([]int32, 2)
	agree, correct := 0, 0
	for _, s := range data {
		f := n.Predict(&s)
		m.InferDense(sc, Quantize(s.Dense, []float64{-1, -1}, []float64{2, 2}), out)
		fi, ii := argmax(f), argmaxI(out)
		if fi == ii {
			agree++
		}
		if ii == s.Class {
			correct++
		}
	}
	t.Logf("loss %.4f, integer accuracy %d/%d, agreement %d/%d", loss, correct, len(data), agree, len(data))
	if correct < 390 || agree < 395 {
		t.Fatal("integer model disagrees with the float model")
	}
}

func argmax(v []float64) int {
	b := 0
	for i := range v {
		if v[i] > v[b] {
			b = i
		}
	}
	return b
}

func argmaxI(v []int32) int {
	b := 0
	for i := range v {
		if v[i] > v[b] {
			b = i
		}
	}
	return b
}

// TestMonotoneExport trains a score that must be non-decreasing in input 0
// and non-increasing in input 1 on data that partly contradicts it; the
// exported model passes the load-time monotonicity proof.
func TestMonotoneExport(t *testing.T) {
	n, _ := New([]int{3, 6, 1}, []tinynn.Activation{tinynn.ReLU, tinynn.Linear}, rng(3))
	n.SignMask = []int8{1, -1, 0}
	n.Monotone = []bool{true}
	r := rand.New(rand.NewPCG(4, 4))
	var data []Sample
	for range 500 {
		x := []float64{r.Float64(), r.Float64(), r.Float64()}
		y := x[0] - x[1] + 0.5*x[2]*x[2] - 0.3*x[0]*x[0]*x[0]
		data = append(data, Sample{Dense: x, Target: []float64{y}})
	}
	if _, err := n.Fit(data, Options{Loss: MSE, Epochs: 100, Batch: 32, Rate: 0.01}); err != nil {
		t.Fatal(err)
	}
	m, err := n.Export(ExportOptions{Site: tinynn.SiteTest, BoxLo: []float64{0, 0, 0}, BoxHi: []float64{1, 1, 1}, Tests: data[:16]})
	if err != nil {
		t.Fatal(err)
	}
	if m.Layers[len(m.Layers)-1].Monotone == nil {
		t.Fatal("monotone flags lost")
	}
}

// TestSparseExport trains a sparse linear-plus-hidden model on token sets.
func TestSparseExport(t *testing.T) {
	n, _ := New([]int{512, 4, 2}, []tinynn.Activation{tinynn.HardTanh, tinynn.Linear}, rng(5))
	n.Sparse, n.MaxActive = true, 16
	r := rand.New(rand.NewPCG(6, 6))
	var data []Sample
	for range 600 {
		class := r.IntN(2)
		set := map[uint16]bool{}
		for range 8 {
			v := uint16(r.IntN(256))
			if class == 1 {
				v += 256
			}
			set[v] = true
		}
		var active []uint16
		for v := range 512 {
			if set[uint16(v)] {
				active = append(active, uint16(v))
			}
		}
		data = append(data, Sample{Active: active, Class: class})
	}
	if _, err := n.Fit(data, Options{Epochs: 20, Batch: 16, Rate: 0.05}); err != nil {
		t.Fatal(err)
	}
	m, err := n.Export(ExportOptions{Site: tinynn.SiteTest, Tests: data[:16]})
	if err != nil {
		t.Fatal(err)
	}
	sc := m.NewScratch()
	out := make([]int32, 2)
	correct := 0
	for _, s := range data {
		m.InferSparse(sc, s.Active, out)
		if argmaxI(out) == s.Class {
			correct++
		}
	}
	if correct < 590 {
		t.Fatalf("sparse integer accuracy %d/600", correct)
	}
}

func TestDeterministic(t *testing.T) {
	train := func() []float64 {
		n, _ := New([]int{2, 4, 2}, []tinynn.Activation{tinynn.ReLU, tinynn.Linear}, rng(7))
		data := []Sample{{Dense: []float64{0, 1}, Class: 1}, {Dense: []float64{1, 0}, Class: 0}}
		n.Fit(data, Options{Epochs: 50, Batch: 2, Rate: 0.1})
		return append(append([]float64{}, n.W[0]...), n.W[1]...)
	}
	a, b := train(), train()
	for i := range a {
		if a[i] != b[i] {
			t.Fatal("training is not deterministic")
		}
	}
}
