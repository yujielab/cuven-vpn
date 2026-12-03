package tinynn

import (
	"bytes"
	"crypto/sha256"
	"go/build"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// handModel is a dense 3-2-1 model with known arithmetic.
func handModel(t testing.TB) *Model {
	t.Helper()
	m := &Model{
		Site:   SiteTest,
		Schema: 7,
		Layers: []Layer{
			{In: 3, Out: 2, Act: ReLU, Shift: 2, Weights: []int16{4, -8, 2, 1, 1, 1}, Biases: []int32{0, 256 * 4}},
			{In: 2, Out: 1, Act: Linear, Shift: 0, Weights: []int16{1, -1}, Biases: []int32{10}},
		},
		Box: Box{Lo: []int16{-256, -256, -256}, Hi: []int16{256, 256, 256}},
	}
	fill(t, m)
	return m
}

// fill sets proven bounds and random self-tests.
func fill(t testing.TB, m *Model) {
	t.Helper()
	lo, hi := m.Bounds()
	m.OutLo, m.OutHi = nil, nil
	for i := range lo {
		m.OutLo = append(m.OutLo, int32(lo[i]))
		m.OutHi = append(m.OutHi, int32(hi[i]))
	}
	r := rand.New(rand.NewPCG(1, 2))
	sc := m.NewScratch()
	m.Tests = nil
	for range MinSelfTests {
		st := SelfTest{Want: make([]int32, m.Outputs())}
		if m.Layers[0].Sparse {
			st.Active = randomActive(r, m.Layers[0].In, m.Layers[0].MaxActive_)
			m.InferSparse(sc, st.Active, st.Want)
		} else {
			st.Dense = randomIn(r, m.Box)
			m.InferDense(sc, st.Dense, st.Want)
		}
		m.Tests = append(m.Tests, st)
	}
}

func randomIn(r *rand.Rand, b Box) []int16 {
	x := make([]int16, len(b.Lo))
	for i := range x {
		x[i] = int16(int(b.Lo[i]) + r.IntN(int(b.Hi[i])-int(b.Lo[i])+1))
	}
	return x
}

func randomActive(r *rand.Rand, in, k int) []uint16 {
	set := map[uint16]bool{}
	for range r.IntN(k + 1) {
		set[uint16(r.IntN(in))] = true
	}
	var out []uint16
	for v := range set {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

func TestHandArithmetic(t *testing.T) {
	m := handModel(t)
	out := make([]int32, 1)
	// x = (1, 0.5, 0): unit0 = (4*256 - 8*128 + 0)/4 = 0 -> relu 0
	// unit1 = (256 + 128 + 0 + 1024)/4 = 352; out = 0 - 352 + 10 = -342.
	if !m.InferDense(m.NewScratch(), []int16{256, 128, 0}, out) || out[0] != -342 {
		t.Fatalf("out %v", out)
	}
	// Rounding half up: acc 6 >> 2 = 1.5 -> 2.
	if roundShift(6, 2) != 2 || roundShift(-6, 2) != -1 || roundShift(5, 0) != 5 {
		t.Fatal("roundShift")
	}
}

func TestRoundTrip(t *testing.T) {
	for _, m := range []*Model{handModel(t), sparseModel(t, rand.New(rand.NewPCG(5, 5)))} {
		m.Meta = []byte(`{"seed":1}`)
		data, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		got, err := Load(data, SiteTest)
		if err != nil {
			t.Fatal(err)
		}
		again, _ := got.Encode()
		if !bytes.Equal(again, data) {
			t.Fatal("re-encode differs")
		}
		if _, err := Load(data, SiteThrottle); err == nil {
			t.Fatal("wrong site accepted")
		}
	}
}

func sparseModel(t testing.TB, r *rand.Rand) *Model {
	in, hidden := 300, 6
	w0 := make([]int16, in*hidden)
	for i := range w0 {
		w0[i] = int16(r.IntN(2001) - 1000)
	}
	w1 := make([]int16, hidden*2)
	for i := range w1 {
		w1[i] = int16(r.IntN(401) - 200)
	}
	m := &Model{
		Site: SiteTest,
		Layers: []Layer{
			{In: in, Out: hidden, Act: HardTanh, Shift: 12, Weights: w0, Biases: make([]int32, hidden), Sparse: true, MaxActive_: 20},
			{In: hidden, Out: 2, Act: Linear, Shift: 8, Weights: w1, Biases: []int32{100, -100}},
		},
	}
	fill(t, m)
	return m
}

// TestBoundsSound: random inputs never leave the proven bounds.
func TestBoundsSound(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 9))
	for trial := range 20 {
		m := randomDense(r)
		fill(t, m)
		lo, hi := m.Bounds()
		sc := m.NewScratch()
		out := make([]int32, m.Outputs())
		for range 2000 {
			x := randomIn(r, m.Box)
			m.InferDense(sc, x, out)
			for i, v := range out {
				if int64(v) < lo[i] || int64(v) > hi[i] {
					t.Fatalf("trial %d: output %d = %d outside [%d, %d]", trial, i, v, lo[i], hi[i])
				}
			}
		}
		// Corners too, where the bound is attained for a single layer.
		corner := make([]int16, m.Inputs())
		for c := range 64 {
			for i := range corner {
				if (c>>(i%6))&1 == 1 {
					corner[i] = m.Box.Hi[i]
				} else {
					corner[i] = m.Box.Lo[i]
				}
			}
			m.InferDense(sc, corner, out)
			for i, v := range out {
				if int64(v) < lo[i] || int64(v) > hi[i] {
					t.Fatalf("corner outside bounds")
				}
			}
		}
	}
	m := sparseModel(t, r)
	lo, hi := m.Bounds()
	sc := m.NewScratch()
	out := make([]int32, 2)
	for range 20000 {
		m.InferSparse(sc, randomActive(r, 300, 20), out)
		for i, v := range out {
			if int64(v) < lo[i] || int64(v) > hi[i] {
				t.Fatalf("sparse output %d = %d outside [%d, %d]", i, v, lo[i], hi[i])
			}
		}
	}
}

func randomDense(r *rand.Rand) *Model {
	sizes := []int{2 + r.IntN(8), 1 + r.IntN(16), 1 + r.IntN(8)}
	if r.IntN(2) == 0 {
		sizes = append(sizes[:2], 1+r.IntN(8), sizes[2])
	}
	m := &Model{Site: SiteTest}
	for l := range len(sizes) - 1 {
		in, out := sizes[l], sizes[l+1]
		layer := Layer{In: in, Out: out, Act: Activation(r.IntN(3)), Shift: uint8(r.IntN(16))}
		for range in * out {
			layer.Weights = append(layer.Weights, int16(r.IntN(65536)-32768))
		}
		for range out {
			layer.Biases = append(layer.Biases, int32(r.Int64N(1<<30)-1<<29))
		}
		m.Layers = append(m.Layers, layer)
	}
	for range sizes[0] {
		a, b := int16(r.IntN(65536)-32768), int16(r.IntN(65536)-32768)
		m.Box.Lo = append(m.Box.Lo, min(a, b))
		m.Box.Hi = append(m.Box.Hi, max(a, b))
	}
	return m
}

func monotoneModel(t testing.TB, laterWeight int16) *Model {
	m := &Model{
		Site: SiteTest,
		Layers: []Layer{
			{In: 3, Out: 2, Act: HardTanh, Shift: 4, Weights: []int16{16, -8, 3, 5, 0, -7}, Biases: []int32{0, 0},
				SignMask: []int8{1, -1, 0}},
			{In: 2, Out: 2, Act: Linear, Shift: 4, Weights: []int16{16, laterWeight, 3, 4}, Biases: []int32{0, 0},
				Monotone: []bool{true, false}},
		},
		Box: Box{Lo: []int16{-512, -512, -512}, Hi: []int16{512, 512, 512}},
	}
	fill(t, m)
	return m
}

func TestSignMaskAndMonotone(t *testing.T) {
	m := monotoneModel(t, 8)
	if err := m.Check(); err != nil {
		t.Fatal(err)
	}
	// Property: raising input 0 or lowering input 1 never lowers output 0.
	r := rand.New(rand.NewPCG(3, 3))
	sc := m.NewScratch()
	a, b := make([]int32, 2), make([]int32, 2)
	for range 20000 {
		x := randomIn(r, m.Box)
		y := slices.Clone(x)
		y[0] = int16(min(int(y[0])+r.IntN(100), 512))
		y[1] = int16(max(int(y[1])-r.IntN(100), -512))
		m.InferDense(sc, x, a)
		m.InferDense(sc, y, b)
		if b[0] < a[0] {
			t.Fatalf("output 0 decreased: %v -> %v", x, y)
		}
	}
	// A negative later weight on a path breaks the proof.
	if err := monotoneModel(t, -8).Check(); err == nil || !strings.Contains(err.Error(), "monotone") {
		t.Fatalf("negative path accepted: %v", err)
	}
	// A first-layer weight against its mask is refused.
	bad := monotoneModel(t, 8)
	bad.Layers[0].Weights[1] = 8
	if err := bad.Check(); err == nil {
		t.Fatal("weight against the mask accepted")
	}
}

func TestCheckRejects(t *testing.T) {
	cases := map[string]func(m *Model){
		"self-test": func(m *Model) { m.Tests[3].Want[0]++ },
		"bounds":    func(m *Model) { m.OutHi[0] = m.OutLo[0] },
		"few tests": func(m *Model) { m.Tests = m.Tests[:MinSelfTests-1] },
		"box":       func(m *Model) { m.Tests[0].Dense[0] = 300 },
		"shift":     func(m *Model) { m.Layers[0].Shift = 16 },
		"shape":     func(m *Model) { m.Layers[1].In = 3 },
		"act":       func(m *Model) { m.Layers[1].Act = 9 },
		"meta":      func(m *Model) { m.Meta = make([]byte, MaxMeta+1) },
		"site":      func(m *Model) { m.Site = 200 },
	}
	for name, mutate := range cases {
		m := handModel(t)
		mutate(m)
		if err := m.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A site's caps: the hand model has 3 inputs and 8 MACs; the release site
	// allows 16 inputs, so a 20-input model is refused there.
	m := handModel(t)
	m.Site = SiteRelease
	if err := m.Check(); err != nil {
		t.Fatalf("release site refused a small model: %v", err)
	}
	m.Layers[0].In, m.Layers[0].Weights = 20, make([]int16, 40)
	m.Box = Box{Lo: make([]int16, 20), Hi: make([]int16, 20)}
	if err := m.validateStructure(); err == nil {
		t.Fatal("over-cap model accepted")
	}
}

func TestLoadRejectsBytes(t *testing.T) {
	data, err := handModel(t).Encode()
	if err != nil {
		t.Fatal(err)
	}
	reseal := func(b []byte) []byte {
		body := b[:len(b)-sha256.Size]
		s := sha256.Sum256(body)
		return append(slices.Clone(body), s[:]...)
	}
	cases := [][]byte{
		nil,
		data[:20],
		append(slices.Clone(data[:len(data)-1]), data[len(data)-1]^1),
		reseal(append(slices.Clone(data[:len(data)-sha256.Size]), 0)),
		reseal(slices.Concat(data[:4], []byte{2}, data[5:len(data)-sha256.Size])),
	}
	for i, c := range cases {
		if _, err := Load(c, SiteTest); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestInferRejects(t *testing.T) {
	m := sparseModel(t, rand.New(rand.NewPCG(1, 1)))
	sc := m.NewScratch()
	out := make([]int32, 2)
	for _, active := range [][]uint16{{3, 2}, {1, 1}, {300}, make([]uint16, 21)} {
		if m.InferSparse(sc, active, out) {
			t.Errorf("active %v accepted", active)
		}
	}
	if m.InferDense(sc, []int16{1}, out) {
		t.Error("dense input to a sparse model accepted")
	}
}

func TestNoAllocs(t *testing.T) {
	m := sparseModel(t, rand.New(rand.NewPCG(1, 1)))
	sc := m.NewScratch()
	out := make([]int32, 2)
	active := []uint16{1, 5, 9, 100, 299}
	if n := testing.AllocsPerRun(1000, func() { m.InferSparse(sc, active, out) }); n != 0 {
		t.Fatalf("%v allocs", n)
	}
	d := handModel(t)
	dsc := d.NewScratch()
	x := []int16{1, 2, 3}
	dout := make([]int32, 1)
	if n := testing.AllocsPerRun(1000, func() { d.InferDense(dsc, x, dout) }); n != 0 {
		t.Fatalf("%v allocs", n)
	}
}

func TestExpTable(t *testing.T) {
	for k, v := range expQ16 {
		want := math.Round(65536 * math.Exp(-float64(k)/64))
		if math.Abs(float64(v)-want) > 1 {
			t.Fatalf("expQ16[%d] = %d, want %v", k, v, want)
		}
	}
}

func TestSampleLogits(t *testing.T) {
	logits := []int32{0, 256, -256, -100000}
	r := rand.New(rand.NewPCG(4, 4))
	counts := make([]int, len(logits))
	n := 400000
	for range n {
		counts[SampleLogits(logits, r.Uint64())]++
	}
	z := 1 + math.E + 1/math.E
	for i, want := range []float64{1 / z, math.E / z, 1 / math.E / z, 0} {
		if got := float64(counts[i]) / float64(n); math.Abs(got-want) > 0.005 {
			t.Errorf("index %d: %.4f, want %.4f", i, got, want)
		}
	}
	if SampleLogits(nil, 1) != -1 {
		t.Error("empty")
	}
}

// TestLeafImports keeps tinynn a standard-library leaf without I/O.
func TestLeafImports(t *testing.T) {
	p, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"bytes", "crypto/sha256", "encoding/binary", "errors", "fmt", "math", "math/bits", "slices"}
	for _, imp := range p.Imports {
		if !slices.Contains(allowed, imp) {
			t.Fatalf("tinynn imports %s", imp)
		}
	}
}

func BenchmarkSparse(b *testing.B) {
	m := sparseModel(b, rand.New(rand.NewPCG(1, 1)))
	sc := m.NewScratch()
	out := make([]int32, 2)
	active := []uint16{1, 5, 9, 100, 120, 150, 180, 200, 250, 299}
	for b.Loop() {
		m.InferSparse(sc, active, out)
	}
}

func BenchmarkLoad(b *testing.B) {
	data, _ := sparseModel(b, rand.New(rand.NewPCG(1, 1))).Encode()
	for b.Loop() {
		if _, err := Load(data, SiteTest); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzLoad(f *testing.F) {
	d1, _ := handModel(f).Encode()
	d2, _ := sparseModel(f, rand.New(rand.NewPCG(1, 1))).Encode()
	f.Add(d1)
	f.Add(d2)
	f.Fuzz(func(t *testing.T, data []byte) {
		try := func(b []byte) {
			m, err := Load(b, SiteTest)
			if err != nil {
				return
			}
			// A loaded model never produces an output outside its bounds on
			// its own self-tests, and re-encodes to the same bytes.
			again, err := m.Encode()
			if err != nil || !bytes.Equal(again, b) {
				t.Fatal("loaded model does not re-encode")
			}
			// Any input, inside the box or not, gives outputs inside the
			// declared bounds.
			r := rand.New(rand.NewPCG(uint64(len(b)), 1))
			sc := m.NewScratch()
			out := make([]int32, m.Outputs())
			for range 64 {
				if m.Layers[0].Sparse {
					m.InferSparse(sc, randomActive(r, m.Inputs(), m.Layers[0].MaxActive_), out)
				} else {
					x := make([]int16, m.Inputs())
					for i := range x {
						x[i] = int16(r.IntN(65536) - 32768)
					}
					m.InferDense(sc, x, out)
				}
				for i, v := range out {
					if v < m.OutLo[i] || v > m.OutHi[i] {
						t.Fatalf("output %d = %d outside [%d, %d]", i, v, m.OutLo[i], m.OutHi[i])
					}
				}
			}
		}
		try(data)
		if len(data) > sha256.Size {
			body := data[:len(data)-sha256.Size]
			s := sha256.Sum256(body)
			try(append(slices.Clone(body), s[:]...))
		}
	})
}

func TestSelectSmallest(t *testing.T) {
	r := rand.New(rand.NewPCG(8, 8))
	for range 2000 {
		n := 1 + r.IntN(60)
		v := make([]int64, n)
		for i := range v {
			v[i] = int64(r.IntN(20) - 10)
		}
		k := r.IntN(n + 1)
		sorted := slices.Sorted(slices.Values(v))
		selectSmallest(v, k)
		got := slices.Sorted(slices.Values(v[:k]))
		if !slices.Equal(got, sorted[:k]) {
			t.Fatalf("k %d: %v, want %v", k, got, sorted[:k])
		}
	}
}

func TestInputsClampedToBox(t *testing.T) {
	m := handModel(t)
	lo, hi := m.Bounds()
	sc := m.NewScratch()
	out := make([]int32, 1)
	for _, x := range [][]int16{{32767, -32768, 32767}, {-32768, 32767, -32768}} {
		m.InferDense(sc, x, out)
		if int64(out[0]) < lo[0] || int64(out[0]) > hi[0] {
			t.Fatalf("input %v outside the box gave %d outside [%d, %d]", x, out[0], lo[0], hi[0])
		}
	}
	if m.InferDense(&Scratch{a: make([]int64, 1), b: make([]int64, 1)}, []int16{0, 0, 0}, out) {
		t.Fatal("small scratch accepted")
	}
}

func TestMaxSelfTestsEncodes(t *testing.T) {
	m := handModel(t)
	for len(m.Tests) < MaxSelfTests {
		m.Tests = append(m.Tests, m.Tests[0])
	}
	data, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(data, SiteTest); err != nil {
		t.Fatalf("%d self-tests: %v", MaxSelfTests, err)
	}
	m.Tests = append(m.Tests, m.Tests[0])
	if _, err := m.Encode(); err == nil {
		t.Fatal("too many self-tests encoded")
	}
}

func TestThrottleNeedsMask(t *testing.T) {
	m := monotoneModel(t, 8)
	m.Site = SiteThrottle
	if err := m.Check(); err != nil {
		t.Fatal(err)
	}
	m.Layers[0].SignMask = []int8{0, 0, 0}
	if err := m.Check(); err == nil {
		t.Fatal("throttle model without a masked input accepted")
	}
}

// BenchmarkLoadTrackerflow loads the largest model the trackerflow site
// allows in size: 4096 sparse rows, 14 hidden, 8 outputs, with a sign mask
// and monotone outputs.
func BenchmarkLoadTrackerflow(b *testing.B) {
	r := rand.New(rand.NewPCG(2, 2))
	in, hidden, outs := 4096, 14, 8
	w0 := make([]int16, in*hidden)
	for i := range w0 {
		w0[i] = int16(r.IntN(200))
	}
	w1 := make([]int16, hidden*outs)
	for i := range w1 {
		w1[i] = int16(r.IntN(100))
	}
	mask := make([]int8, in)
	for i := range mask {
		mask[i] = 1
	}
	mono := make([]bool, outs)
	mono[0] = true
	m := &Model{Site: SiteTrackerFlow, Layers: []Layer{
		{In: in, Out: hidden, Act: ReLU, Shift: 10, Weights: w0, Biases: make([]int32, hidden), Sparse: true, MaxActive_: 64, SignMask: mask},
		{In: hidden, Out: outs, Act: Linear, Shift: 8, Weights: w1, Biases: make([]int32, outs), Monotone: mono},
	}}
	fill(b, m)
	data, err := m.Encode()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := Load(data, SiteTrackerFlow); err != nil {
			b.Fatal(err)
		}
	}
}

func TestLoadChecksSiteFirst(t *testing.T) {
	m := handModel(t)
	data, _ := m.Encode()
	data[len(data)-1] ^= 1 // a bad digest: only a site check before decoding names the site
	if _, err := Load(data, SiteThrottle); err == nil || !strings.Contains(err.Error(), "for site") {
		t.Fatalf("site byte not checked first: %v", err)
	}
	big := make([]byte, SiteRelease.Caps().FileSize+1)
	if _, err := Load(big, SiteRelease); err == nil || !strings.Contains(err.Error(), "allows") {
		t.Fatalf("site cap not checked first: %v", err)
	}
}
