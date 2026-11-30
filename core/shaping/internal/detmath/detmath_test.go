package detmath

import (
	"math"
	"math/rand/v2"
	"testing"
)

func closeTo(got, want, relative float64) bool {
	if got == want {
		return true
	}
	return math.Abs(got-want) <= relative*math.Max(math.Abs(want), math.SmallestNonzeroFloat64)
}

func TestExpMatchesMath(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	inputs := []float64{0, -0, 1, -1, 0.5, 1e-300, -1e-300, 700, -700, 709.7, -745, 709.78, -744.9}
	for range 20000 {
		inputs = append(inputs, (r.Float64()*2-1)*740)
	}
	for _, x := range inputs {
		if got, want := Exp(x), math.Exp(x); !closeTo(got, want, 1e-14) && want > 1e-300 {
			t.Fatalf("Exp(%v) = %v, want %v", x, got, want)
		}
	}
	if !math.IsInf(Exp(710), 1) || Exp(-746) != 0 || !math.IsNaN(Exp(math.NaN())) || !math.IsInf(Exp(math.Inf(1)), 1) || Exp(math.Inf(-1)) != 0 {
		t.Fatal("Exp special values")
	}
}

func TestTanhMatchesMath(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	inputs := []float64{0, 1e-20, -1e-20, 0.25, 0.5, 0.5000001, -0.5, 1, 3, 21.9, 22.1, 1000, -1000}
	for range 20000 {
		inputs = append(inputs, (r.Float64()*2-1)*25, (r.Float64()*2-1)*0.6)
	}
	for _, x := range inputs {
		if got, want := Tanh(x), math.Tanh(x); !closeTo(got, want, 4e-15) {
			t.Fatalf("Tanh(%v) = %v, want %v", x, got, want)
		}
	}
	if !math.IsNaN(Tanh(math.NaN())) || Tanh(math.Inf(1)) != 1 || Tanh(math.Inf(-1)) != -1 || math.Signbit(Tanh(0)) {
		t.Fatal("Tanh special values")
	}
}

// referenceLog is math.Log with subnormal inputs scaled into the normal
// range first: on linux/amd64 the assembly math.Log returns wrong results for
// subnormals (for example about -709.09 instead of -713.80 for 1e-310).
func referenceLog(x float64) float64 {
	if x > 0 && x < 0x1p-1022 {
		return math.Log(x*0x1p54) - 54*math.Ln2
	}
	return math.Log(x)
}

func TestLogMatchesMath(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	inputs := []float64{1, 2, 0.5, math.Sqrt2, math.E, 1e-310, 5e-324, math.MaxFloat64, 1 - 1e-16, 1 + 1e-15}
	for range 20000 {
		inputs = append(inputs, r.Float64(), math.Exp((r.Float64()*2-1)*700))
	}
	for _, x := range inputs {
		if x == 0 {
			continue
		}
		got, want := Log(x), referenceLog(x)
		if !closeTo(got, want, 1e-14) && math.Abs(got-want) > 1e-16 {
			t.Fatalf("Log(%v) = %v, want %v", x, got, want)
		}
	}
	if got := Log(1e-310); math.Abs(got-(-310*math.Ln10)) > 1e-9 {
		t.Fatalf("Log(1e-310) = %v", got)
	}
	if !math.IsInf(Log(0), -1) || !math.IsNaN(Log(-1)) || !math.IsInf(Log(math.Inf(1)), 1) || !math.IsNaN(Log(math.NaN())) {
		t.Fatal("Log special values")
	}
}

func TestDot(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	for n := range 40 {
		a, b := make([]float64, n), make([]float64, n+3)
		want := 0.0
		for i := range a {
			a[i], b[i] = r.NormFloat64(), r.NormFloat64()
			want += a[i] * b[i]
		}
		if got := Dot(a, b); math.Abs(got-want) > 1e-12 {
			t.Fatalf("Dot of %d = %v, want %v", n, got, want)
		}
	}
}
