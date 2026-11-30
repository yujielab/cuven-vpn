package detmath

import (
	"math"
	"testing"
)

var sink float64

func BenchmarkTanh(b *testing.B) {
	x := 0.0
	for b.Loop() {
		sink += Tanh(x)
		x += 0.37
		if x > 3 {
			x = -3
		}
	}
}

func BenchmarkExp(b *testing.B) {
	x := 0.0
	for b.Loop() {
		sink += Exp(x)
		x -= 0.37
		if x < -20 {
			x = 0
		}
	}
}

func BenchmarkMathTanh(b *testing.B) {
	x := 0.0
	for b.Loop() {
		sink += math.Tanh(x)
		x += 0.37
		if x > 3 {
			x = -3
		}
	}
}
