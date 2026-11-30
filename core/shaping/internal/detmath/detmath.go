// Package detmath implements the few elementary functions the shaping model
// needs in portable Go, so that inference and training produce the same bits
// on every architecture for the same inputs.
//
// The standard library's math.Exp and math.Log use assembly on some
// architectures, and the Go compiler may fuse a multiply and an add into one
// instruction on arm64, ppc64 and s390x. Every product here that feeds a sum is
// wrapped in an explicit float64 conversion, which the language specification
// defines as a rounding point that prevents fusion. Results are accurate to a
// few units in the last place, which is ample for a size-sampling network.
package detmath

import "math"

const (
	ln2Hi  = 6.93147180369123816490e-01 // High bits of ln 2; k*ln2Hi is exact for |k| < 2^11.
	ln2Lo  = 1.90821492927058770002e-10 // ln 2 - ln2Hi.
	invLn2 = 1.44269504088896338700e+00
	ln2    = 0.693147180559945309417232121458176568

	expOverflow  = 7.09782712893383973096e+02
	expUnderflow = -7.45133219101941108420e+02
)

// expTaylor holds 1/n! for n = 0..13, enough for |r| <= ln(2)/2.
var expTaylor = [...]float64{
	1,
	1,
	1.0 / 2,
	1.0 / 6,
	1.0 / 24,
	1.0 / 120,
	1.0 / 720,
	1.0 / 5040,
	1.0 / 40320,
	1.0 / 362880,
	1.0 / 3628800,
	1.0 / 39916800,
	1.0 / 479001600,
	1.0 / 6227020800,
}

// Exp returns e**x.
func Exp(x float64) float64 {
	switch {
	case x != x:
		return x
	case x > expOverflow:
		return math.Inf(1)
	case x < expUnderflow:
		return 0
	}
	k := math.Floor(float64(x*invLn2) + 0.5)
	r := (x - float64(k*ln2Hi)) - float64(k*ln2Lo)
	p := expTaylor[len(expTaylor)-1]
	for i := len(expTaylor) - 2; i >= 0; i-- {
		p = float64(p*r) + expTaylor[i]
	}
	return scalePow2(p, int(k))
}

// scalePow2 returns x * 2**k for the exponent range Exp produces.
func scalePow2(x float64, k int) float64 {
	for k > 1023 {
		x *= 0x1p1023
		k -= 1023
	}
	for k < -1022 {
		x *= 0x1p-1022
		k += 1022
	}
	return x * math.Float64frombits(uint64(k+1023)<<52)
}

// expm1Small returns e**y - 1 for |y| <= 1 without cancellation.
func expm1Small(y float64) float64 {
	// Horner evaluation of y * (1 + y/2! + y^2/3! + ... + y^17/18!).
	q := expm1Coefficients[len(expm1Coefficients)-1]
	for i := len(expm1Coefficients) - 2; i >= 0; i-- {
		q = float64(q*y) + expm1Coefficients[i]
	}
	return float64(q * y)
}

// expm1Coefficients holds 1/(n+1)! for n = 0..17.
var expm1Coefficients = [...]float64{
	1,
	1.0 / 2,
	1.0 / 6,
	1.0 / 24,
	1.0 / 120,
	1.0 / 720,
	1.0 / 5040,
	1.0 / 40320,
	1.0 / 362880,
	1.0 / 3628800,
	1.0 / 39916800,
	1.0 / 479001600,
	1.0 / 6227020800,
	1.0 / 87178291200,
	1.0 / 1307674368000,
	1.0 / 20922789888000,
	1.0 / 355687428096000,
	1.0 / 6402373705728000,
}

// Tanh returns the hyperbolic tangent of x.
func Tanh(x float64) float64 {
	if x != x {
		return x
	}
	a := math.Abs(x)
	var t float64
	switch {
	case a > 22:
		t = 1
	case a <= 0.5:
		e := expm1Small(2 * a)
		t = e / (e + 2)
	default:
		t = 1 - 2/(Exp(2*a)+1)
	}
	return math.Copysign(t, x)
}

// Log returns the natural logarithm of x.
func Log(x float64) float64 {
	switch {
	case x != x || math.IsInf(x, 1):
		return x
	case x < 0:
		return math.NaN()
	case x == 0:
		return math.Inf(-1)
	}
	bits := math.Float64bits(x)
	exponent := int(bits>>52) & 0x7ff
	if exponent == 0 { // Subnormal: scale into the normal range first.
		x *= 0x1p54
		bits = math.Float64bits(x)
		exponent = int(bits>>52)&0x7ff - 54
	}
	exponent -= 1023
	// m is the significand in [1, 2); fold it into [sqrt(1/2), sqrt(2)).
	m := math.Float64frombits(bits&(1<<52-1) | 1023<<52)
	if m > math.Sqrt2 {
		m /= 2
		exponent++
	}
	f := (m - 1) / (m + 1)
	f2 := float64(f * f)
	// log(m) = 2*atanh(f) = 2*(f + f^3/3 + f^5/5 + ...), |f| <= 0.1716.
	s := 1.0 / 23
	for n := 21; n >= 1; n -= 2 {
		s = float64(s*f2) + 1/float64(n)
	}
	k := float64(exponent)
	return float64(k*ln2Hi) + (float64(2*float64(f*s)) + float64(k*ln2Lo))
}
