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

// expTaylor holds 1/n! for n = 0..13.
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

// expTable holds 2**(j/64) for j = 0..63, each the double nearest the exact
// value (computed with 60-digit decimal arithmetic).
var expTable = [64]float64{
	1.0,
	1.0108892860517005,
	1.0218971486541166,
	1.0330248790212284,
	1.0442737824274138,
	1.0556451783605572,
	1.0671404006768237,
	1.0787607977571199,
	1.0905077326652577,
	1.102382583307841,
	1.1143867425958924,
	1.1265216186082418,
	1.1387886347566916,
	1.1511892299529827,
	1.1637248587775775,
	1.1763969916502812,
	1.189207115002721,
	1.202156731452703,
	1.215247359980469,
	1.22848053610687,
	1.241857812073484,
	1.255380757024691,
	1.2690509571917332,
	1.2828700160787783,
	1.2968395546510096,
	1.3109612115247644,
	1.3252366431597413,
	1.339667524053303,
	1.3542555469368927,
	1.3690024229745905,
	1.383909881963832,
	1.3989796725383112,
	1.4142135623730951,
	1.42961333839197,
	1.4451808069770467,
	1.460917794180647,
	1.4768261459394993,
	1.4929077282912648,
	1.5091644275934228,
	1.5255981507445384,
	1.5422108254079407,
	1.559004400237837,
	1.5759808451078865,
	1.593142151342267,
	1.6104903319492543,
	1.6280274218573478,
	1.645755478153965,
	1.6636765803267364,
	1.681792830507429,
	1.7001063537185235,
	1.718619298122478,
	1.7373338352737062,
	1.7562521603732995,
	1.7753764925265212,
	1.7947090750031072,
	1.8142521755003989,
	1.8340080864093424,
	1.8539791250833855,
	1.8741676341103,
	1.8945759815869656,
	1.9152065613971474,
	1.9360617934922943,
	1.9571441241754002,
	1.978456026387951,
}

// Exp returns e**x. It writes x = (64m + j) ln(2)/64 + r with |r| <= ln(2)/128
// and returns 2**m * 2**(j/64) * p(r), where p is the degree-6 Taylor
// polynomial of e**r (truncation error below 4e-20).
func Exp(x float64) float64 {
	switch {
	case x != x:
		return x
	case x > expOverflow:
		return math.Inf(1)
	case x < expUnderflow:
		return 0
	}
	k := math.Floor(float64(x*(64*invLn2)) + 0.5)
	r := (x - float64(k*(ln2Hi/64))) - float64(k*(ln2Lo/64))
	p := expTaylor[6]
	for i := 5; i >= 0; i-- {
		p = float64(p*r) + expTaylor[i]
	}
	n := int(k)
	j := n & 63
	return scalePow2(float64(expTable[j]*p), (n-j)/64)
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

// expm1Small returns e**y - 1 for |y| <= 1/4 without cancellation, by
// Horner evaluation of y * (1 + y/2! + y^2/3! + ... + y^11/12!). The first
// omitted term is below 1e-17 relative to the result.
func expm1Small(y float64) float64 {
	q := expTaylor[12]
	for i := 11; i >= 1; i-- {
		q = float64(q*y) + expTaylor[i]
	}
	return float64(q * y)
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
	case a <= 0.125:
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

// Dot returns the inner product of a and b[:len(a)]. It sums in four
// interleaved accumulators, combined as (s0+s1)+(s2+s3), then adds the
// remaining products in order; the shaping policy and its trainer both use it,
// so they agree bit for bit.
func Dot(a, b []float64) float64 {
	b = b[:len(a)]
	var s0, s1, s2, s3 float64
	i := 0
	for ; i+4 <= len(a); i += 4 {
		s0 += float64(a[i] * b[i])
		s1 += float64(a[i+1] * b[i+1])
		s2 += float64(a[i+2] * b[i+2])
		s3 += float64(a[i+3] * b[i+3])
	}
	sum := (s0 + s1) + (s2 + s3)
	for ; i < len(a); i++ {
		sum += float64(a[i] * b[i])
	}
	return sum
}
