package cover

import (
	"math"
	"math/rand/v2"
	"slices"
	"time"
)

// Offsets draws n offsets from a Rayleigh distribution of scale w (mode at
// w), drops those beyond 4w (probability e^-8 each) and returns the rest in
// ascending order. This is the timing of one FRONT episode.
func Offsets(r *rand.Rand, n int, w time.Duration) []time.Duration {
	if n <= 0 || w <= 0 {
		return nil
	}
	offsets := make([]time.Duration, 0, n)
	for range n {
		t := time.Duration(float64(w) * math.Sqrt(-2*math.Log1p(-r.Float64())))
		if t <= 4*w {
			offsets = append(offsets, t)
		}
	}
	slices.Sort(offsets)
	return offsets
}

// Class is the size class of one cover envelope.
type Class uint8

const (
	// ClassSmall is ACK-sized: dataLen 1 to 120.
	ClassSmall Class = iota
	// ClassLarge is a full inner packet: dataLen 1312, capped by the
	// carrier.
	ClassLarge
	// ClassReal follows the recent real sizes of the same direction.
	ClassReal
	// ClassHello is ClientHello-sized: dataLen 500 to 1312.
	ClassHello
)

const (
	smallMin = 1
	smallMax = 120
	helloMin = 500
	// LargeDataLen is a full 1280-byte inner packet plus WireGuard's 32
	// bytes, the most common real downstream size.
	LargeDataLen = 1312
)

// EpisodeClass draws a class for a client episode dummy: 50 % real, 25 %
// large, 25 % small.
func EpisodeClass(r *rand.Rand) Class {
	switch n := r.IntN(4); {
	case n < 2:
		return ClassReal
	case n == 2:
		return ClassLarge
	default:
		return ClassSmall
	}
}

// BluntClass draws a class for a flow-blunting dummy: ClientHello-sized or
// small, half each.
func BluntClass(r *rand.Rand) Class {
	if r.IntN(2) == 0 {
		return ClassHello
	}
	return ClassSmall
}

// Class draws a class from the requested mix.
func (m Mix) Class(r *rand.Rand) Class {
	p := r.IntN(100)
	switch m {
	case MixLarge:
		if p < 85 {
			return ClassLarge
		}
		return ClassReal
	case MixSmall:
		if p < 80 {
			return ClassSmall
		}
		return ClassReal
	default:
		if p < 50 {
			return ClassLarge
		}
		return ClassSmall
	}
}

// SmallDataLen draws an ACK-sized dataLen, as keepers send.
func SmallDataLen(r *rand.Rand) int { return UniformInt(r, smallMin, smallMax) }

// DataLen draws the dataLen of an envelope of class c, capped at maxDataLen.
// ClassReal samples sizes; before any real traffic it falls back to the mixed
// classes. It returns 0 when maxDataLen is below 1.
func DataLen(r *rand.Rand, c Class, sizes *Sizes, now time.Time, maxDataLen int) int {
	if maxDataLen < 1 {
		return 0
	}
	var n int
	switch c {
	case ClassLarge:
		n = LargeDataLen
	case ClassHello:
		n = UniformInt(r, helloMin, LargeDataLen)
	case ClassReal:
		if sizes != nil {
			if sampled, ok := sizes.Sample(r, now); ok {
				n = sampled
				break
			}
		}
		return DataLen(r, MixMixed.Class(r), nil, now, maxDataLen)
	default:
		n = SmallDataLen(r)
	}
	return min(n, maxDataLen)
}
