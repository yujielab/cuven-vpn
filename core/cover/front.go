package cover

import (
	"math/rand/v2"
	"time"
)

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
