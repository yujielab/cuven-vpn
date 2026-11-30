package train

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"math/rand/v2"

	"github.com/yujielab/cuven-vpn/core/shaping/internal/detmath"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/feature"
)

// streamSeed derives an independent generator seed for one purpose from the
// user's -seed, so adding a stream never perturbs the others.
func streamSeed(seed uint64, label string) [32]byte {
	h := sha256.New()
	h.Write([]byte("cuven-shaper-train/v1\x00"))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], seed)
	h.Write(buf[:])
	h.Write([]byte(label))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// rng is a seeded generator with the distributions the trainer needs. All
// draws are defined in terms of ChaCha8 output, so they are identical on
// every platform and Go release.
type rng struct {
	src *rand.ChaCha8
}

func newRNG(seed uint64, label string) *rng {
	return &rng{src: rand.NewChaCha8(streamSeed(seed, label))}
}

// unit returns a float64 in [0, 1).
func (r *rng) unit() float64 { return feature.Unit(r.src) }

// intn returns an int in [0, n) for n > 0.
func (r *rng) intn(n int) int { return int(feature.Uniform(r.src, uint64(n))) }

// between returns an int in [lo, hi].
func (r *rng) between(lo, hi int) int { return lo + r.intn(hi-lo+1) }

// uniform returns a float64 in [lo, hi).
func (r *rng) uniform(lo, hi float64) float64 { return lo + float64((hi-lo)*r.unit()) }

// chance reports true with probability p.
func (r *rng) chance(p float64) bool { return r.unit() < p }

// normal returns a normally distributed value (Marsaglia's polar method).
func (r *rng) normal(mean, sd float64) float64 {
	for {
		u := 2*r.unit() - 1
		v := 2*r.unit() - 1
		s := float64(u*u) + float64(v*v)
		if s > 0 && s < 1 {
			return mean + float64(sd*float64(u*math.Sqrt(-2*detmath.Log(s)/s)))
		}
	}
}

// exponential returns an exponentially distributed value with the given mean.
func (r *rng) exponential(mean float64) float64 {
	return -mean * detmath.Log(1-r.unit())
}

// clipped returns round(normal(mean, sd)) limited to [lo, hi].
func (r *rng) clipped(mean, sd float64, lo, hi int) int {
	return min(max(int(math.Round(r.normal(mean, sd))), lo), hi)
}

// weights draws an initial parameter uniformly from [-scale, scale).
func (r *rng) weight(scale float64) float64 { return float64(scale * (2*r.unit() - 1)) }
