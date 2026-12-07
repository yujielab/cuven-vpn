package cover

import (
	crand "crypto/rand"
	"encoding/binary"
	"math/rand/v2"
	"time"
)

// NewRand returns a ChaCha8 generator seeded from crypto/rand, so schedules
// are unpredictable to observers. It is not safe for concurrent use: each
// runner owns one.
func NewRand() *rand.Rand {
	var seed [32]byte
	_, _ = crand.Read(seed[:]) // crypto/rand.Read never returns an error.
	return rand.New(rand.NewChaCha8(seed))
}

// SeededRand returns a deterministic ChaCha8 generator for tests.
func SeededRand(seed uint64) *rand.Rand {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	return rand.New(rand.NewChaCha8(key))
}

// Uniform returns a duration drawn uniformly from [lo, hi].
func Uniform(r *rand.Rand, lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(r.Int64N(int64(hi-lo)+1))
}

// UniformInt returns an integer drawn uniformly from {lo, …, hi}.
func UniformInt(r *rand.Rand, lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + r.IntN(hi-lo+1)
}

// scale multiplies d by a factor drawn uniformly from [lo, hi].
func scale(r *rand.Rand, d time.Duration, lo, hi float64) time.Duration {
	return time.Duration(float64(d) * (lo + (hi-lo)*r.Float64()))
}

// WGKeepalive draws the WireGuard keeper's silence.
func WGKeepalive(r *rand.Rand) time.Duration { return Uniform(r, WGKeepaliveMin, WGKeepaliveMax) }

// WGPassive draws the passive pre-emption delay.
func WGPassive(r *rand.Rand) time.Duration { return Uniform(r, WGPassiveMin, WGPassiveMax) }

// QUICKeeper draws the QUIC keeper's silence.
func QUICKeeper(r *rand.Rand) time.Duration { return Uniform(r, QUICKeeperMin, QUICKeeperMax) }

// IdleKeeper draws a keeper's silence while the tunnel is locally idle (the idle-keeper switch).
func IdleKeeper(r *rand.Rand) time.Duration { return Uniform(r, IdleKeeperMin, IdleKeeperMax) }

// HY2Keeper draws the HY2 keeper's silence.
func HY2Keeper(r *rand.Rand) time.Duration { return Uniform(r, HY2KeeperMin, HY2KeeperMax) }

// StartupGap draws the spacing of cover sends in the first second of a
// carrier.
func StartupGap(r *rand.Rand) time.Duration { return Uniform(r, StartupGapMin, StartupGapMax) }
