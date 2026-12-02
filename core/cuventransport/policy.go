package cuventransport

import (
	"crypto/rand"
	"encoding/binary"
)

// SizePolicy chooses the total wire length of a version 3 envelope. The codec
// fills the difference between the encrypted metadata plus payload and the
// chosen length with random padding inside the ciphertext.
//
// Implementations must be safe for concurrent use. A result outside
// [minWire, maxWire] is clamped by the codec, so a faulty policy can waste
// bandwidth but cannot produce an oversized or truncated datagram.
type SizePolicy interface {
	TargetSize(direction Direction, kind Kind, minWire, maxWire int) int
}

// wireBuckets are the total envelope lengths the default policy pads to.
var wireBuckets = [...]int{96, 128, 192, 256, 384, 512, 768, 1024, 1232, 1360, MaxDatagramSize}

// maxUnbucketedPadding bounds the random padding used when no bucket fits.
const maxUnbucketedPadding = 32

type bucketPolicy struct{}

// DefaultSizePolicy returns the bucket padding policy used when no other
// policy is configured. It rounds each envelope up to the smallest bucket
// that holds it and, with probability 1/4, to the next larger bucket that
// still fits. When no bucket lies in [minWire, maxWire] it adds between 0 and
// 32 random bytes. The policy hides exact payload lengths, not traffic
// volume or timing. Randomness comes from crypto/rand.
func DefaultSizePolicy() SizePolicy {
	return bucketPolicy{}
}

func (bucketPolicy) TargetSize(_ Direction, _ Kind, minWire, maxWire int) int {
	return BucketSize(randomUint64(), minWire, maxWire)
}

// WireBuckets returns a copy of the envelope lengths the default policy pads
// to, in ascending order.
func WireBuckets() []int { return append([]int(nil), wireBuckets[:]...) }

// BucketSize is the default policy's draw for one uniformly random 64-bit
// word: the smallest bucket in [minWire, maxWire], or with probability 1/4
// (random&3 == 0) the next larger bucket when it also fits; when no bucket
// fits, minWire plus (random>>2) modulo min(32, maxWire-minWire)+1 bytes. It
// returns minWire when maxWire <= minWire. The provable size channel
// (core/shaping/channel) draws this first and post-processes the result, so
// its exact distribution is part of that channel's guarantee.
func BucketSize(random uint64, minWire, maxWire int) int {
	if maxWire <= minWire {
		return minWire
	}
	for i, bucket := range wireBuckets {
		if bucket < minWire {
			continue
		}
		if bucket > maxWire {
			break
		}
		if random&3 == 0 && i+1 < len(wireBuckets) && wireBuckets[i+1] <= maxWire {
			return wireBuckets[i+1]
		}
		return bucket
	}
	spread := min(maxUnbucketedPadding, maxWire-minWire) + 1
	// The modulo bias is below 2^-50 for spread <= 33.
	return minWire + int((random>>2)%uint64(spread))
}

func randomUint64() uint64 {
	var buf [8]byte
	_, _ = rand.Read(buf[:]) // crypto/rand.Read never returns an error.
	return binary.LittleEndian.Uint64(buf[:])
}

// policyKind is the kind a size policy sees: Cover is sized like Data, so
// policies never see kind 4 and cover follows the size distribution of real
// packets of the same length.
func policyKind(kind Kind) Kind {
	if kind == Cover {
		return Data
	}
	return kind
}

// clampWire bounds a policy result to the feasible range.
func clampWire(size, minWire, maxWire int) int {
	return min(max(size, minWire), maxWire)
}
