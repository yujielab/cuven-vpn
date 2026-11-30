package train

import (
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
)

// envelopeOverhead is the fixed version 3 envelope overhead: nonce, kind,
// timestamp, length and tag.
const envelopeOverhead = cuventransport.MaxDatagramSize - cuventransport.MaxPayloadSize

// minWire returns the unpadded envelope length of a workload packet.
func minWire(p Packet) int { return p.Size + envelopeOverhead }

// bucketWireSizes are the envelope lengths of cuventransport.DefaultSizePolicy.
// The trainer replays that policy with a seeded generator so the report is
// reproducible; TestBucketReplicaMatchesDefaultPolicy checks the two agree.
var bucketWireSizes = [...]int{96, 128, 192, 256, 384, 512, 768, 1024, 1232, 1360, cuventransport.MaxDatagramSize}

// bucketSize applies the default policy's rule to one random word.
func bucketSize(random uint64, minWire, maxWire int) int {
	if maxWire <= minWire {
		return minWire
	}
	for i, bucket := range bucketWireSizes {
		if bucket < minWire {
			continue
		}
		if bucket > maxWire {
			break
		}
		if random&3 == 0 && i+1 < len(bucketWireSizes) && bucketWireSizes[i+1] <= maxWire {
			return bucketWireSizes[i+1]
		}
		return bucket
	}
	spread := min(32, maxWire-minWire) + 1
	return minWire + int((random>>2)%uint64(spread))
}

// policyName values used in reports.
const (
	policyNeural = "neural"
	policyBucket = "bucket"
	policyNone   = "none"
)

// shapeTrace returns the envelope length the named policy chooses for each
// workload packet, sealing them in order with no lower limit than
// cuventransport.MaxDatagramSize.
func shapeTrace(name string, model *shaping.Model, workload Trace, seed uint64, label string) ([]int, error) {
	sizes := make([]int, len(workload))
	switch name {
	case policyNone:
		for i, p := range workload {
			sizes[i] = minWire(p)
		}
	case policyBucket:
		r := newRNG(seed, label)
		for i, p := range workload {
			sizes[i] = bucketSize(r.src.Uint64(), minWire(p), cuventransport.MaxDatagramSize)
		}
	case policyNeural:
		sim, err := shaping.NewSimulator(model, streamSeed(seed, label))
		if err != nil {
			return nil, err
		}
		for i, p := range workload {
			size, ok := sim.TargetSize(p.Dir, p.Kind, minWire(p), cuventransport.MaxDatagramSize, p.Time)
			if !ok && minWire(p) < cuventransport.MaxDatagramSize {
				return nil, errUnusableModel
			}
			sizes[i] = size
		}
	}
	return sizes, nil
}
