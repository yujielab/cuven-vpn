// Package solve is the offline half of DESIGN12-U1: an exact evaluator of
// length leakage for any size channel and traffic prior, and a solver for the
// optimal post-processing channel over the default bucket draw.
//
// The runtime channel (core/shaping/channel) draws the default padding size
// d = cuventransport.BucketSize(...) first and then a wire size w >= d from a
// precomputed table row Q(.|d). Since w is a randomised function of d alone,
// the data-processing inequality gives I(T;W) <= I(T;D) for every prior over
// true lengths T: the post-processed sizes never reveal more than default
// padding. This package computes both sides exactly, chooses Q to minimise
// I(T;W) + lambda * (padding added above d), and certifies the result with a
// variational dual bound (an optimality certificate).
//
// Everything here runs offline (trainer, CI); nothing is solved on a device.
// All arithmetic uses detmath and explicit float64 conversions, so a solve
// produces the same bits on every architecture.
package solve

import (
	"slices"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// Step is the output granularity of channel tables, in bytes.
const Step = 16

// Atom is one point of a discrete distribution over envelope lengths.
type Atom struct {
	Size int
	P    float64
}

// unbucketedSpread is the default policy's padding range when no bucket fits.
const unbucketedSpread = 32

// Draw returns the exact distribution of cuventransport.BucketSize for an
// envelope of unpadded length minWire under limit maxWire, with atoms in
// ascending size. The non-bucket branch is uniform over its spread; the real
// draw takes a 62-bit word modulo the spread, a bias below 2^-56 for
// a spread of at most 33.
func Draw(minWire, maxWire int) []Atom {
	if maxWire <= minWire {
		return []Atom{{minWire, 1}}
	}
	buckets := cuventransport.WireBuckets()
	for i, b := range buckets {
		if b < minWire {
			continue
		}
		if b > maxWire {
			break
		}
		if i+1 < len(buckets) && buckets[i+1] <= maxWire {
			return []Atom{{b, 0.75}, {buckets[i+1], 0.25}}
		}
		return []Atom{{b, 1}}
	}
	spread := min(unbucketedSpread, maxWire-minWire) + 1
	out := make([]Atom, spread)
	for i := range out {
		out[i] = Atom{minWire + i, 1 / float64(spread)}
	}
	return out
}

// DrawClasses returns the bucket values at or below limit: the default draws
// a channel table has a row for. Any other draw passes through unchanged.
func DrawClasses(limit int) []int {
	var out []int
	for _, b := range cuventransport.WireBuckets() {
		if b <= limit {
			out = append(out, b)
		}
	}
	return out
}

// Alphabet returns the wire sizes a table for limit may output: every bucket
// value at or below limit, every multiple of Step from the smallest bucket up
// to limit, and limit itself.
func Alphabet(limit int) []int {
	classes := DrawClasses(limit)
	if len(classes) == 0 {
		return nil
	}
	out := append([]int(nil), classes...)
	for w := (classes[0] + Step - 1) / Step * Step; w <= limit; w += Step {
		out = append(out, w)
	}
	out = append(out, limit)
	slices.Sort(out)
	return slices.Compact(out)
}

// Support returns the outputs a row for draw d may use under limit: the
// alphabet values in [d, limit].
func Support(d, limit int) []int {
	var out []int
	for _, w := range Alphabet(limit) {
		if w >= d {
			out = append(out, w)
		}
	}
	return out
}
