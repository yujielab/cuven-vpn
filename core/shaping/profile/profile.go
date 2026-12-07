// Package profile is Solomon's runtime flow profile (DESIGN19 §2.3, the 2026-12 Solomon push): the size and timing
// statistics of real HTTP/3 browsing that the carrier's shaping aims at, per direction. tlab owns the
// classifier-driven target (a JSON file in this format); Builtin is tlab's h3-browse-v1 (core/h3profile/profiles on
// claude/r16-tlab): 200 plain-HTTP/3 lab traces, not real browsing, to be replaced as tlab refines it.
//
// The QUIC wire policy (WirePolicy) is the first consumer: instead of padding every ack-eliciting packet up a fixed
// ladder of eleven sizes (itself a fingerprint: a browser's packet sizes are not eleven values), it draws each
// packet's size from the profile's distribution conditioned on being at least the packet's own size, so short
// packets take browsing-like sizes and full-size bulk packets cost nothing. A byte budget bounds the overhead.
package profile

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// Format and Version identify a profile file.
const (
	Format  = "cuven-flow-profile"
	Version = 1
)

// Profile is a flow profile. Sizes are UDP payload lengths (the QUIC packet on the wire, AEAD tag included).
type Profile struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	// Source says where the numbers come from (a capture summary, or "stand-in").
	Source string    `json:"source"`
	Up     Direction `json:"up"`
	Down   Direction `json:"down"`
	// BurstGapMs: packets closer than this belong to one burst.
	BurstGapMs float64 `json:"burstGapMs"`
	// Burst and Idle are the timing statistics (used by the timing shaper; WirePolicy ignores them).
	Burst Burst `json:"burst"`
	Idle  Idle  `json:"idle"`
}

// Idle describes idle periods between bursts.
type Idle struct {
	GapMs Hist `json:"gapMs"`
}

// Direction is one direction's statistics.
type Direction struct {
	// Sizes is the size histogram of ack-eliciting packets: [upper bound, weight] pairs, ascending bounds. A packet
	// drawn from a bin takes a size uniform in (previous bound, bound].
	Sizes Hist `json:"sizes"`
}

// Burst describes request/response bursts (Profile.BurstGapMs splits them).
type Burst struct {
	GapMs        Hist    `json:"gapMs"`
	UpPerBurst   Hist    `json:"upPerBurst"`
	DownPerBurst Hist    `json:"downPerBurst"`
}

// Hist is a histogram as [upper bound, weight] pairs with ascending bounds.
type Hist [][2]float64

//go:embed builtin.json
var builtinJSON []byte

// Builtin returns the built-in stand-in profile.
func Builtin() *Profile {
	p, err := Parse(builtinJSON)
	if err != nil {
		panic("profile: builtin: " + err.Error())
	}
	return p
}

// Parse decodes and checks a profile.
func Parse(data []byte) (*Profile, error) {
	var p Profile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if p.Format != Format || p.Version != Version {
		return nil, fmt.Errorf("profile: format %q version %d, want %q %d", p.Format, p.Version, Format, Version)
	}
	for name, h := range map[string]Hist{"up.sizes": p.Up.Sizes, "down.sizes": p.Down.Sizes} {
		if err := h.check(1, 65527); err != nil {
			return nil, fmt.Errorf("profile: %s: %w", name, err)
		}
	}
	return &p, nil
}

func (h Hist) check(lo, hi float64) error {
	if len(h) == 0 {
		return errors.New("empty")
	}
	total := 0.0
	for i, b := range h {
		if b[0] < lo || b[0] > hi || b[1] < 0 || (i > 0 && b[0] <= h[i-1][0]) {
			return fmt.Errorf("bin %d out of order or range", i)
		}
		total += b[1]
	}
	if total <= 0 {
		return errors.New("zero weight")
	}
	return nil
}

// sampler draws sizes from a direction's histogram conditioned on a minimum.
type sampler struct {
	bounds []int     // integer upper bounds, ascending
	lower  []int     // each bin's exclusive lower bound
	cum    []float64 // cumulative weights
}

func newSampler(h Hist) sampler {
	var s sampler
	prev, acc := 0, 0.0
	for _, b := range h {
		ub := int(b[0])
		if ub <= prev {
			continue
		}
		acc += b[1]
		s.bounds, s.lower, s.cum = append(s.bounds, ub), append(s.lower, prev), append(s.cum, acc)
		prev = ub
	}
	return s
}

// draw returns a size ≥ min and ≤ max with the histogram's distribution conditioned on [min, max], using u, v ∈
// [0, 1). It returns min when the histogram has no weight there.
func (s sampler) draw(min, max int, u, v float64) int {
	// Weight below min: whole bins under it plus the part of the bin holding it.
	below := s.massBelow(min)
	above := s.massBelow(max + 1)
	if above <= below {
		return min
	}
	x := below + u*(above-below)
	i := sort.SearchFloat64s(s.cum, x)
	if i >= len(s.bounds) {
		return min
	}
	lo, hi := s.lower[i]+1, s.bounds[i]
	lo, hi = maxInt(lo, min), minInt(hi, max)
	if hi < lo {
		return min
	}
	return lo + int(v*float64(hi-lo+1))
}

// massBelow is the cumulative weight of sizes < n (bins split uniformly).
func (s sampler) massBelow(n int) float64 {
	i := sort.SearchInts(s.bounds, n) // first bound ≥ n
	base := 0.0
	if i > 0 {
		base = s.cum[i-1]
	}
	if i >= len(s.bounds) {
		return base
	}
	w := s.cum[i] - base
	width := s.bounds[i] - s.lower[i]
	part := float64(n-1-s.lower[i]) / float64(width)
	return base + w*clamp01(part)
}

func clamp01(x float64) float64 { return min(1, max(0, x)) }
func maxInt(a, b int) int       { return max(a, b) }
func minInt(a, b int) int       { return min(a, b) }
