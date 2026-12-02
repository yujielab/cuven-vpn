package solve

import (
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/yujielab/cuven-vpn/core/shaping/internal/detmath"
)

// Prior is a distribution over true (unpadded) envelope lengths. Weights need
// not be normalised; Normalize returns a canonical copy.
type Prior []Atom

// Normalize returns the prior for limit: sizes clamped to [1, limit], equal
// sizes merged, ascending, weights summing to 1. It fails on a negative or
// non-finite weight or an empty prior.
func (p Prior) Normalize(limit int) (Prior, error) {
	if limit < 1 {
		return nil, errors.New("solve: limit below 1")
	}
	merged := map[int]float64{}
	var total float64
	for _, a := range p {
		if math.IsNaN(a.P) || math.IsInf(a.P, 0) || a.P < 0 {
			return nil, fmt.Errorf("solve: invalid weight %v for size %d", a.P, a.Size)
		}
		if a.P == 0 {
			continue
		}
		merged[min(max(a.Size, 1), limit)] += a.P
		total += a.P
	}
	if total <= 0 {
		return nil, errors.New("solve: empty prior")
	}
	out := make(Prior, 0, len(merged))
	for s, w := range merged {
		out = append(out, Atom{s, w / total})
	}
	slices.SortFunc(out, func(a, b Atom) int { return a.Size - b.Size })
	return out, nil
}

// Channel is a post-processing table for one limit: Rows[d] is the
// distribution of the wire size given the default draw d. A draw without a
// row, which includes every non-bucket draw, is sent unchanged.
type Channel struct {
	Limit int
	Rows  map[int][]Atom
}

// Identity is the channel that sends every draw unchanged: default padding.
func Identity(limit int) Channel { return Channel{Limit: limit} }

// Validate checks the channel's structural safety conditions: every row is a
// distribution over sizes in [d, Limit], keyed by a bucket value at or below
// Limit. Any channel passing it satisfies I(T;W) <= I(T;D) for every prior.
func (c Channel) Validate() error {
	classes := DrawClasses(c.Limit)
	for d, row := range c.Rows {
		if !slices.Contains(classes, d) {
			return fmt.Errorf("solve: row for %d, not a bucket value at or below %d", d, c.Limit)
		}
		var sum float64
		for _, a := range row {
			if a.Size < d || a.Size > c.Limit {
				return fmt.Errorf("solve: row %d outputs %d outside [%d, %d]", d, a.Size, d, c.Limit)
			}
			if math.IsNaN(a.P) || a.P < 0 || a.P > 1 {
				return fmt.Errorf("solve: row %d has probability %v", d, a.P)
			}
			sum += a.P
		}
		if math.Abs(sum-1) > 1e-9 {
			return fmt.Errorf("solve: row %d sums to %v", d, sum)
		}
	}
	return nil
}

// row returns the output distribution for draw d.
func (c Channel) row(d int) []Atom {
	if r, ok := c.Rows[d]; ok {
		return r
	}
	return []Atom{{d, 1}}
}

// Report is the exact leakage of one channel on one prior at one limit. All
// information quantities are in bits; Guess is the probability that the best
// guess of the exact true length from the observed size is right; Padding is
// mean added bytes over mean true bytes.
type Report struct {
	Limit int
	// HT is the entropy of the true length.
	HT float64
	// Default padding (the bucket draw D) and the channel output W.
	ID, IW         float64
	GuessD, GuessW float64
	PadD, PadW     float64
}

// HTD and HTW return the remaining uncertainty H(T|D) and H(T|W).
func (r Report) HTD() float64 { return r.HT - r.ID }

// HTW returns H(T|W), the remaining uncertainty after the channel.
func (r Report) HTW() float64 { return r.HT - r.IW }

const ln2 = 0.693147180559945309417232121458176568

// log2 is a portable base-2 logarithm.
func log2(x float64) float64 { return detmath.Log(x) / ln2 }

// plog2 returns -p*log2(p), 0 for p <= 0.
func plog2(p float64) float64 {
	if p <= 0 {
		return 0
	}
	return -float64(p * log2(p))
}

// Evaluate computes the exact leakage of the bucket draw and of c on prior.
func Evaluate(prior Prior, c Channel) (Report, error) {
	if err := c.Validate(); err != nil {
		return Report{}, err
	}
	p, err := prior.Normalize(c.Limit)
	if err != nil {
		return Report{}, err
	}
	n := c.Limit + 1
	pd, pw := make([]float64, n), make([]float64, n)
	bestD, bestW := make([]float64, n), make([]float64, n)
	condW := make([]float64, n)
	var touched []int
	r := Report{Limit: c.Limit}
	var hDgivenT, hWgivenT, meanT, meanD, meanW float64
	for _, t := range p {
		r.HT += plog2(t.P)
		meanT += float64(t.P * float64(t.Size))
		draw := Draw(t.Size, c.Limit)
		var hd float64
		for _, d := range draw {
			hd += plog2(d.P)
			j := float64(t.P * d.P)
			pd[d.Size] += j
			bestD[d.Size] = max(bestD[d.Size], j)
			meanD += float64(j * float64(d.Size))
			for _, w := range c.row(d.Size) {
				if condW[w.Size] == 0 {
					touched = append(touched, w.Size)
				}
				condW[w.Size] += float64(d.P * w.P)
			}
		}
		hDgivenT += float64(t.P * hd)
		var hw float64
		for _, w := range touched {
			q := condW[w]
			hw += plog2(q)
			j := float64(t.P * q)
			pw[w] += j
			bestW[w] = max(bestW[w], j)
			meanW += float64(j * float64(w))
			condW[w] = 0
		}
		touched = touched[:0]
		hWgivenT += float64(t.P * hw)
	}
	var hD, hW float64
	for i := range n {
		hD += plog2(pd[i])
		hW += plog2(pw[i])
		r.GuessD += bestD[i]
		r.GuessW += bestW[i]
	}
	r.ID = max(hD-hDgivenT, 0)
	r.IW = max(hW-hWgivenT, 0)
	r.PadD = (meanD - meanT) / meanT
	r.PadW = (meanW - meanT) / meanT
	return r, nil
}
