package pathclass

import (
	"errors"
	"sync"

	"github.com/yujielab/cuven-vpn/core/tinynn"
)

// The U3 classifier (DESIGN12 U3): a tinynn model at the throttle site over Sketch, with one output, the suspect
// score for a policer, monotone non-decreasing in every MonotoneFeatures input by the sign proof tinynn checks at
// load. Its decision threshold is folded into the output bias, so a window is suspect when the score is above 0. It
// acts only through Guarded: one-sided, inside the loss band, never clearing the rule's verdict.
//
// Measured (testdata/u3-candidate.cvnn, rebuilt byte for byte by cmd/cuven-throttle-train's TestClassifierReproduces
// from testdata/sim-stack-train-2026-12-02.jsonl, windows of the real stack in the Sim). On held-out windows
// (internal/sim Library: combinations of rate, bucket depth, queue and delay the training never ran, and unseen
// random-loss levels), R1 with the classifier misses 34.8 % of policed windows against R1's 49.6 % and TR1's 35.2 %,
// with no clean window suspect, two queue windows moved (R1 2, TR1 3), and 36 of 54 random-loss windows marked for
// loss (R1 17, TR1 36). On the standard cells it misses none (R1 39 %) at R1's false-suspect rate (1/129; TR1 3/129)
// but marks 41 of 54 random-loss windows (R1 27, TR1 32): it tells policers from queue drops better than from random
// loss. On the real-time harness's windows it misses none and suspects none. It does not beat TR1 on misses by
// DESIGN12's three points, so by rule R it is not the acting rule: it is EXP, the throttle shadow's candidate when a
// module carries it. Most remaining misses are policers whose windows lose under 1 %, below the band it may act in.

// SketchSchema identifies Sketch's feature layout in a CVNN1 file (tinynn.Model.Schema).
const SketchSchema uint16 = 0x5533

// SketchScale maps a Sketch feature to the model's real input: f / SketchScale (0–64), which Q8 encodes exactly.
const SketchScale = 64

// Scorer decides whether a sketch is suspect.
type Scorer interface {
	Suspect(f [SketchSize]int16) bool
}

// Suspect implements Scorer for the linear baseline.
func (l Linear) Suspect(f [SketchSize]int16) bool { return l.Score(f) > 0 }

// Classifier is a loaded U3 model. It is safe for concurrent use.
type Classifier struct {
	m  *tinynn.Model
	mu sync.Mutex
	sc *tinynn.Scratch
}

// LoadClassifier loads a CVNN1 file for the throttle site (every load-time proof and self-test runs) and checks
// that it reads Sketch and has one output proven monotone.
func LoadClassifier(data []byte) (*Classifier, error) {
	m, err := tinynn.Load(data, tinynn.SiteThrottle)
	if err != nil {
		return nil, err
	}
	if m.Schema != SketchSchema || m.Inputs() != SketchSize || m.Outputs() != 1 {
		return nil, errors.New("pathclass: not a throttle classifier over the window sketch")
	}
	first, last := m.Layers[0], m.Layers[len(m.Layers)-1]
	if len(first.SignMask) != SketchSize || len(last.Monotone) != 1 || !last.Monotone[0] {
		return nil, errors.New("pathclass: the classifier's score is not proven monotone")
	}
	for _, i := range MonotoneFeatures {
		if first.SignMask[i] <= 0 {
			return nil, errors.New("pathclass: a throttling feature is not sign-constrained")
		}
	}
	return &Classifier{m: m, sc: m.NewScratch()}, nil
}

// Inputs returns a sketch as the model's Q8 inputs.
func Inputs(f [SketchSize]int16) []int16 {
	x := make([]int16, SketchSize)
	for i, v := range f {
		x[i] = int16(int32(v) * tinynn.One / SketchScale)
	}
	return x
}

// Score returns the model's suspect score of a sketch (Q8; suspect above 0).
func (c *Classifier) Score(f [SketchSize]int16) int32 {
	var x [SketchSize]int16
	for i, v := range f {
		x[i] = int16(int32(v) * tinynn.One / SketchScale)
	}
	var out [1]int32
	c.mu.Lock()
	ok := c.m.InferDense(c.sc, x[:], out[:])
	c.mu.Unlock()
	if !ok {
		return -1
	}
	return out[0]
}

// Suspect implements Scorer.
func (c *Classifier) Suspect(f [SketchSize]int16) bool { return c.Score(f) > 0 }
