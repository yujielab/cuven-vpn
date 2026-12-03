package train

import (
	"errors"
	"fmt"
	"math"

	"github.com/yujielab/cuven-vpn/core/tinynn"
)

// ExportOptions describe the CVNN1 file Export writes.
type ExportOptions struct {
	Site   tinynn.Site
	Schema uint16
	// Box is the declared input box of a dense net, in real units; inputs
	// are quantised to Q8 and clamped to it.
	BoxLo, BoxHi []float64
	// Tests are the self-test inputs (at least tinynn.MinSelfTests); their
	// expected outputs are computed by integer inference.
	Tests []Sample
	// Margin widens the proven output bounds before they are declared, in
	// Q8 units (0: declare exactly the proof).
	Margin int32
	Meta   []byte
}

// shiftFor chooses the largest scale exponent at which every weight of the
// layer fits int16 with headroom, and the biases fit int32.
func shiftFor(w, b []float64) (uint8, error) {
	var maxW, maxB float64
	for _, v := range w {
		maxW = max(maxW, math.Abs(v))
	}
	for _, v := range b {
		maxB = max(maxB, math.Abs(v))
	}
	for s := tinynn.MaxShift; s >= 0; s-- {
		if math.Round(maxW*float64(int(1)<<s)) <= math.MaxInt16 &&
			math.Round(maxB*float64(int64(1)<<(s+8))) <= math.MaxInt32 {
			return uint8(s), nil
		}
	}
	return 0, fmt.Errorf("train: weights up to %g, biases up to %g do not fit", maxW, maxB)
}

// Quantize returns Q8 inputs for a dense sample, clamped to the box.
func Quantize(x, lo, hi []float64) []int16 {
	out := make([]int16, len(x))
	for i, v := range x {
		q := math.Round(min(max(v, lo[i]), hi[i]) * tinynn.One)
		out[i] = int16(min(max(q, math.MinInt16), math.MaxInt16))
	}
	return out
}

// Export quantises n into a tinynn model, computes its self-test outputs by
// integer inference, declares the proven output bounds, and runs the full
// load-time Check.
func (n *Net) Export(opt ExportOptions) (*tinynn.Model, error) {
	m := &tinynn.Model{Site: opt.Site, Schema: opt.Schema, Meta: opt.Meta}
	for l := range n.W {
		s, err := shiftFor(n.W[l], n.B[l])
		if err != nil {
			return nil, err
		}
		layer := tinynn.Layer{In: n.Sizes[l], Out: n.Sizes[l+1], Act: n.Acts[l], Shift: s}
		scaleW := float64(int(1) << s)
		scaleB := float64(int64(1) << (s + 8))
		layer.Weights = make([]int16, len(n.W[l]))
		for i, w := range n.W[l] {
			layer.Weights[i] = int16(math.Round(w * scaleW))
		}
		layer.Biases = make([]int32, len(n.B[l]))
		for i, b := range n.B[l] {
			layer.Biases[i] = int32(math.Round(b * scaleB))
		}
		if l == 0 {
			layer.Sparse = n.Sparse
			if n.Sparse {
				layer.MaxActive_ = n.MaxActive
			}
			layer.SignMask = n.SignMask
		}
		if l == len(n.W)-1 {
			layer.Monotone = n.Monotone
		}
		m.Layers = append(m.Layers, layer)
	}
	if !n.Sparse {
		if len(opt.BoxLo) != n.Sizes[0] || len(opt.BoxHi) != n.Sizes[0] {
			return nil, errors.New("train: a dense net needs an input box")
		}
		m.Box.Lo = Quantize(opt.BoxLo, opt.BoxLo, opt.BoxHi)
		m.Box.Hi = Quantize(opt.BoxHi, opt.BoxLo, opt.BoxHi)
	}
	// Declare the proven bounds, then compute the self-tests.
	lo, hi := m.Bounds()
	m.OutLo, m.OutHi = make([]int32, len(lo)), make([]int32, len(hi))
	for i := range lo {
		m.OutLo[i] = int32(max(lo[i]-int64(opt.Margin), math.MinInt32))
		m.OutHi[i] = int32(min(hi[i]+int64(opt.Margin), math.MaxInt32))
	}
	sc := m.NewScratch()
	for _, s := range opt.Tests {
		t := tinynn.SelfTest{Want: make([]int32, m.Outputs())}
		var ok bool
		if n.Sparse {
			t.Active = append([]uint16{}, s.Active...)
			ok = m.InferSparse(sc, t.Active, t.Want)
		} else {
			t.Dense = Quantize(s.Dense, opt.BoxLo, opt.BoxHi)
			ok = m.InferDense(sc, t.Dense, t.Want)
		}
		if !ok {
			return nil, errors.New("train: a self-test input does not fit the model")
		}
		m.Tests = append(m.Tests, t)
	}
	if err := m.Check(); err != nil {
		return nil, err
	}
	return m, nil
}
