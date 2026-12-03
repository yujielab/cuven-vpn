// Package train is the float64 side of tinynn: a small multilayer
// perceptron trained with Adam, sign-constraint projection for monotone
// models, and export to a CVNN1 model whose integer inference tinynn checks
// at load. It runs offline only (trainers, CI), never on a device.
//
// Every product that feeds a sum is wrapped in an explicit float64
// conversion, so Go never fuses it into an FMA on arm64 and a seeded run
// gives the same bits on every architecture; exp and log come from
// core/internal/detmath.
package train

import (
	"errors"
	"fmt"
	"math"

	"github.com/yujielab/cuven-vpn/core/internal/detmath"
	"github.com/yujielab/cuven-vpn/core/tinynn"
)

// Net is a float model with the same shape as a tinynn model.
type Net struct {
	Sizes []int // inputs, hidden..., outputs
	Acts  []tinynn.Activation
	W     [][]float64 // per layer, Out x In row-major
	B     [][]float64
	// Sparse makes the first layer's input a set of active rows worth 1.
	Sparse    bool
	MaxActive int
	// SignMask constrains the first layer: every weight of input i has the
	// sign of SignMask[i] (0: free). Monotone outputs are made monotone in
	// the masked inputs by keeping every later weight non-negative.
	SignMask []int8
	Monotone []bool
}

// New returns a net with weights drawn from rng (uniform, scaled by
// 1/sqrt(fan-in)) and zero biases.
func New(sizes []int, acts []tinynn.Activation, rng func() float64) (*Net, error) {
	if len(sizes) < 2 || len(acts) != len(sizes)-1 {
		return nil, errors.New("train: sizes and activations disagree")
	}
	n := &Net{Sizes: sizes, Acts: acts}
	for l := range len(sizes) - 1 {
		in, out := sizes[l], sizes[l+1]
		scale := 1 / math.Sqrt(float64(in))
		w := make([]float64, in*out)
		for i := range w {
			w[i] = float64(scale * (2*rng() - 1))
		}
		n.W = append(n.W, w)
		n.B = append(n.B, make([]float64, out))
	}
	return n, nil
}

func act(a tinynn.Activation, x float64) float64 {
	switch a {
	case tinynn.ReLU:
		return max(x, 0)
	case tinynn.HardTanh:
		return min(max(x, -1), 1)
	}
	return x
}

func dact(a tinynn.Activation, x float64) float64 {
	switch a {
	case tinynn.ReLU:
		if x > 0 {
			return 1
		}
		return 0
	case tinynn.HardTanh:
		if x > -1 && x < 1 {
			return 1
		}
		return 0
	}
	return 1
}

// Sample is one training example: Dense inputs (or Active rows when the net
// is sparse) and a target.
type Sample struct {
	Dense  []float64
	Active []uint16
	// Class is the target of a classification loss; Target of a regression.
	Class  int
	Target []float64
}

// trace holds one forward pass.
type trace struct {
	pre, post [][]float64
}

func (n *Net) forward(s *Sample, tr *trace) []float64 {
	layers := len(n.W)
	if tr.pre == nil {
		tr.pre, tr.post = make([][]float64, layers), make([][]float64, layers)
		for l := range layers {
			tr.pre[l] = make([]float64, n.Sizes[l+1])
			tr.post[l] = make([]float64, n.Sizes[l+1])
		}
	}
	for l := range layers {
		in, out := n.Sizes[l], n.Sizes[l+1]
		w := n.W[l]
		for o := range out {
			acc := n.B[l][o]
			switch {
			case l == 0 && n.Sparse:
				for _, r := range s.Active {
					acc += w[o*in+int(r)]
				}
			case l == 0:
				for i, x := range s.Dense {
					acc += float64(w[o*in+i] * x)
				}
			default:
				prev := tr.post[l-1]
				for i, x := range prev {
					acc += float64(w[o*in+i] * x)
				}
			}
			tr.pre[l][o] = acc
			tr.post[l][o] = act(n.Acts[l], acc)
		}
	}
	return tr.post[layers-1]
}

// Predict evaluates the float net.
func (n *Net) Predict(s *Sample) []float64 {
	var tr trace
	return append([]float64(nil), n.forward(s, &tr)...)
}

// Loss chooses the training objective.
type Loss int

const (
	// SoftmaxCE is softmax cross-entropy on Class.
	SoftmaxCE Loss = iota
	// MSE is mean squared error on Target.
	MSE
)

// Options control Fit.
type Options struct {
	Loss   Loss
	Epochs int
	Batch  int
	Rate   float64
	// L2 is a weight decay coefficient.
	L2 float64
	// Shuffle returns a permutation of [0, n) for each epoch; nil keeps the
	// order.
	Shuffle func(n int) []int
}

// Fit trains n on data with Adam and returns the mean loss of the last
// epoch. After every step the sign constraints are re-imposed.
func (n *Net) Fit(data []Sample, opt Options) (float64, error) {
	if len(data) == 0 || opt.Epochs < 1 || opt.Batch < 1 || opt.Rate <= 0 {
		return 0, errors.New("train: empty data or bad options")
	}
	layers := len(n.W)
	gw := make([][]float64, layers)
	gb := make([][]float64, layers)
	for l := range layers {
		gw[l] = make([]float64, len(n.W[l]))
		gb[l] = make([]float64, len(n.B[l]))
	}
	adamW := newAdam(n.W, opt.Rate)
	adamB := newAdam(n.B, opt.Rate)
	var tr trace
	delta := make([][]float64, layers)
	for l := range layers {
		delta[l] = make([]float64, n.Sizes[l+1])
	}
	n.project()
	var last float64
	for range opt.Epochs {
		order := make([]int, len(data))
		if opt.Shuffle != nil {
			order = opt.Shuffle(len(data))
		} else {
			for i := range order {
				order[i] = i
			}
		}
		var total float64
		for start := 0; start < len(order); start += opt.Batch {
			end := min(start+opt.Batch, len(order))
			for l := range layers {
				clear(gw[l])
				clear(gb[l])
			}
			for _, idx := range order[start:end] {
				s := &data[idx]
				for _, r := range s.Active {
					if int(r) >= n.Sizes[0] {
						return 0, fmt.Errorf("train: active row %d of %d", r, n.Sizes[0])
					}
				}
				out := n.forward(s, &tr)
				l := layers - 1
				switch opt.Loss {
				case SoftmaxCE:
					if s.Class < 0 || s.Class >= len(out) {
						return 0, fmt.Errorf("train: class %d of %d", s.Class, len(out))
					}
					top := out[0]
					for _, v := range out {
						top = max(top, v)
					}
					var sum float64
					for _, v := range out {
						sum += detmath.Exp(v - top)
					}
					for o, v := range out {
						p := detmath.Exp(v-top) / sum
						if o == s.Class {
							total -= detmath.Log(max(p, 1e-300))
							p--
						}
						delta[l][o] = float64(p * dact(n.Acts[l], tr.pre[l][o]))
					}
				case MSE:
					if len(s.Target) != len(out) {
						return 0, errors.New("train: target size")
					}
					for o, v := range out {
						e := v - s.Target[o]
						total += float64(e * e)
						delta[l][o] = float64(2 * float64(e*dact(n.Acts[l], tr.pre[l][o])))
					}
				}
				for l := layers - 1; l >= 0; l-- {
					in := n.Sizes[l]
					for o, d := range delta[l] {
						if d == 0 {
							continue
						}
						gb[l][o] += d
						row := gw[l][o*in : (o+1)*in]
						switch {
						case l == 0 && n.Sparse:
							for _, r := range s.Active {
								row[r] += d
							}
						case l == 0:
							for i, x := range s.Dense {
								row[i] += float64(d * x)
							}
						default:
							for i, x := range tr.post[l-1] {
								row[i] += float64(d * x)
							}
						}
					}
					if l == 0 {
						break
					}
					for i := range in {
						var acc float64
						for o, d := range delta[l] {
							acc += float64(n.W[l][o*in+i] * d)
						}
						delta[l-1][i] = float64(acc * dact(n.Acts[l-1], tr.pre[l-1][i]))
					}
				}
			}
			scale := 1 / float64(end-start)
			for l := range layers {
				if opt.L2 > 0 {
					for i, w := range n.W[l] {
						gw[l][i] += float64(float64(opt.L2*w) * float64(end-start))
					}
				}
			}
			adamW.step(n.W, gw, scale)
			adamB.step(n.B, gb, scale)
			n.project()
		}
		last = total / float64(len(data))
	}
	return last, nil
}

// project re-imposes the sign mask on the first layer and, when outputs are
// declared monotone, non-negative weights on every later layer.
func (n *Net) project() {
	if n.SignMask == nil {
		return
	}
	in := n.Sizes[0]
	for o := range n.Sizes[1] {
		for i, s := range n.SignMask {
			w := &n.W[0][o*in+i]
			if (s > 0 && *w < 0) || (s < 0 && *w > 0) {
				*w = 0
			}
		}
	}
	if n.Monotone == nil {
		return
	}
	for l := 1; l < len(n.W); l++ {
		for i, w := range n.W[l] {
			if w < 0 {
				n.W[l][i] = 0
			}
		}
	}
}

type adam struct {
	rate   float64
	p1, p2 float64 // b1^t and b2^t
	m, v   [][]float64
	b1, b2 float64
}

func newAdam(params [][]float64, rate float64) *adam {
	a := &adam{rate: rate, b1: 0.9, b2: 0.999, p1: 1, p2: 1}
	for _, p := range params {
		a.m = append(a.m, make([]float64, len(p)))
		a.v = append(a.v, make([]float64, len(p)))
	}
	return a
}

func (a *adam) step(params, grads [][]float64, scale float64) {
	a.p1 *= a.b1
	a.p2 *= a.b2
	c1, c2 := 1-a.p1, 1-a.p2
	for l, p := range params {
		for i := range p {
			g := float64(grads[l][i] * scale)
			a.m[l][i] = float64(a.b1*a.m[l][i]) + float64((1-a.b1)*g)
			a.v[l][i] = float64(a.b2*a.v[l][i]) + float64(float64((1-a.b2)*g)*g)
			mh := a.m[l][i] / c1
			vh := a.v[l][i] / c2
			p[i] -= float64(a.rate*mh) / (math.Sqrt(vh) + 1e-8)
		}
	}
}
