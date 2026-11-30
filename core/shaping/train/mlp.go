package train

import (
	"math"
	"strconv"

	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/detmath"
)

// mlp is a fully connected network with tanh hidden layers and a linear
// output layer, stored as one flat parameter vector. Its forward pass matches
// the shaping package's inference bit for bit: the sparse first layer skips
// zero inputs and sums in index order from the bias, later layers add the
// bias to detmath.Dot, and every product is explicitly rounded so no platform
// fuses it with the addition.
type mlp struct {
	layers []mlpLayer
	params []float64
	grads  []float64
}

type mlpLayer struct {
	inputs, outputs int
	weights, biases int // Offsets into params.
}

func newMLP(sizes []int) *mlp {
	m := &mlp{}
	offset := 0
	for i := 0; i+1 < len(sizes); i++ {
		layer := mlpLayer{inputs: sizes[i], outputs: sizes[i+1], weights: offset}
		offset += layer.inputs * layer.outputs
		layer.biases = offset
		offset += layer.outputs
		m.layers = append(m.layers, layer)
	}
	m.params = make([]float64, offset)
	m.grads = make([]float64, offset)
	return m
}

// initialise draws Glorot-uniform weights; the output layer is scaled by
// outputScale (0 gives a uniform initial policy).
func (m *mlp) initialise(r *rng, outputScale float64) {
	for li, layer := range m.layers {
		scale := math.Sqrt(6 / float64(layer.inputs+layer.outputs))
		if li == len(m.layers)-1 {
			scale *= outputScale
		}
		for i := range layer.inputs * layer.outputs {
			m.params[layer.weights+i] = r.weight(scale)
		}
	}
}

// activations allocates per-layer activation buffers; acts[0] is the input.
func (m *mlp) activations() [][]float64 {
	acts := [][]float64{make([]float64, m.layers[0].inputs)}
	for _, layer := range m.layers {
		acts = append(acts, make([]float64, layer.outputs))
	}
	return acts
}

// forward fills acts[1:] from acts[0] and returns the output.
func (m *mlp) forward(acts [][]float64) []float64 {
	last := len(m.layers) - 1
	for li, layer := range m.layers {
		in, out := acts[li], acts[li+1]
		for o := range layer.outputs {
			row := m.params[layer.weights+o*layer.inputs : layer.weights+(o+1)*layer.inputs]
			sum := m.params[layer.biases+o]
			if li == 0 { // Sparse input, as the policy applies it.
				for i, w := range row {
					switch x := in[i]; x {
					case 0:
					case 1:
						sum += w
					default:
						sum += float64(w * x)
					}
				}
			} else {
				sum += detmath.Dot(row, in)
			}
			if li < last {
				sum = detmath.Tanh(sum)
			}
			out[o] = sum
		}
	}
	return acts[len(acts)-1]
}

// backward adds the parameter gradient for one example, given the forward
// activations and the loss gradient with respect to the output. delta and
// spare are scratch buffers at least as wide as the widest layer.
func (m *mlp) backward(acts [][]float64, output []float64, delta, spare []float64) {
	delta = delta[:len(output)]
	copy(delta, output)
	for li := len(m.layers) - 1; li >= 0; li-- {
		layer := m.layers[li]
		in := acts[li]
		for o, d := range delta {
			if d == 0 {
				continue
			}
			m.grads[layer.biases+o] += d
			grad := m.grads[layer.weights+o*layer.inputs : layer.weights+(o+1)*layer.inputs]
			for i, x := range in {
				if x != 0 {
					grad[i] += float64(d * x)
				}
			}
		}
		if li == 0 {
			return
		}
		next := spare[:layer.inputs]
		clear(next)
		for o, d := range delta {
			if d == 0 {
				continue
			}
			row := m.params[layer.weights+o*layer.inputs : layer.weights+(o+1)*layer.inputs]
			for i, w := range row {
				next[i] += float64(w * d)
			}
		}
		for i, h := range in {
			next[i] = float64(next[i] * (1 - float64(h*h)))
		}
		delta, spare = next, delta[:cap(delta)]
	}
}

func (m *mlp) widest() int {
	w := 0
	for _, layer := range m.layers {
		w = max(w, layer.inputs, layer.outputs)
	}
	return w
}

// model converts the network to a shaping model, rounding every parameter to
// six significant digits so the file stays small; the rounded model is the
// one evaluated and shipped.
func (m *mlp) model(bins []int) *shaping.Model {
	out := &shaping.Model{Format: shaping.ModelFormat, Version: shaping.ModelVersion, Bins: append([]int(nil), bins...)}
	for li, layer := range m.layers {
		activation := "tanh"
		if li == len(m.layers)-1 {
			activation = "linear"
		}
		l := shaping.Layer{Inputs: layer.inputs, Outputs: layer.outputs, Activation: activation}
		for _, v := range m.params[layer.weights : layer.weights+layer.inputs*layer.outputs] {
			l.Weights = append(l.Weights, round6(v))
		}
		for _, v := range m.params[layer.biases : layer.biases+layer.outputs] {
			l.Biases = append(l.Biases, round6(v))
		}
		out.Layers = append(out.Layers, l)
	}
	return out
}

// round6 rounds v to six significant decimal digits. strconv rounds exactly,
// so the result is the same on every platform.
func round6(v float64) float64 {
	rounded, err := strconv.ParseFloat(strconv.FormatFloat(v, 'g', 6, 64), 64)
	if err != nil {
		return v
	}
	return rounded
}

// adam is the Adam optimiser with optional weight decay and gradient-norm
// clipping.
type adam struct {
	rate, beta1, beta2, epsilon float64
	decay, clip                 float64
	m, v                        []float64
	power1, power2              float64
}

func newAdam(n int, rate float64) *adam {
	return &adam{
		rate: rate, beta1: 0.9, beta2: 0.999, epsilon: 1e-8,
		m: make([]float64, n), v: make([]float64, n), power1: 1, power2: 1,
	}
}

// step applies grads (scaled by scale) to params and clears grads.
func (a *adam) step(params, grads []float64, scale float64) {
	if a.clip > 0 {
		norm := 0.0
		for _, g := range grads {
			g = float64(g * scale)
			norm += float64(g * g)
		}
		if norm = math.Sqrt(norm); norm > a.clip {
			scale = float64(scale * (a.clip / norm))
		}
	}
	a.power1 = float64(a.power1 * a.beta1)
	a.power2 = float64(a.power2 * a.beta2)
	correction1 := 1 - a.power1
	correction2 := 1 - a.power2
	for i, g := range grads {
		g = float64(g * scale)
		if a.decay != 0 {
			g += float64(a.decay * params[i])
		}
		a.m[i] = float64(a.beta1*a.m[i]) + float64((1-a.beta1)*g)
		a.v[i] = float64(a.beta2*a.v[i]) + float64(float64((1-a.beta2)*g)*g)
		mHat := a.m[i] / correction1
		vHat := a.v[i] / correction2
		params[i] -= float64(a.rate*mHat) / (math.Sqrt(vHat) + a.epsilon)
		params[i] = min(max(params[i], -maxParameter), maxParameter)
		grads[i] = 0
	}
}

// maxParameter keeps trained parameters well inside shaping.MaxWeight.
const maxParameter = shaping.MaxWeight / 10
