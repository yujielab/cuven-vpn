package shaping

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	mathrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/detmath"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/feature"
)

//go:embed model/default.json
var defaultModelJSON []byte

var loadDefaultModel = sync.OnceValues(func() (*Model, error) {
	return LoadModel(bytes.NewReader(defaultModelJSON))
})

// DefaultModel returns a copy of the embedded synthetic demonstration model.
func DefaultModel() (*Model, error) {
	m, err := loadDefaultModel()
	if err != nil {
		return nil, err
	}
	return m.Clone(), nil
}

// Neural is an experimental cuventransport.SizePolicy driven by a small
// neural network. It only chooses how many padding bytes an envelope carries;
// the envelope's encryption and authentication never depend on it.
//
// A Neural is safe for concurrent use. Its per-direction history is shared by
// all callers, so one policy should serve one tunnel.
type Neural struct {
	net      *network
	fallback cuventransport.SizePolicy
	failures atomic.Uint64
	start    time.Time
	now      func() time.Time // Tests replace the clock; nil means time.Now.

	mu      sync.Mutex
	rng     *mathrand.ChaCha8
	streams [2]stream
	scratch scratch
}

var _ cuventransport.SizePolicy = (*Neural)(nil)

// activeModel is the model UseModel set.
var activeModel atomic.Pointer[Model]

// UseModel makes a private copy of m the model NewNeural uses; nil restores
// the embedded default. It returns an error, and changes nothing, when m is
// invalid. The module registry calls it when the active shaper module
// changes; a policy that already exists keeps its model.
func UseModel(m *Model) error {
	if m == nil {
		activeModel.Store(nil)
		return nil
	}
	if err := m.Validate(); err != nil {
		return err
	}
	activeModel.Store(m.Clone())
	return nil
}

// ModelInUse returns a copy of the model NewNeural uses now: the one UseModel
// set, or the embedded default.
func ModelInUse() (*Model, error) {
	if m := activeModel.Load(); m != nil {
		return m.Clone(), nil
	}
	return DefaultModel()
}

// NewNeural returns a policy using the model UseModel set, or else the
// embedded default model. The default model is a synthetic demonstration;
// see the package documentation.
func NewNeural() (*Neural, error) {
	if m := activeModel.Load(); m != nil {
		return NewNeuralFromModel(m)
	}
	m, err := loadDefaultModel()
	if err != nil {
		return nil, err
	}
	return NewNeuralFromModel(m)
}

// NewNeuralFromModel validates m and returns a policy that uses a private
// copy of its parameters. Sampling randomness comes from a ChaCha8 generator
// seeded from crypto/rand.
func NewNeuralFromModel(m *Model) (*Neural, error) {
	net, err := newNetwork(m)
	if err != nil {
		return nil, err
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	n := &Neural{
		net:      net,
		fallback: cuventransport.DefaultSizePolicy(),
		start:    time.Now(),
		rng:      mathrand.NewChaCha8(seed),
		scratch:  net.newScratch(),
	}
	clear(seed[:])
	return n, nil
}

// TargetSize implements cuventransport.SizePolicy. The result always lies in
// [minWire, maxWire] when minWire <= maxWire, and is minWire otherwise. If the
// network produces a non-finite score the call is answered by
// cuventransport.DefaultSizePolicy instead.
func (n *Neural) TargetSize(direction cuventransport.Direction, kind cuventransport.Kind, minWire, maxWire int) int {
	if maxWire <= minWire || minWire < 1 || minWire >= cuventransport.MaxDatagramSize {
		return minWire // No room to pad, or outside the codec's domain.
	}
	maxWire = min(maxWire, cuventransport.MaxDatagramSize)
	if direction > cuventransport.ServerToClient {
		return n.fallbackSize(direction, kind, minWire, maxWire)
	}
	var elapsed time.Duration
	if n.now != nil {
		elapsed = n.now().Sub(n.start)
	} else {
		elapsed = time.Since(n.start)
	}
	n.mu.Lock()
	size, ok := n.net.choose(&n.scratch, &n.streams[direction], n.rng, uint8(direction), uint8(kind), minWire, maxWire, elapsed)
	n.mu.Unlock()
	if !ok {
		return n.fallbackSize(direction, kind, minWire, maxWire)
	}
	return size
}

func (n *Neural) fallbackSize(direction cuventransport.Direction, kind cuventransport.Kind, minWire, maxWire int) int {
	n.failures.Add(1)
	return min(max(n.fallback.TargetSize(direction, kind, minWire, maxWire), minWire), maxWire)
}

// Fallbacks returns how many calls were answered by the default policy
// because the network produced an unusable result or the direction was
// invalid.
func (n *Neural) Fallbacks() uint64 { return n.failures.Load() }

// Simulator replays a model with a seeded generator and caller-supplied
// timestamps, for offline evaluation and training. Its sizes are predictable
// from the seed, so it must not pad live traffic; use Neural for that. A
// Simulator is not safe for concurrent use.
type Simulator struct {
	net     *network
	rng     *mathrand.ChaCha8
	streams [2]stream
	scratch scratch
}

// NewSimulator validates m and returns a deterministic replay of it.
func NewSimulator(m *Model, seed [32]byte) (*Simulator, error) {
	net, err := newNetwork(m)
	if err != nil {
		return nil, err
	}
	return &Simulator{net: net, rng: mathrand.NewChaCha8(seed), scratch: net.newScratch()}, nil
}

// TargetSize chooses a wire size like Neural.TargetSize for an envelope
// sealed at offset at from the start of the trace. It reports false when the
// network output was unusable or the arguments are outside the codec's
// domain; the size is then minWire.
func (s *Simulator) TargetSize(direction cuventransport.Direction, kind cuventransport.Kind, minWire, maxWire int, at time.Duration) (int, bool) {
	if maxWire <= minWire || minWire < 1 || minWire >= cuventransport.MaxDatagramSize ||
		direction > cuventransport.ServerToClient {
		return minWire, false
	}
	maxWire = min(maxWire, cuventransport.MaxDatagramSize)
	size, ok := s.net.choose(&s.scratch, &s.streams[direction], s.rng, uint8(direction), uint8(kind), minWire, maxWire, at)
	if !ok {
		return minWire, false
	}
	return size, true
}

// stream is the per-direction state the model input depends on.
type stream struct {
	history feature.History
	last    time.Duration
	seen    bool
}

type dense struct {
	inputs, outputs int
	weights         []float64 // Row-major outputs x inputs.
	biases          []float64
}

// network is an immutable, validated copy of a model's parameters.
type network struct {
	bins []int
	// firstT is the first layer transposed (inputs x outputs), so the sparse
	// input can be applied by adding a few rows.
	firstT  []float64
	first   dense
	rest    []dense
	widest  int
	logitsN int
}

type scratch struct {
	a, b    []float64
	weights []float64 // Unnormalised bin probabilities.
}

func newNetwork(m *Model) (*network, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	net := &network{bins: append([]int(nil), m.Bins...), logitsN: len(m.Bins)}
	for i, layer := range m.Layers {
		d := dense{
			inputs:  layer.Inputs,
			outputs: layer.Outputs,
			weights: append([]float64(nil), layer.Weights...),
			biases:  append([]float64(nil), layer.Biases...),
		}
		net.widest = max(net.widest, d.outputs)
		if i == 0 {
			net.first = d
			net.firstT = make([]float64, len(d.weights))
			for o := range d.outputs {
				for in := range d.inputs {
					net.firstT[in*d.outputs+o] = d.weights[o*d.inputs+in]
				}
			}
			continue
		}
		net.rest = append(net.rest, d)
	}
	return net, nil
}

func (net *network) newScratch() scratch {
	return scratch{
		a:       make([]float64, net.widest),
		b:       make([]float64, net.widest),
		weights: make([]float64, len(net.bins)),
	}
}

// addRow adds row r of the transposed first layer, scaled by v, to out.
func (net *network) addRow(out []float64, r int, v float64) {
	row := net.firstT[r*net.first.outputs : (r+1)*net.first.outputs]
	if v == 1 {
		for i, w := range row {
			out[i] += w
		}
		return
	}
	for i, w := range row {
		out[i] += float64(w * v)
	}
}

// logits evaluates the network for one envelope and returns the output
// scores, which alias the scratch buffers.
func (net *network) logits(sc *scratch, minBin int, direction, kind uint8, history *feature.History, interArrival int) []float64 {
	k := len(net.bins)
	out := sc.a[:net.first.outputs]
	copy(out, net.first.biases)
	net.addRow(out, minBin, 1)
	net.addRow(out, feature.DirectionOffset(k)+int(direction), 1)
	if index := feature.KindIndex(k, kind); index >= 0 {
		net.addRow(out, index, 1)
	}
	for i := range feature.HistoryLength {
		if v := history.Value(i, k); v != 0 {
			net.addRow(out, feature.HistoryOffset(k)+i, v)
		}
	}
	net.addRow(out, feature.InterArrivalOffset(k)+interArrival, 1)
	if len(net.rest) == 0 {
		return out // A single linear layer.
	}
	in, next := out, sc.b
	for i := range in {
		in[i] = detmath.Tanh(in[i])
	}
	for li, layer := range net.rest {
		out = next[:layer.outputs]
		for o := range layer.outputs {
			out[o] = layer.biases[o] + detmath.Dot(layer.weights[o*layer.inputs:(o+1)*layer.inputs], in)
		}
		if li == len(net.rest)-1 {
			break
		}
		for i := range out {
			out[i] = detmath.Tanh(out[i])
		}
		in, next = out, in[:cap(in)]
	}
	return out
}

// choose samples a wire size in [minWire, maxWire] (1 <= minWire < maxWire <=
// MaxDatagramSize) and records it in the direction's history.
func (net *network) choose(sc *scratch, st *stream, rng *mathrand.ChaCha8, direction, kind uint8, minWire, maxWire int, at time.Duration) (int, bool) {
	minBin := feature.Bin(net.bins, minWire)
	interArrival := feature.InterArrivalClass(at-st.last, !st.seen)
	scores := net.logits(sc, minBin, direction, kind, &st.history, interArrival)
	sample, ok := feature.Draw(net.bins, scores, sc.weights, rng, minWire, maxWire)
	if !ok {
		return 0, false
	}
	st.history.Push(sample.Bin)
	st.last, st.seen = at, true
	return sample.Size, true
}
