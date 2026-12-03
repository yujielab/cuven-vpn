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
// neural network behind the interim floor (ROADMAP16 W1; DESIGN12 U1 replaces
// it). It only chooses how many padding bytes an envelope carries; the
// envelope's encryption and authentication never depend on it.
//
// For every envelope it first draws the size the default bucket policy would
// choose (the smallest bucket that holds the envelope or, with probability
// 1/4, the next one), then asks the network for a size at or above that draw
// and clamps the answer to [draw, maxWire]. The network sees the draw instead
// of the true length, always kind Data and no clock, so the sizes are a
// randomised function of the draws (and of the direction and the datagram
// limit an observer sees anyway): they reveal nothing about the true lengths
// or kinds that the default padding does not, and at most the deterministic
// bucket (BucketFloor). No envelope is ever smaller than its draw.
//
// A Neural is safe for concurrent use. Its per-direction history is shared by
// all callers, so one policy should serve one tunnel.
type Neural struct {
	net      *network
	failures atomic.Uint64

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
		net:     net,
		rng:     mathrand.NewChaCha8(seed),
		scratch: net.newScratch(),
	}
	clear(seed[:])
	return n, nil
}

// TargetSize implements cuventransport.SizePolicy. When minWire < maxWire and
// minWire lies in the codec's domain, the result lies in
// [BucketFloor(minWire, maxWire), min(maxWire, MaxDatagramSize)]; otherwise it
// is minWire. kind is ignored: the network is always asked as for Data, so
// sizes cannot reveal probes. If the network produces a non-finite score, or
// the direction is invalid, the call is answered by the bucket draw itself
// and counted by Fallbacks.
func (n *Neural) TargetSize(direction cuventransport.Direction, _ cuventransport.Kind, minWire, maxWire int) int {
	if maxWire <= minWire || minWire < 1 || minWire >= cuventransport.MaxDatagramSize {
		return minWire // No room to pad, or outside the codec's domain.
	}
	maxWire = min(maxWire, cuventransport.MaxDatagramSize)
	n.mu.Lock()
	if direction > cuventransport.ServerToClient {
		size := bucketDraw(n.rng.Uint64(), minWire, maxWire)
		n.mu.Unlock()
		n.failures.Add(1)
		return size
	}
	size, ok := n.net.floored(&n.scratch, &n.streams[direction], n.rng, uint8(direction), minWire, maxWire)
	n.mu.Unlock()
	if !ok {
		n.failures.Add(1)
	}
	return size
}

// Fallbacks returns how many calls were answered by the bucket draw alone
// because the network produced an unusable result or the direction was
// invalid.
func (n *Neural) Fallbacks() uint64 { return n.failures.Load() }

// wireBuckets are the envelope lengths of cuventransport.DefaultSizePolicy,
// which keeps its list private; TestBucketsMatchDefaultPolicy keeps the two
// equal.
var wireBuckets = [...]int{96, 128, 192, 256, 384, 512, 768, 1024, 1232, 1360, cuventransport.MaxDatagramSize}

// floorArrival is the inter-arrival class the floor asks the network with:
// the class of a direction's first envelope. The floor reads no clock, so the
// time an envelope is sized can never shift its size.
const floorArrival = feature.InterArrivalBuckets - 1

// BucketFloor returns the deterministic bucket of an envelope of minWire bytes
// that may grow to maxWire bytes: the smallest default-policy bucket in
// [minWire, maxWire], or maxWire when no bucket lies there. It returns minWire
// when maxWire <= minWire. Neural never chooses a smaller size, and its sizes
// reveal about the true length at most this value.
func BucketFloor(minWire, maxWire int) int {
	return bucketDraw(1, minWire, maxWire)
}

// bucketDraw applies the default policy's rule to one random word: the
// smallest bucket in [minWire, maxWire] or, when the word's two low bits are
// zero, the next bucket if it still fits. Where the default policy adds 0 to
// 32 random bytes because no bucket fits, which depends on the true length,
// it pads to maxWire instead, which does not. Every draw is therefore a
// function of the default policy's own draw and maxWire: a bucket value stays,
// anything else becomes maxWire.
func bucketDraw(random uint64, minWire, maxWire int) int {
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
	return maxWire
}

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

// TargetSize chooses a wire size as the bare network does, without the floor,
// for an envelope sealed at offset at from the start of the trace: the bin of
// minWire, the direction, the kind, the history and the inter-arrival class
// are its inputs. It is how the trainer and the module cases evaluate a model;
// Neural pads live traffic with FlooredSize's construction instead. It reports false when the network output was unusable or the
// arguments are outside the codec's domain; the size is then minWire.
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

// FlooredSize chooses a wire size exactly as Neural.TargetSize does, floor
// included, with the simulator's seeded generator: the replay of the policy
// the tunnel runs. It shares the per-direction history with TargetSize, so a
// replay should use only one of the two. It reports false when the arguments
// are outside the codec's domain (the size is then minWire) or the network
// output was unusable (the size is then the bucket draw, as in Neural).
func (s *Simulator) FlooredSize(direction cuventransport.Direction, minWire, maxWire int) (int, bool) {
	if maxWire <= minWire || minWire < 1 || minWire >= cuventransport.MaxDatagramSize ||
		direction > cuventransport.ServerToClient {
		return minWire, false
	}
	maxWire = min(maxWire, cuventransport.MaxDatagramSize)
	return s.net.floored(&s.scratch, &s.streams[direction], s.rng, uint8(direction), minWire, maxWire)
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
// MaxDatagramSize) from the bare network and records it in the direction's
// history.
func (net *network) choose(sc *scratch, st *stream, rng *mathrand.ChaCha8, direction, kind uint8, minWire, maxWire int, at time.Duration) (int, bool) {
	interArrival := feature.InterArrivalClass(at-st.last, !st.seen)
	sample, ok := net.sample(sc, &st.history, rng, direction, kind, minWire, maxWire, interArrival)
	if !ok {
		return 0, false
	}
	st.history.Push(sample.Bin)
	st.last, st.seen = at, true
	return sample.Size, true
}

// floored sizes one envelope by the interim floor (1 <= minWire < maxWire <=
// MaxDatagramSize): it draws the default policy's bucket with one word from
// rng, asks the network at that draw as a Data envelope of the inter-arrival
// class floorArrival, and clamps the answer to [draw, maxWire]. minWire is
// read only by bucketDraw, so everything after it depends on the draw alone.
// A draw of maxWire leaves nothing to choose and is recorded in the history
// like a choice. ok is false, and the size is the draw, when the network's
// output was unusable.
func (net *network) floored(sc *scratch, st *stream, rng *mathrand.ChaCha8, direction uint8, minWire, maxWire int) (int, bool) {
	draw := bucketDraw(rng.Uint64(), minWire, maxWire)
	if draw >= maxWire {
		st.history.Push(feature.Bin(net.bins, maxWire))
		return maxWire, true
	}
	sample, ok := net.sample(sc, &st.history, rng, direction, uint8(cuventransport.Data), draw, maxWire, floorArrival)
	if !ok {
		return draw, false
	}
	st.history.Push(sample.Bin)
	return min(max(sample.Size, draw), maxWire), true
}

// sample evaluates the network for one envelope and draws a size in
// [minWire, maxWire]; it leaves the history unchanged.
func (net *network) sample(sc *scratch, history *feature.History, rng *mathrand.ChaCha8, direction, kind uint8, minWire, maxWire, interArrival int) (feature.Sample, bool) {
	scores := net.logits(sc, feature.Bin(net.bins, minWire), direction, kind, history, interArrival)
	return feature.Draw(net.bins, scores, sc.weights, rng, minWire, maxWire)
}
