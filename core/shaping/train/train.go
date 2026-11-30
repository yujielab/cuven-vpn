// Package train fits a shaping model to a target traffic trace.
//
// A generator network (the shaping.Model) chooses an envelope length for
// each packet of a Cuven workload. A logistic-regression discriminator learns
// to tell windows of the target trace from windows of the shaped workload, and
// the generator is trained with REINFORCE to fool it: each sampled size is
// rewarded with its contribution to the discriminator's "target" logit (its
// own histogram entries plus the size transitions it takes part in), minus
// Lambda times the padding it adds relative to the mean unpadded envelope. A
// leave-one-out baseline per (direction, size bin) group and an entropy bonus
// reduce variance and keep the policy random.
//
// The result is evaluated on held-out data, which neither the generator nor
// the bin layout saw, against cuventransport's bucket padding and against no
// padding. Training is deterministic for a given seed and inputs; all
// randomness comes from seeded ChaCha8 streams and every floating-point
// operation avoids platform-dependent fusion and assembly.
//
// Only packet sizes are shaped. Timing, volume and the up/down ratio stay
// those of the workload, and the discriminators here are deliberately simple;
// a lower accuracy against them is no evidence of resistance to a real
// censor's classifier.
package train

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/detmath"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/feature"
)

// Config controls a training run. DefaultConfig returns the settings used
// for the shipped model.
type Config struct {
	Target       Trace  // Observed UDP payload sizes to imitate.
	TargetName   string // Description for the report; never a file path.
	Workload     Trace  // Cuven payloads to shape.
	WorkloadName string
	Description  string // Stored in the model.
	Command      string // Stored in the model; never a file path.

	Seed       uint64
	Bins       int   // Number of size bins.
	Hidden     []int // Hidden layer widths.
	Window     int   // Packets per discriminator window.
	Warmup     int   // Packets shaped before each training window to fill the history.
	Iterations int
	Batch      int     // Windows per iteration.
	Lambda     float64 // Weight of the relative padding overhead.
	Entropy    float64 // Weight of the entropy bonus.
	Rate       float64 // Generator learning rate.

	DiscriminatorRate  float64
	DiscriminatorSteps int // Discriminator updates per iteration.
	DiscriminatorL2    float64

	HeldOut          float64 // Fraction of each trace kept for evaluation.
	EvalTrainWindows int     // Windows per class to train evaluation discriminators.
	EvalTestWindows  int     // Windows per class to measure them.
	EvalEpochs       int

	Progress io.Writer // Optional progress log.
}

// DefaultConfig returns the default hyperparameters without any traces.
func DefaultConfig() Config {
	return Config{
		Seed:               1,
		Bins:               24,
		Hidden:             []int{32, 32},
		Window:             32,
		Warmup:             8,
		Iterations:         400,
		Batch:              64,
		Lambda:             0.2,
		Entropy:            0.01,
		Rate:               0.003,
		DiscriminatorRate:  0.05,
		DiscriminatorSteps: 5,
		DiscriminatorL2:    0.001,
		HeldOut:            0.3,
		EvalTrainWindows:   1500,
		EvalTestWindows:    750,
		EvalEpochs:         20,
	}
}

// Result is a trained model and its evaluation.
type Result struct {
	Model  *shaping.Model
	Report Report
}

var errUnusableModel = errors.New("trained model produced an unusable output")

func (cfg *Config) validate() error {
	switch {
	case cfg.Bins < shaping.MinBins || cfg.Bins > shaping.MaxBins:
		return fmt.Errorf("bins must be between %d and %d", shaping.MinBins, shaping.MaxBins)
	case len(cfg.Hidden) > shaping.MaxLayers-1:
		return fmt.Errorf("at most %d hidden layers", shaping.MaxLayers-1)
	case cfg.Window < 4 || cfg.Window > 1024:
		return errors.New("window must be between 4 and 1024 packets")
	case cfg.Warmup < 0 || cfg.Warmup > 1024:
		return errors.New("warmup must be between 0 and 1024 packets")
	case cfg.Iterations < 0 || cfg.Iterations > 1_000_000:
		return errors.New("iterations out of range")
	case cfg.Batch < 1 || cfg.Batch > 4096:
		return errors.New("batch must be between 1 and 4096 windows")
	case !(cfg.Lambda >= 0 && cfg.Lambda <= 100), !(cfg.Entropy >= 0 && cfg.Entropy <= 10):
		return errors.New("lambda or entropy weight out of range")
	case !(cfg.Rate > 0 && cfg.Rate <= 1), !(cfg.DiscriminatorRate > 0 && cfg.DiscriminatorRate <= 1):
		return errors.New("learning rate out of range")
	case cfg.DiscriminatorSteps < 1 || cfg.DiscriminatorSteps > 1000:
		return errors.New("discriminator steps out of range")
	case !(cfg.DiscriminatorL2 >= 0 && cfg.DiscriminatorL2 <= 10):
		return errors.New("discriminator L2 out of range")
	case !(cfg.HeldOut >= 0.05 && cfg.HeldOut <= 0.9):
		return errors.New("held-out fraction must be between 0.05 and 0.9")
	case cfg.EvalTrainWindows < 10 || cfg.EvalTestWindows < 10 || cfg.EvalTrainWindows > 100_000 || cfg.EvalTestWindows > 100_000:
		return errors.New("evaluation window counts out of range")
	case cfg.EvalEpochs < 1 || cfg.EvalEpochs > 1000:
		return errors.New("evaluation epochs out of range")
	}
	for _, width := range cfg.Hidden {
		if width < 1 || width > shaping.MaxLayerWidth {
			return fmt.Errorf("hidden width must be between 1 and %d", shaping.MaxLayerWidth)
		}
	}
	for _, p := range cfg.Workload {
		if !validWorkload(p) {
			return errors.New("workload packet violates Cuven payload rules")
		}
	}
	for _, p := range cfg.Target {
		if p.Size < 1 || p.Size > MaxTargetSize || p.Dir > Down {
			return errors.New("target packet out of range")
		}
	}
	return nil
}

// split keeps the first part of a trace for training and the rest for
// evaluation.
func split(trace Trace, heldOut float64) (Trace, Trace) {
	n := int(float64(float64(len(trace)) * (1 - heldOut)))
	return trace[:n], trace[n:]
}

// Run trains a model and evaluates it on held-out data.
func Run(cfg Config) (*Result, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	targetTrain, targetTest := split(cfg.Target, cfg.HeldOut)
	workTrain, workTest := split(cfg.Workload, cfg.HeldOut)
	need := 2 * (cfg.Window + cfg.Warmup)
	if len(targetTrain) < need || len(targetTest) < need || len(workTrain) < need || len(workTest) < need {
		return nil, fmt.Errorf("each trace needs at least %d packets in both the training and held-out parts", need)
	}
	bins := deriveBins(targetTrain, cfg.Bins)
	t := newTrainer(&cfg, bins, targetTrain, workTrain)
	for iteration := range cfg.Iterations {
		// Decay the generator's learning rate linearly to a tenth, so the
		// adversarial updates settle instead of oscillating at the end.
		progress := float64(iteration) / float64(cfg.Iterations)
		t.genOpt.rate = float64(cfg.Rate * (1 - float64(0.9*progress)))
		accuracy, overhead := t.iteration()
		if cfg.Progress != nil && (iteration%25 == 24 || iteration == cfg.Iterations-1) {
			fmt.Fprintf(cfg.Progress, "iteration %d: discriminator %.3f, relative overhead %.3f\n",
				iteration+1, accuracy, overhead)
		}
	}
	model := t.gen.model(bins)
	model.Description = cfg.Description
	if err := model.Validate(); err != nil {
		return nil, err
	}
	evaluations, err := evaluate(&cfg, model, targetTrain, targetTest, workTrain, workTest)
	if err != nil {
		return nil, err
	}
	report := Report{
		Target:        cfg.TargetName,
		Workload:      cfg.WorkloadName,
		TargetTrain:   len(targetTrain),
		TargetTest:    len(targetTest),
		WorkloadTrain: len(workTrain),
		WorkloadTest:  len(workTest),
		Bins:          bins,
		Window:        cfg.Window,
		Iterations:    cfg.Iterations,
		Seed:          cfg.Seed,
		Lambda:        cfg.Lambda,
		Evaluations:   evaluations,
	}
	model.Training = &shaping.TrainingInfo{
		Tool:       "cuven-shaper-train",
		Command:    cfg.Command,
		Seed:       cfg.Seed,
		Target:     cfg.TargetName,
		Workload:   cfg.WorkloadName,
		Evaluation: evaluations,
		Note: "Held-out accuracy of simple size-only discriminators; 0.5 is chance. " +
			"It says nothing about classifiers that use timing, volume or other features.",
	}
	if err := model.Validate(); err != nil {
		return nil, err
	}
	return &Result{Model: model, Report: report}, nil
}

// deriveBins places k bin bounds from the target's size distribution. Sizes
// holding at least 2% of the packets get a bin of their own (at most k/3 of
// them), so exact sizes such as full-size packets can be reproduced. Half of
// the remaining bounds sit at quantiles of the other sizes; the rest split
// the bins with the largest ratio of upper to lower bound, so every size
// range keeps a resolution of a few tens of percent. The last bound is always
// MaxDatagramSize.
func deriveBins(target Trace, k int) []int {
	const top = cuventransport.MaxDatagramSize
	counts := make([]int, top+1)
	for _, p := range target {
		counts[min(max(p.Size, 1), top)]++
	}
	total := len(target)
	marks := make([]bool, top+1)
	marks[top] = true
	spike := make([]bool, top+1)

	type candidate struct{ size, count int }
	var candidates []candidate
	for size := 1; size <= top; size++ {
		if counts[size] > 0 && counts[size]*50 >= total {
			candidates = append(candidates, candidate{size, counts[size]})
		}
	}
	slices.SortStableFunc(candidates, func(a, b candidate) int { return b.count - a.count })
	spikeMass := 0
	for _, c := range candidates[:min(len(candidates), k/3)] {
		spike[c.size] = true
		spikeMass += c.count
		marks[c.size] = true
		if c.size > 1 {
			marks[c.size-1] = true
		}
	}
	used := 0
	for _, m := range marks {
		if m {
			used++
		}
	}
	if quantiles := (k - used) / 2; quantiles > 0 && total > spikeMass {
		rest := total - spikeMass
		cumulative, q := 0, 1
		for size := 1; size <= top && q <= quantiles; size++ {
			if spike[size] {
				continue
			}
			cumulative += counts[size]
			for q <= quantiles && cumulative*(quantiles+1) >= q*rest {
				marks[size] = true
				q++
			}
		}
	}
	var bounds []int
	for size, m := range marks {
		if m {
			bounds = append(bounds, size)
		}
	}
	for len(bounds) > k { // Only possible for tiny k: drop the lowest bounds.
		bounds = bounds[1:]
	}
	for len(bounds) < k {
		widest, ratio := -1, 1.0
		for i, hi := range bounds {
			lo := smallestEnvelope
			if i > 0 {
				lo = max(bounds[i-1]+1, smallestEnvelope)
			}
			if hi > lo && float64(hi)/float64(lo) > ratio {
				widest, ratio = i, float64(hi)/float64(lo)
			}
		}
		if widest < 0 {
			break
		}
		lo := smallestEnvelope
		if widest > 0 {
			lo = max(bounds[widest-1]+1, smallestEnvelope)
		}
		// The geometric midpoint, as the last size of the lower half.
		mid := min(max(int(math.Sqrt(float64(lo)*float64(bounds[widest]))), lo), bounds[widest]-1)
		bounds = slices.Insert(bounds, widest, mid)
	}
	return bounds
}

// smallestEnvelope is the shortest Cuven version 3 envelope (a probe);
// bins below it are never used, so they are not refined.
const smallestEnvelope = cuventransport.TokenSize + envelopeOverhead

// slot holds one recorded generator step.
type slot struct {
	acts     [][]float64
	probs    []float64
	first    int
	last     int
	action   int
	group    int
	overhead float64
	ret      float64
}

type trainer struct {
	cfg      *Config
	bins     []int
	target   Trace
	workload Trace
	meanWire float64

	gen     *mlp
	genOpt  *adam
	disc    *mlp
	discOpt *adam

	sampler *rng // Window positions.
	policy  *rng // Generator sampling.

	slots    []slot
	warm     [][]float64
	weights  []float64
	delta    []float64
	spare    []float64
	dlogits  []float64
	layout   windowLayout
	features [][]float64
	discActs [][]float64

	windowDirs  [][]cuventransport.Direction
	windowSizes [][]int
	windowSlots [][]int // Slot per window position, -1 if no action.
}

func newTrainer(cfg *Config, bins []int, target, workload Trace) *trainer {
	k := len(bins)
	sizes := append([]int{feature.InputSize(k)}, cfg.Hidden...)
	sizes = append(sizes, k)
	t := &trainer{
		cfg:      cfg,
		bins:     bins,
		target:   target,
		workload: workload,
		gen:      newMLP(sizes),
		disc:     newMLP([]int{featureCount, 1}),
		sampler:  newRNG(cfg.Seed, "train-windows"),
		policy:   newRNG(cfg.Seed, "train-policy"),
		weights:  make([]float64, k),
		dlogits:  make([]float64, k),
	}
	t.gen.initialise(newRNG(cfg.Seed, "train-init"), 0)
	t.genOpt = newAdam(len(t.gen.params), cfg.Rate)
	t.genOpt.clip = 5
	t.genOpt.decay = 1e-5
	t.discOpt = newAdam(len(t.disc.params), cfg.DiscriminatorRate)
	t.discOpt.decay = cfg.DiscriminatorL2
	total := 0
	for _, p := range workload {
		total += minWire(p)
	}
	t.meanWire = float64(total) / float64(len(workload))
	width := max(t.gen.widest(), featureCount)
	t.delta = make([]float64, width)
	t.spare = make([]float64, width)
	t.warm = t.gen.activations()
	t.slots = make([]slot, cfg.Batch*cfg.Window)
	for i := range t.slots {
		t.slots[i].acts = t.gen.activations()
		t.slots[i].probs = make([]float64, k)
	}
	t.features = make([][]float64, 2*cfg.Batch)
	for i := range t.features {
		t.features[i] = make([]float64, featureCount)
	}
	t.discActs = t.disc.activations()
	t.windowDirs = make([][]cuventransport.Direction, 2*cfg.Batch)
	t.windowSizes = make([][]int, 2*cfg.Batch)
	t.windowSlots = make([][]int, cfg.Batch)
	for i := range t.windowDirs {
		t.windowDirs[i] = make([]cuventransport.Direction, cfg.Window)
		t.windowSizes[i] = make([]int, cfg.Window)
	}
	for i := range t.windowSlots {
		t.windowSlots[i] = make([]int, cfg.Window)
	}
	return t
}

// iteration runs one discriminator and generator update and returns the
// discriminator's accuracy on the batch and the generated relative overhead.
func (t *trainer) iteration() (float64, float64) {
	cfg := t.cfg
	used, padding, unpadded := 0, 0, 0
	for w := range cfg.Batch {
		var p, u int
		used, p, u = t.rollout(w, used)
		padding += p
		unpadded += u
	}
	for w := range cfg.Batch {
		start := t.sampler.intn(len(t.target) - cfg.Window + 1)
		dirs, sizes := t.windowDirs[cfg.Batch+w], t.windowSizes[cfg.Batch+w]
		for i, p := range t.target[start : start+cfg.Window] {
			dirs[i], sizes[i] = p.Dir, p.Size
		}
	}
	for i := range t.features {
		windowFeatures(t.features[i], &t.layout, t.windowDirs[i], t.windowSizes[i])
	}
	accuracy := t.trainDiscriminator()
	t.assignReturns(used)
	t.updateGenerator(used)
	return accuracy, float64(padding) / float64(max(unpadded, 1))
}

// stream is the per-direction state the generator input depends on.
type stream struct {
	history feature.History
	last    time.Duration
	seen    bool
}

// shapeStep chooses the envelope length of one workload packet exactly as
// shaping.Simulator does, leaving the network activations in acts. ok is
// false when the packet cannot be padded; its size is then minWire.
func (t *trainer) shapeStep(acts [][]float64, st *stream, p Packet, src *rand.ChaCha8) (feature.Sample, bool) {
	low := minWire(p)
	if low >= cuventransport.MaxDatagramSize {
		return feature.Sample{Size: low}, false
	}
	minBin := feature.Bin(t.bins, low)
	interArrival := feature.InterArrivalClass(p.Time-st.last, !st.seen)
	feature.Encode(acts[0], len(t.bins), minBin, uint8(p.Dir), uint8(p.Kind), &st.history, interArrival)
	scores := t.gen.forward(acts)
	sample, ok := feature.Draw(t.bins, scores, t.weights, src, low, cuventransport.MaxDatagramSize)
	if !ok { // Parameters are clipped, so this is not expected; it means no padding.
		return feature.Sample{Size: low}, false
	}
	st.history.Push(sample.Bin)
	st.last, st.seen = p.Time, true
	return sample, true
}

// rollout shapes one workload window with the current generator, recording
// steps from slot index used onward. It returns the next free slot and the
// window's padding and unpadded bytes.
func (t *trainer) rollout(w, used int) (int, int, int) {
	cfg := t.cfg
	k := len(t.bins)
	start := t.sampler.intn(len(t.workload) - cfg.Warmup - cfg.Window + 1)
	var streams [2]stream
	dirs, sizes, slots := t.windowDirs[w], t.windowSizes[w], t.windowSlots[w]
	padding, unpadded := 0, 0
	for step := range cfg.Warmup + cfg.Window {
		p := t.workload[start+step]
		position := step - cfg.Warmup
		acts := t.warm
		if position >= 0 {
			acts = t.slots[used].acts
		}
		sample, ok := t.shapeStep(acts, &streams[p.Dir], p, t.policy.src)
		if position < 0 {
			continue
		}
		low := minWire(p)
		dirs[position], sizes[position] = p.Dir, sample.Size
		padding += sample.Size - low
		unpadded += low
		slots[position] = -1
		if !ok {
			continue
		}
		s := &t.slots[used]
		clear(s.probs)
		for i := sample.First; i <= sample.Last; i++ {
			s.probs[i] = t.weights[i] / sample.Total
		}
		s.first, s.last, s.action = sample.First, sample.Last, sample.Bin
		s.group = int(p.Dir)*k + feature.Bin(t.bins, low)
		s.overhead = float64(sample.Size-low) / t.meanWire
		slots[position] = used
		used++
	}
	return used, padding, unpadded
}

// trainDiscriminator updates the logistic regression on the batch (generated
// windows first, then target windows) and returns its accuracy before the
// update.
func (t *trainer) trainDiscriminator() float64 {
	batch := t.cfg.Batch
	correct := 0
	output := t.dlogits[:1]
	for step := range t.cfg.DiscriminatorSteps {
		for i, x := range t.features {
			copy(t.discActs[0], x)
			z := t.disc.forward(t.discActs)[0]
			label := 0.0
			if i >= batch {
				label = 1
			}
			if step == 0 && (z > 0) == (label == 1) {
				correct++
			}
			output[0] = sigmoid(z) - label
			t.disc.backward(t.discActs, output, t.delta, t.spare)
		}
		t.discOpt.step(t.disc.params, t.disc.grads, 1/float64(len(t.features)))
	}
	return float64(correct) / float64(len(t.features))
}

// assignReturns computes each recorded step's return: the logit terms of the
// discriminator that its size affects, minus the overhead penalty, then
// subtracts a leave-one-out baseline per group and normalises.
func (t *trainer) assignReturns(used int) {
	weights := t.disc.params[:featureCount]
	next := make([]int, t.cfg.Window)
	for w := range t.cfg.Batch {
		dirs, sizes := t.windowDirs[w], t.windowSizes[w]
		t.layout.build(dirs)
		for i := range next {
			next[i] = -1
		}
		for i, j := range t.layout.previous {
			if j >= 0 {
				next[j] = i
			}
		}
		for i, index := range t.windowSlots[w] {
			if index < 0 {
				continue
			}
			dir := dirs[i]
			ret := ownTerm(weights, &t.layout, dir, sizes[i])
			if j := t.layout.previous[i]; j >= 0 {
				ret += pairTerm(weights, &t.layout, dir, sizes[j], sizes[i])
			}
			if n := next[i]; n >= 0 {
				ret += pairTerm(weights, &t.layout, dir, sizes[i], sizes[n])
			}
			s := &t.slots[index]
			s.ret = ret - float64(t.cfg.Lambda*s.overhead)
		}
	}
	k := len(t.bins)
	sums := make([]float64, 2*k)
	counts := make([]int, 2*k)
	for _, s := range t.slots[:used] {
		sums[s.group] += s.ret
		counts[s.group]++
	}
	variance := 0.0
	for i := range t.slots[:used] {
		s := &t.slots[i]
		if n := counts[s.group]; n > 1 {
			s.ret -= (sums[s.group] - s.ret) / float64(n-1)
		} else {
			s.ret = 0
		}
		variance += float64(s.ret * s.ret)
	}
	if used == 0 {
		return
	}
	if sd := math.Sqrt(variance / float64(used)); sd > 1e-12 {
		for i := range t.slots[:used] {
			t.slots[i].ret /= sd
		}
	}
}

// updateGenerator applies one REINFORCE step with an entropy bonus.
func (t *trainer) updateGenerator(used int) {
	if used == 0 {
		return
	}
	beta := t.cfg.Entropy
	for i := range t.slots[:used] {
		s := &t.slots[i]
		entropy := 0.0
		for k := s.first; k <= s.last; k++ {
			if p := s.probs[k]; p > 0 {
				entropy -= float64(p * detmath.Log(p))
			}
		}
		clear(t.dlogits)
		for k := s.first; k <= s.last; k++ {
			p := s.probs[k]
			indicator := 0.0
			if k == s.action {
				indicator = 1
			}
			// d/dz of -(A log p_a + beta H).
			g := -float64(s.ret * (indicator - p))
			if p > 0 {
				g += float64(beta * float64(p*(detmath.Log(p)+entropy)))
			}
			t.dlogits[k] = g
		}
		t.gen.backward(s.acts, t.dlogits, t.delta, t.spare)
	}
	t.genOpt.step(t.gen.params, t.gen.grads, 1/float64(used))
}

func sigmoid(z float64) float64 {
	if z >= 0 {
		return 1 / (1 + detmath.Exp(-z))
	}
	e := detmath.Exp(z)
	return e / (1 + e)
}
