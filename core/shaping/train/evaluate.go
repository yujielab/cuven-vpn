package train

import (
	"fmt"
	"io"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
)

// evaluate measures each policy on data the generator never saw. For every
// policy it shapes the training and held-out workloads, trains a fresh linear
// and a fresh one-hidden-layer discriminator on training windows (target
// versus shaped), and reports their accuracy on held-out windows, together
// with the padding overhead on the held-out workload.
func evaluate(cfg *Config, model *shaping.Model, targetTrain, targetTest, workTrain, workTest Trace) ([]shaping.Evaluation, error) {
	windows := newRNG(cfg.Seed, "eval-target-windows")
	targetTrainX := sampleWindows(targetTrain, nil, cfg.Window, cfg.EvalTrainWindows, windows)
	targetTestX := sampleWindows(targetTest, nil, cfg.Window, cfg.EvalTestWindows, windows)
	var results []shaping.Evaluation
	for _, name := range []string{policyNeural, policyBucket, policyNone} {
		shapedTrain, err := shapeTrace(name, model, workTrain, cfg.Seed, "eval-shape-train-"+name)
		if err != nil {
			return nil, err
		}
		shapedTest, err := shapeTrace(name, model, workTest, cfg.Seed, "eval-shape-test-"+name)
		if err != nil {
			return nil, err
		}
		windows := newRNG(cfg.Seed, "eval-shaped-windows-"+name)
		trainX := sampleWindows(workTrain, shapedTrain, cfg.Window, cfg.EvalTrainWindows, windows)
		testX := sampleWindows(workTest, shapedTest, cfg.Window, cfg.EvalTestWindows, windows)

		result := shaping.Evaluation{Policy: name}
		result.LinearAccuracy = classify(cfg, nil, "eval-linear-"+name, targetTrainX, trainX, targetTestX, testX)
		result.MLPAccuracy = classify(cfg, []int{32}, "eval-mlp-"+name, targetTrainX, trainX, targetTestX, testX)
		result.HeldOutAccuracy = max(result.LinearAccuracy, result.MLPAccuracy)
		padding, unpadded := 0, 0
		for i, p := range workTest {
			padding += shapedTest[i] - minWire(p)
			unpadded += minWire(p)
		}
		result.MeanOverheadBytes = round6(float64(padding) / float64(len(workTest)))
		result.RelativeOverhead = round6(float64(padding) / float64(unpadded))
		result.LinearAccuracy = round6(result.LinearAccuracy)
		result.MLPAccuracy = round6(result.MLPAccuracy)
		result.HeldOutAccuracy = round6(result.HeldOutAccuracy)
		results = append(results, result)
	}
	return results, nil
}

// sampleWindows returns feature vectors of n windows at random positions.
// sizes overrides the trace's sizes when not nil (a shaped workload).
func sampleWindows(trace Trace, sizes []int, window, n int, r *rng) [][]float64 {
	var layout windowLayout
	dirs := make([]cuventransport.Direction, window)
	windowSizes := make([]int, window)
	out := make([][]float64, n)
	for w := range out {
		start := r.intn(len(trace) - window + 1)
		for i := range window {
			dirs[i] = trace[start+i].Dir
			if sizes != nil {
				windowSizes[i] = sizes[start+i]
			} else {
				windowSizes[i] = trace[start+i].Size
			}
		}
		out[w] = make([]float64, featureCount)
		windowFeatures(out[w], &layout, dirs, windowSizes)
	}
	return out
}

// classify trains a discriminator (label 1 for target windows) with Adam on
// shuffled minibatches and returns its accuracy on the test windows.
func classify(cfg *Config, hidden []int, label string, targetTrain, shapedTrain, targetTest, shapedTest [][]float64) float64 {
	r := newRNG(cfg.Seed, label)
	sizes := append([]int{featureCount}, hidden...)
	net := newMLP(append(sizes, 1))
	net.initialise(r, 1)
	rate := 0.01
	if len(hidden) > 0 {
		rate = 0.003
	}
	opt := newAdam(len(net.params), rate)
	opt.decay = 1e-4
	acts := net.activations()
	delta := make([]float64, net.widest())
	spare := make([]float64, net.widest())
	output := make([]float64, 1)

	type example struct {
		x     []float64
		label float64
	}
	examples := make([]example, 0, len(targetTrain)+len(shapedTrain))
	for _, x := range targetTrain {
		examples = append(examples, example{x, 1})
	}
	for _, x := range shapedTrain {
		examples = append(examples, example{x, 0})
	}
	const batch = 64
	for range cfg.EvalEpochs {
		for i := len(examples) - 1; i > 0; i-- { // Fisher-Yates shuffle.
			j := r.intn(i + 1)
			examples[i], examples[j] = examples[j], examples[i]
		}
		for start := 0; start < len(examples); start += batch {
			end := min(start+batch, len(examples))
			for _, e := range examples[start:end] {
				copy(acts[0], e.x)
				z := net.forward(acts)[0]
				output[0] = sigmoid(z) - e.label
				net.backward(acts, output, delta, spare)
			}
			opt.step(net.params, net.grads, 1/float64(end-start))
		}
	}
	correct := 0
	for _, x := range targetTest {
		copy(acts[0], x)
		if net.forward(acts)[0] > 0 {
			correct++
		}
	}
	for _, x := range shapedTest {
		copy(acts[0], x)
		if net.forward(acts)[0] <= 0 {
			correct++
		}
	}
	return float64(correct) / float64(len(targetTest)+len(shapedTest))
}

// Report summarises a training run.
type Report struct {
	Target        string
	Workload      string
	TargetTrain   int
	TargetTest    int
	WorkloadTrain int
	WorkloadTest  int
	Bins          []int
	Window        int
	Iterations    int
	Seed          uint64
	Lambda        float64
	Evaluations   []shaping.Evaluation
}

// Evaluation returns the evaluation of the named policy.
func (r *Report) Evaluation(policy string) (shaping.Evaluation, bool) {
	for _, e := range r.Evaluations {
		if e.Policy == policy {
			return e, true
		}
	}
	return shaping.Evaluation{}, false
}

// WriteText writes a human-readable report.
func (r *Report) WriteText(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "target:   %s (%d training, %d held-out packets)\n", r.Target, r.TargetTrain, r.TargetTest)
	fmt.Fprintf(&b, "workload: %s (%d training, %d held-out packets)\n", r.Workload, r.WorkloadTrain, r.WorkloadTest)
	fmt.Fprintf(&b, "seed %d, %d iterations, lambda %g, %d-packet windows, %d bins\n",
		r.Seed, r.Iterations, r.Lambda, r.Window, len(r.Bins))
	fmt.Fprintf(&b, "bins: %v\n\n", r.Bins)
	fmt.Fprintf(&b, "%-8s %10s %10s %10s %14s %10s\n", "policy", "held-out", "linear", "mlp", "overhead B/pkt", "relative")
	for _, e := range r.Evaluations {
		fmt.Fprintf(&b, "%-8s %10.4f %10.4f %10.4f %14.2f %10.4f\n", e.Policy,
			e.HeldOutAccuracy, e.LinearAccuracy, e.MLPAccuracy, e.MeanOverheadBytes, e.RelativeOverhead)
	}
	b.WriteString("\nheld-out = accuracy of the stronger discriminator separating target from shaped\n")
	b.WriteString("windows on held-out data (0.5 is chance). Only sizes are shaped; timing and\n")
	b.WriteString("volume are unchanged, and real classifiers may use features these do not.\n")
	_, err := io.WriteString(w, b.String())
	return err
}
