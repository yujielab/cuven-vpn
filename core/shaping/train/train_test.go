package train

import (
	"bytes"
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
)

func TestEnvelopeOverhead(t *testing.T) {
	if envelopeOverhead != 47 || smallestEnvelope != 63 {
		t.Fatalf("overhead %d, smallest envelope %d", envelopeOverhead, smallestEnvelope)
	}
}

// bucketSupport returns every size bucketSize can return.
func bucketSupport(minWire, maxWire int) map[int]bool {
	support := map[int]bool{}
	for low := range uint64(4) {
		for high := range uint64(40) {
			support[bucketSize(high<<2|low, minWire, maxWire)] = true
		}
	}
	return support
}

func TestBucketReplicaMatchesDefaultPolicy(t *testing.T) {
	policy := cuventransport.DefaultSizePolicy()
	check := func(minWire, maxWire, samples int) {
		support := bucketSupport(minWire, maxWire)
		seen := map[int]bool{}
		for range samples {
			size := policy.TargetSize(cuventransport.ClientToServer, cuventransport.Data, minWire, maxWire)
			if !support[size] {
				t.Fatalf("default policy chose %d for [%d, %d]; replica support %v", size, minWire, maxWire, support)
			}
			seen[size] = true
		}
		if len(seen) != len(support) {
			t.Fatalf("[%d, %d]: default policy chose %v, replica allows %v", minWire, maxWire, seen, support)
		}
	}
	for minWire := 48; minWire <= cuventransport.MaxDatagramSize; minWire += 3 {
		check(minWire, cuventransport.MaxDatagramSize, 120)
	}
	// Ranges without a bucket use bounded random padding.
	for _, r := range [][2]int{{1300, 1303}, {1233, 1240}, {50, 52}, {1452, 1452}, {1400, 1350}} {
		check(r[0], r[1], 400)
	}
}

func TestDeriveBins(t *testing.T) {
	r := newRNG(1, "bins")
	var target Trace
	for range 10000 {
		size := 1452
		switch p := r.unit(); {
		case p < 0.2:
			size = 1252
		case p < 0.6:
			size = r.between(100, 200)
		case p < 0.65:
			size = r.between(1, 62)
		}
		target = append(target, Packet{Size: size})
	}
	for _, k := range []int{2, 3, 5, 8, 24, 64} {
		bins := deriveBins(target, k)
		if len(bins) != k || bins[k-1] != cuventransport.MaxDatagramSize || bins[0] < 1 || !slices.IsSorted(bins) {
			t.Fatalf("k=%d: bins %v", k, bins)
		}
		for i := 1; i < k; i++ {
			if bins[i] <= bins[i-1] {
				t.Fatalf("k=%d: bins not increasing: %v", k, bins)
			}
		}
		model := &shaping.Model{Format: shaping.ModelFormat, Version: shaping.ModelVersion, Bins: bins,
			Layers: []shaping.Layer{{Inputs: shaping.InputSize(k), Outputs: k, Activation: "linear",
				Weights: make([]float64, shaping.InputSize(k)*k), Biases: make([]float64, k)}}}
		if err := model.Validate(); err != nil {
			t.Fatalf("k=%d: %v", k, err)
		}
		if k >= 6 {
			// Frequent exact sizes get bins of their own.
			for _, spike := range []int{1252, 1452} {
				i := slices.Index(bins, spike)
				if i < 1 || bins[i-1] != spike-1 {
					t.Fatalf("k=%d: no singleton bin for %d in %v", k, spike, bins)
				}
			}
		}
	}
	// A degenerate target still gives k usable bins.
	if bins := deriveBins(Trace{{Size: 1452}}, 24); len(bins) != 24 {
		t.Fatalf("bins %v", bins)
	}
}

func TestSyntheticTraces(t *testing.T) {
	target := SyntheticQUICTarget(3, 5000)
	workload := SyntheticWireGuardWorkload(3, 5000)
	if !reflect.DeepEqual(target, SyntheticQUICTarget(3, 5000)) || !reflect.DeepEqual(workload, SyntheticWireGuardWorkload(3, 5000)) {
		t.Fatal("synthetic traces are not deterministic")
	}
	if reflect.DeepEqual(target, SyntheticQUICTarget(4, 5000)) {
		t.Fatal("seed does not change the target")
	}
	if len(target) < 5000 || len(workload) < 5000 {
		t.Fatal("synthetic traces are too short")
	}
	directions := [2]int{}
	for i, p := range target {
		if p.Size < 1 || p.Size > cuventransport.MaxDatagramSize || (i > 0 && p.Time < target[i-1].Time) {
			t.Fatalf("invalid target packet %+v", p)
		}
		directions[p.Dir]++
	}
	if directions[Up] == 0 || directions[Down] == 0 {
		t.Fatal("target lacks a direction")
	}
	counts := map[cuventransport.Kind]int{}
	sizes := map[int]int{}
	for i, p := range workload {
		if !validWorkload(p) || (i > 0 && p.Time < workload[i-1].Time) {
			t.Fatalf("invalid workload packet %+v", p)
		}
		counts[p.Kind]++
		sizes[p.Size]++
	}
	long := SyntheticWireGuardWorkload(3, 40000)
	kinds := map[cuventransport.Kind]bool{}
	for _, p := range long {
		kinds[p.Kind] = true
		sizes[p.Size]++
	}
	if !kinds[cuventransport.Probe] || !kinds[cuventransport.ProbeAck] || sizes[wgInitiation] == 0 ||
		sizes[wgResponse] == 0 || sizes[wgKeepalive] == 0 || sizes[wgData(wgMTU)] == 0 {
		t.Fatalf("workload lacks probes, handshakes, keepalives or full packets: kinds %v", kinds)
	}
	if wgData(1) != 48 || wgData(1280) != 1312 || wgData(1300) != 1312 {
		t.Fatal("wgData padding")
	}
}

func TestWindowFeatureDecomposition(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	weights := make([]float64, featureCount)
	for i := range weights {
		weights[i] = r.NormFloat64()
	}
	x := make([]float64, featureCount)
	var layout windowLayout
	for range 200 {
		n := 4 + r.IntN(40)
		dirs := make([]cuventransport.Direction, n)
		sizes := make([]int, n)
		for i := range n {
			dirs[i] = cuventransport.Direction(r.IntN(2))
			sizes[i] = 40 + r.IntN(1420)
			if i > 1 && r.IntN(3) == 0 {
				sizes[i] = sizes[i-2] + r.IntN(20) - 10
			}
		}
		windowFeatures(x, &layout, dirs, sizes)
		logit := 0.0
		for i := range x {
			logit += weights[i] * x[i]
		}
		sum := 0.0
		for i, dir := range dirs {
			sum += ownTerm(weights, &layout, dir, sizes[i])
			if j := layout.previous[i]; j >= 0 {
				sum += pairTerm(weights, &layout, dir, sizes[j], sizes[i])
			}
		}
		if math.Abs(sum-logit) > 1e-9 {
			t.Fatalf("decomposed logit %v, direct %v", sum, logit)
		}
		total := 0.0
		for _, v := range x[:histogramClasses] {
			total += v
		}
		if layout.count[0] > 0 && math.Abs(total-1) > 1e-12 {
			t.Fatalf("up histogram sums to %v", total)
		}
	}
}

func smallConfig(seed uint64) Config {
	cfg := DefaultConfig()
	cfg.Seed = seed
	cfg.Target = SyntheticQUICTarget(seed, 16000)
	cfg.TargetName = "synthetic test target"
	cfg.Workload = SyntheticWireGuardWorkload(seed, 16000)
	cfg.WorkloadName = "synthetic test workload"
	cfg.Iterations = 60
	cfg.Batch = 24
	cfg.EvalTrainWindows = 300
	cfg.EvalTestWindows = 150
	cfg.EvalEpochs = 8
	return cfg
}

// TestTrainerMatchesSimulator checks that the trainer's forward pass and
// sampling reproduce shaping.Simulator exactly, so the policy that is
// evaluated and shipped is the one that was trained.
func TestTrainerMatchesSimulator(t *testing.T) {
	cfg := smallConfig(5)
	bins := deriveBins(cfg.Target, cfg.Bins)
	tr := newTrainer(&cfg, bins, cfg.Target, cfg.Workload)
	r := newRNG(9, "weights")
	for i := range tr.gen.params {
		tr.gen.params[i] = r.weight(1.5)
	}
	model := tr.gen.model(bins)
	// Use the rounded parameters on both sides.
	offset := 0
	for _, layer := range model.Layers {
		offset += copy(tr.gen.params[offset:], layer.Weights)
		offset += copy(tr.gen.params[offset:], layer.Biases)
	}
	sim, err := shaping.NewSimulator(model, streamSeed(9, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	src := newRNG(9, "policy").src
	var streams [2]stream
	acts := tr.gen.activations()
	padded := 0
	for i, p := range cfg.Workload[:6000] {
		sample, ok := tr.shapeStep(acts, &streams[p.Dir], p, src)
		size, simOK := sim.TargetSize(p.Dir, p.Kind, minWire(p), cuventransport.MaxDatagramSize, p.Time)
		if ok != simOK || sample.Size != size {
			t.Fatalf("packet %d: trainer chose %d (%v), simulator %d (%v)", i, sample.Size, ok, size, simOK)
		}
		if size > minWire(p) {
			padded++
		}
	}
	if padded < 1000 {
		t.Fatalf("only %d packets padded", padded)
	}
}

func encodeResult(t *testing.T, result *Result) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := result.Model.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	if err := result.Report.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRunIsDeterministicAndBeatsBucketBaseline(t *testing.T) {
	first, err := Run(smallConfig(1))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Run(smallConfig(1))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encodeResult(t, first), encodeResult(t, second)) {
		t.Fatal("equal seeds produced different models or reports")
	}
	other, err := Run(smallConfig(2))
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(first.Model.Layers, other.Model.Layers) {
		t.Fatal("different seeds produced equal models")
	}

	for _, result := range []*Result{first, other} {
		neural, ok1 := result.Report.Evaluation(policyNeural)
		bucket, ok2 := result.Report.Evaluation(policyBucket)
		none, ok3 := result.Report.Evaluation(policyNone)
		if !ok1 || !ok2 || !ok3 {
			t.Fatalf("report lacks a policy: %+v", result.Report.Evaluations)
		}
		t.Logf("neural %+v\nbucket %+v\nnone %+v", neural, bucket, none)
		if neural.HeldOutAccuracy > bucket.HeldOutAccuracy {
			t.Fatalf("neural accuracy %.3f is worse than the bucket baseline %.3f", neural.HeldOutAccuracy, bucket.HeldOutAccuracy)
		}
		if none.MeanOverheadBytes != 0 || bucket.MeanOverheadBytes <= 0 || neural.MeanOverheadBytes <= 0 {
			t.Fatalf("overheads: neural %v, bucket %v, none %v", neural.MeanOverheadBytes, bucket.MeanOverheadBytes, none.MeanOverheadBytes)
		}
		if none.HeldOutAccuracy < 0.9 {
			t.Fatalf("discriminators failed to detect unpadded traffic: %.3f", none.HeldOutAccuracy)
		}
		if result.Model.Training == nil || len(result.Model.Training.Evaluation) != 3 {
			t.Fatal("model lacks its training record")
		}
		if _, err := shaping.NewNeuralFromModel(result.Model); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRunRejectsBadConfig(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"bins":          func(c *Config) { c.Bins = 1 },
		"many bins":     func(c *Config) { c.Bins = shaping.MaxBins + 1 },
		"hidden":        func(c *Config) { c.Hidden = []int{0} },
		"deep":          func(c *Config) { c.Hidden = []int{4, 4, 4, 4} },
		"window":        func(c *Config) { c.Window = 2 },
		"batch":         func(c *Config) { c.Batch = 0 },
		"lambda":        func(c *Config) { c.Lambda = math.NaN() },
		"rate":          func(c *Config) { c.Rate = 0 },
		"held out":      func(c *Config) { c.HeldOut = 0.99 },
		"short target":  func(c *Config) { c.Target = c.Target[:50] },
		"bad workload":  func(c *Config) { c.Workload = append(Trace{{Size: 2000, Kind: cuventransport.Data}}, c.Workload...) },
		"bad target":    func(c *Config) { c.Target = append(Trace{{Size: 0}}, c.Target...) },
		"eval windows":  func(c *Config) { c.EvalTestWindows = 1 },
		"discriminator": func(c *Config) { c.DiscriminatorSteps = 0 },
	} {
		cfg := smallConfig(1)
		mutate(&cfg)
		if _, err := Run(cfg); err == nil {
			t.Errorf("%s: Run accepted the config", name)
		}
	}
}
