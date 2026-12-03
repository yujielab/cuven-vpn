//go:build !race

// Under the race detector the six seeds take minutes; CI runs this file in its non-race floor step.

package train

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
)

// deployedSizes sizes a workload as the tunnel would under one policy. Downstream envelopes always
// get bucket padding (the relay's); upstream ones get bucket padding ("bucket"), the bare network
// ("bare-up") or the network with the interim floor that shaping.Neural runs ("floor-up").
func deployedSizes(t *testing.T, policy string, model *shaping.Model, workload Trace, seed uint64, label string) []int {
	t.Helper()
	sim, err := shaping.NewSimulator(model, streamSeed(seed, label))
	if err != nil {
		t.Fatal(err)
	}
	buckets := newRNG(seed, label+"-bucket")
	sizes := make([]int, len(workload))
	for i, p := range workload {
		up := p.Dir == cuventransport.ClientToServer
		switch {
		case up && policy == "bare-up":
			size, ok := sim.TargetSize(p.Dir, p.Kind, minWire(p), cuventransport.MaxDatagramSize, p.Time)
			if !ok {
				size = minWire(p)
			}
			sizes[i] = size
		case up && policy == "floor-up":
			sizes[i], _ = sim.FlooredSize(p.Dir, minWire(p), cuventransport.MaxDatagramSize)
		default:
			sizes[i] = bucketSize(buckets.src.Uint64(), minWire(p), cuventransport.MaxDatagramSize)
		}
	}
	return sizes
}

// TestFloorDeployedAccuracy is the record behind README's 实验性报文大小整形 figures and
// core/shaping's doc: on six synthetic data sets (seeds 1-6) and the shipped model, the accuracy
// of the stronger of the trainer's two length-only discriminators against each deployed policy.
// The floor does not make shaped traffic harder to tell from the target than bucket padding is;
// what it buys is the length bound. A change that moves a figure out of its stated range must
// change the text too.
func TestFloorDeployedAccuracy(t *testing.T) {
	if testing.Short() {
		t.Skip("six seeds of discriminator training")
	}
	model, err := shaping.DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	// The ranges the documents state, over seeds 1-6 (three decimals).
	stated := map[string][2]float64{"bucket": {0.989, 1.000}, "bare-up": {0.978, 0.995}, "floor-up": {0.987, 1.000}}
	const slack = 0.003 // other floating-point hardware may round the last digit differently
	low := map[string]float64{}
	high := map[string]float64{}
	for seed := uint64(1); seed <= 6; seed++ {
		cfg := DefaultConfig()
		cfg.Seed = seed
		targetTrain, targetTest := split(SyntheticQUICTarget(seed, 120_000), cfg.HeldOut)
		workTrain, workTest := split(SyntheticWireGuardWorkload(seed, 120_000), cfg.HeldOut)
		windows := newRNG(cfg.Seed, "eval-target-windows")
		targetTrainX := sampleWindows(targetTrain, nil, cfg.Window, cfg.EvalTrainWindows, windows)
		targetTestX := sampleWindows(targetTest, nil, cfg.Window, cfg.EvalTestWindows, windows)
		for _, policy := range []string{"bucket", "bare-up", "floor-up"} {
			shapedTrain := deployedSizes(t, policy, model, workTrain, seed, "tr-"+policy)
			shapedTest := deployedSizes(t, policy, model, workTest, seed, "te-"+policy)
			w := newRNG(cfg.Seed, "eval-shaped-windows-"+policy)
			trainX := sampleWindows(workTrain, shapedTrain, cfg.Window, cfg.EvalTrainWindows, w)
			testX := sampleWindows(workTest, shapedTest, cfg.Window, cfg.EvalTestWindows, w)
			linear := classify(&cfg, nil, "eval-linear-"+policy, targetTrainX, trainX, targetTestX, testX)
			mlp := classify(&cfg, []int{32}, "eval-mlp-"+policy, targetTrainX, trainX, targetTestX, testX)
			accuracy := max(linear, mlp)
			t.Logf("seed %d %-8s linear %.3f mlp %.3f", seed, policy, linear, mlp)
			if seed == 1 || accuracy < low[policy] {
				low[policy] = accuracy
			}
			high[policy] = max(high[policy], accuracy)
		}
	}
	for policy, want := range stated {
		t.Logf("%-8s %.3f-%.3f (stated %.3f-%.3f)", policy, low[policy], high[policy], want[0], want[1])
		if low[policy] < want[0]-slack || low[policy] > want[0]+slack || high[policy] > want[1]+slack ||
			high[policy] < want[1]-slack {
			t.Errorf("%s: measured %.3f-%.3f, the documents state %.3f-%.3f", policy, low[policy], high[policy], want[0], want[1])
		}
	}
}
