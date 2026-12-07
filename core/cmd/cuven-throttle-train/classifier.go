package main

import (
	"fmt"
	"math/rand/v2"
	"sort"

	"github.com/yujielab/cuven-vpn/core/pathclass"
	"github.com/yujielab/cuven-vpn/core/tinynn"
	"github.com/yujielab/cuven-vpn/core/tinynn/train"
)

// classifierSeed makes a training run reproducible.
const classifierSeed = 0x75334333 // "u3C3"

// sketches returns each window's sketch in the context of its run, with its label.
func sketches(windows []pathclass.Labelled) ([][pathclass.SketchSize]int16, []pathclass.Labelled) {
	var fs [][pathclass.SketchSize]int16
	var ls []pathclass.Labelled
	var run []pathclass.Window
	for i, l := range windows {
		if i == 0 || !l.SameRun(windows[i-1]) {
			run = run[:0]
		}
		run = append(run, l.Window)
		fs = append(fs, pathclass.Sketch(run))
		ls = append(ls, l)
	}
	return fs, ls
}

func dense(f [pathclass.SketchSize]int16) []float64 {
	x := make([]float64, len(f))
	for i, v := range f {
		x[i] = float64(v) / pathclass.SketchScale
	}
	return x
}

// inBand reports whether a window's loss lies in the classifier's band under R1: [1 %, 2 %) with enough packets.
func inBand(w pathclass.Window) bool {
	band := func(lost, total uint64) bool {
		if total < pathclass.R1.MinPackets || lost == 0 {
			return false
		}
		r := float64(lost) / float64(total)
		return r >= 0.01 && r < pathclass.R1.SuspectLoss
	}
	return band(w.Lost, w.Sent) || band(w.Missing, w.Received+w.Missing)
}

// trainClassifier fits the U3 suspect score on windows and folds into its output bias the threshold at which, on
// the training windows in the band, clean and queue windows are suspect at most maxFalse of the clean windows.
func trainClassifier(windows []pathclass.Labelled, maxFalse float64) (*tinynn.Model, []byte, error) {
	return trainVariant(windows, maxFalse, 1)
}

// trainVariant is trainClassifier with every window in the band repeated bandWeight times in the fit
// (docs/roadmap/handoff/u3-v2.md: V1 is 1, the 2026-12-02 trainer byte for byte; V2 is 4).
func trainVariant(windows []pathclass.Labelled, maxFalse float64, bandWeight int) (*tinynn.Model, []byte, error) {
	net, threshold, err := fit(windows, maxFalse, bandWeight)
	if err != nil {
		return nil, nil, err
	}
	fs, _ := sketches(windows)
	last := len(net.B) - 1
	net.B[last][0] -= threshold
	lo, hi := make([]float64, pathclass.SketchSize), make([]float64, pathclass.SketchSize)
	for i := range hi {
		hi[i] = 4096.0 / pathclass.SketchScale
	}
	var tests []train.Sample
	for i := 0; len(tests) < tinynn.MinSelfTests && i < len(fs); i += max(1, len(fs)/tinynn.MinSelfTests) {
		tests = append(tests, train.Sample{Dense: dense(fs[i])})
	}
	meta := fmt.Appendf(nil, "U3 classifier: seed %#x, %d windows, threshold %.4f", classifierSeed, len(windows), threshold)
	if bandWeight != 1 {
		meta = fmt.Appendf(meta, ", band weight %d", bandWeight)
	}
	m, err := net.Export(train.ExportOptions{Site: tinynn.SiteThrottle, Schema: pathclass.SketchSchema, BoxLo: lo, BoxHi: hi, Tests: tests, Meta: meta})
	if err != nil {
		return nil, nil, err
	}
	data2, err := m.Encode()
	return m, data2, err
}

// fit trains the network of trainVariant and returns it with its threshold, not yet folded into the output bias.
func fit(windows []pathclass.Labelled, maxFalse float64, bandWeight int) (*train.Net, float64, error) {
	fs, ls := sketches(windows)
	rng := rand.New(rand.NewPCG(classifierSeed, classifierSeed+1))
	var data []train.Sample
	for i, f := range fs {
		target := 0.0
		if ls[i].Class == pathclass.Policed {
			target = 1
		}
		s := train.Sample{Dense: dense(f), Target: []float64{target}}
		data = append(data, s)
		if inBand(ls[i].Window) {
			for range bandWeight - 1 {
				data = append(data, s)
			}
		}
	}
	mask := make([]int8, pathclass.SketchSize)
	for _, i := range pathclass.MonotoneFeatures {
		mask[i] = 1
	}
	net, err := train.New([]int{pathclass.SketchSize, 12, 1}, []tinynn.Activation{tinynn.HardTanh, tinynn.Linear}, rng.Float64)
	if err != nil {
		return nil, 0, err
	}
	net.SignMask, net.Monotone = mask, []bool{true}
	if _, err := net.Fit(data, train.Options{Loss: train.MSE, Epochs: 400, Batch: 32, Rate: 0.003, L2: 1e-4,
		Shuffle: func(n int) []int { return rng.Perm(n) }}); err != nil {
		return nil, 0, err
	}
	// The threshold: the lowest score that keeps band false suspicions within maxFalse of the clean windows.
	clean := 0
	var negatives []float64
	for i, f := range fs {
		if ls[i].Class == pathclass.Clean {
			clean++
		}
		if (ls[i].Class == pathclass.Clean || ls[i].Class == pathclass.Queue) && inBand(ls[i].Window) {
			negatives = append(negatives, net.Predict(&train.Sample{Dense: dense(f)})[0])
		}
	}
	sort.Float64s(negatives)
	allowed := int(maxFalse * float64(clean))
	threshold := 0.5
	if len(negatives) > allowed {
		threshold = max(threshold, negatives[len(negatives)-1-allowed]+1e-3)
	}
	return net, threshold, nil
}

// evaluateClassifier prints R1, TR1 and R1 with the classifier on held-out windows.
func evaluateClassifier(c *pathclass.Classifier, heldOut []pathclass.Labelled) {
	line := func(name string, s pathclass.Score) {
		fmt.Printf("%-14s miss %.3f (%d/%d policed), false suspect %.4f (%d/%d clean), queue moved %d/%d, lossy marked %d/%d\n",
			name, s.MissRate(), s.Missed, s.Policed, s.FalseSuspectRate(), s.FalseSuspect, s.Benign, s.QueueLoss, s.Queue, s.LossyLoss, s.Lossy)
	}
	line("R1", pathclass.Evaluate(pathclass.R1, heldOut))
	line("TR1", pathclass.Evaluate(pathclass.TR1, heldOut))
	line("R1+classifier", pathclass.EvaluateGuarded(pathclass.Guarded{Rule: pathclass.R1, Model: c, BandLow: 0.01}, heldOut))
}
