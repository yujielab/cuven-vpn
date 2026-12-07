package main

import (
	"fmt"
	"math/rand/v2"
	"sort"

	"github.com/yujielab/cuven-vpn/core/pathclass"
	"github.com/yujielab/cuven-vpn/core/tinynn/train"
)

// The U3 v2 run's selection and gate, as registered in docs/roadmap/handoff/u3-v2.md before any v2 result.

// variants are the registered band weights: V1 (1) and V2 (4).
var variants = []int{1, 4}

// cvFolds is the number of cross-validation folds; whole cells go to one fold (sorted by name, fold = index mod 5).
const cvFolds = 5

// modelActs reports whether Guarded{Rule: R1, BandLow: 1 %} would ask the model about w: R1 does not mark it for
// loss and its loss lies in the band in some direction.
func modelActs(w pathclass.Window) bool {
	return !pathclass.R1.Assess(w).Loss && inBand(w)
}

// cvResult is one variant's out-of-fold result on the windows the model acts on.
type cvResult struct {
	BandWeight int
	// Policed and Missed count the in-band policed windows and those not marked; Negatives and Marked the in-band
	// clean, queue and random-loss windows and those marked.
	Policed, Missed, Negatives, Marked int
}

// Errors is the selection objective: misses plus wrong marks.
func (r cvResult) Errors() int { return r.Missed + r.Marked }

// selectVariant runs the registered selection on training windows only and returns the band weight with the fewest
// out-of-fold errors (a tie keeps V1), with every variant's result.
func selectVariant(windows []pathclass.Labelled, maxFalse float64) (int, []cvResult, error) {
	var names []string
	seen := map[string]bool{}
	for _, w := range windows {
		if !seen[w.Cell] {
			seen[w.Cell] = true
			names = append(names, w.Cell)
		}
	}
	sort.Strings(names)
	fold := map[string]int{}
	for i, name := range names {
		fold[name] = i % cvFolds
	}
	var results []cvResult
	for _, weight := range variants {
		r := cvResult{BandWeight: weight}
		for f := range cvFolds {
			var trainSet, testSet []pathclass.Labelled
			for _, w := range windows {
				if fold[w.Cell] == f {
					testSet = append(testSet, w)
				} else {
					trainSet = append(trainSet, w)
				}
			}
			net, threshold, err := fit(trainSet, maxFalse, weight)
			if err != nil {
				return 0, nil, err
			}
			fs, ls := sketches(testSet)
			for i, x := range fs {
				if !modelActs(ls[i].Window) {
					continue
				}
				marked := net.Predict(&train.Sample{Dense: dense(x)})[0] > threshold
				switch ls[i].Class {
				case pathclass.Policed:
					r.Policed++
					if !marked {
						r.Missed++
					}
				case pathclass.Clean, pathclass.Queue, pathclass.Lossy:
					r.Negatives++
					if marked {
						r.Marked++
					}
				}
			}
		}
		results = append(results, r)
	}
	best := results[0]
	for _, r := range results[1:] {
		if r.Errors() < best.Errors() {
			best = r
		}
	}
	return best.BandWeight, results, nil
}

// gateSeed and gateResamples fix the bootstrap over runs.
const (
	gateSeed      = 0x75334732 // "u3G2"
	gateResamples = 10000
)

// triple is one stretch of windows scored by R1, TR1 and R1 with the model.
type triple struct{ r1, tr1, model pathclass.Score }

func addScore(a, b pathclass.Score) pathclass.Score {
	return pathclass.Score{Policed: a.Policed + b.Policed, Missed: a.Missed + b.Missed, Benign: a.Benign + b.Benign,
		FalseSuspect: a.FalseSuspect + b.FalseSuspect, Queue: a.Queue + b.Queue, QueueLoss: a.QueueLoss + b.QueueLoss,
		Lossy: a.Lossy + b.Lossy, LossyLoss: a.LossyLoss + b.LossyLoss}
}

func (t triple) add(u triple) triple {
	return triple{addScore(t.r1, u.r1), addScore(t.tr1, u.tr1), addScore(t.model, u.model)}
}

// scoreRuns scores every run (consecutive windows of one cell and run) on its own.
func scoreRuns(model pathclass.Scorer, windows []pathclass.Labelled) []triple {
	guarded := pathclass.Guarded{Rule: pathclass.R1, Model: model, BandLow: 0.01}
	var out []triple
	start := 0
	for i := 1; i <= len(windows); i++ {
		if i < len(windows) && windows[i].SameRun(windows[i-1]) {
			continue
		}
		run := windows[start:i]
		out = append(out, triple{pathclass.Evaluate(pathclass.R1, run), pathclass.Evaluate(pathclass.TR1, run),
			pathclass.EvaluateGuarded(guarded, run)})
		start = i
	}
	return out
}

func lossyRate(s pathclass.Score) float64 {
	if s.Lossy == 0 {
		return 0
	}
	return float64(s.LossyLoss) / float64(s.Lossy)
}

// interval is a statistic's value on all runs and its bootstrap percentile 95 % interval.
type interval struct{ Point, Lo, Hi float64 }

func (iv interval) String() string {
	return fmt.Sprintf("%+.4f [%+.4f, %+.4f]", iv.Point, iv.Lo, iv.Hi)
}

// bootstrap resamples runs with replacement (the same resamples for every statistic) and returns stat's interval.
func bootstrap(runs []triple, stat func(triple) float64) interval {
	var total triple
	for _, r := range runs {
		total = total.add(r)
	}
	rng := rand.New(rand.NewPCG(gateSeed, gateSeed+1))
	values := make([]float64, gateResamples)
	for k := range values {
		var s triple
		for range runs {
			s = s.add(runs[rng.IntN(len(runs))])
		}
		values[k] = stat(s)
	}
	sort.Float64s(values)
	return interval{Point: stat(total), Lo: values[gateResamples*25/1000], Hi: values[gateResamples*975/1000-1]}
}

// gateResult is the registered gate's outcome.
type gateResult struct {
	Total                      triple
	Runs                       int
	MissVsR1, MissVsTR1, Lossy interval
	G1, G2, G3, G4             bool
	Secondary                  map[string]triple
}

// Pass reports whether every criterion holds.
func (g gateResult) Pass() bool { return g.G1 && g.G2 && g.G3 && g.G4 }

// gate applies the registered gate: primary is H; secondary are the other sets, by name.
func gate(model pathclass.Scorer, primary []pathclass.Labelled, secondary map[string][]pathclass.Labelled) gateResult {
	runs := scoreRuns(model, primary)
	g := gateResult{Runs: len(runs), Secondary: map[string]triple{}}
	for _, r := range runs {
		g.Total = g.Total.add(r)
	}
	g.MissVsR1 = bootstrap(runs, func(t triple) float64 { return t.r1.MissRate() - t.model.MissRate() })
	g.MissVsTR1 = bootstrap(runs, func(t triple) float64 { return t.model.MissRate() - t.tr1.MissRate() })
	g.Lossy = bootstrap(runs, func(t triple) float64 { return lossyRate(t.tr1) - lossyRate(t.model) })
	t := g.Total
	g.G1 = g.MissVsR1.Point >= 0.03 && g.MissVsR1.Lo > 0 && t.model.FalseSuspect <= t.r1.FalseSuspect &&
		t.model.QueueLoss <= t.r1.QueueLoss
	g.G2 = g.MissVsTR1.Hi <= 0.01
	g.G3 = g.Lossy.Point >= 0.03 && g.Lossy.Lo > 0
	g.G4 = true
	for name, windows := range secondary {
		var s triple
		for _, r := range scoreRuns(model, windows) {
			s = s.add(r)
		}
		g.Secondary[name] = s
		if s.model.Missed > s.tr1.Missed+1 || s.model.FalseSuspect > s.r1.FalseSuspect ||
			s.model.QueueLoss > s.r1.QueueLoss || s.model.LossyLoss > s.tr1.LossyLoss {
			g.G4 = false
		}
	}
	return g
}

// printGate prints a gate result.
func printGate(g gateResult) {
	line := func(name string, s pathclass.Score) {
		fmt.Printf("  %-6s miss %.3f (%d/%d), clean suspect %d/%d, queue moved %d/%d, random loss marked %d/%d (%.3f)\n",
			name, s.MissRate(), s.Missed, s.Policed, s.FalseSuspect, s.Benign, s.QueueLoss, s.Queue, s.LossyLoss, s.Lossy, lossyRate(s))
	}
	verdict := func(ok bool) string {
		if ok {
			return "pass"
		}
		return "FAIL"
	}
	fmt.Printf("H: %d runs\n", g.Runs)
	line("R1", g.Total.r1)
	line("TR1", g.Total.tr1)
	line("model", g.Total.model)
	fmt.Printf("  G1 R1 miss - model miss      %s  (>= +0.03, low > 0; suspect and queue <= R1): %s\n", g.MissVsR1, verdict(g.G1))
	fmt.Printf("  G2 model miss - TR1 miss     %s  (high <= +0.01): %s\n", g.MissVsTR1, verdict(g.G2))
	fmt.Printf("  G3 TR1 lossy - model lossy   %s  (>= +0.03, low > 0): %s\n", g.Lossy, verdict(g.G3))
	names := make([]string, 0, len(g.Secondary))
	for name := range g.Secondary {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s := g.Secondary[name]
		fmt.Printf("%s:\n", name)
		line("R1", s.r1)
		line("TR1", s.tr1)
		line("model", s.model)
	}
	fmt.Printf("  G4 secondary sets (miss <= TR1 + 1, suspect and queue <= R1, lossy <= TR1): %s\n", verdict(g.G4))
	fmt.Printf("gate: %s\n", map[bool]string{true: "PASS", false: "FAIL"}[g.Pass()])
}
