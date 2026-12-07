// Command cuven-throttle-train tunes TR1, the re-tuned throttle window rule (DESIGN12 U3, N3), on labelled windows
// from the path lab: the Cuven Sim (go test -tags sim -run TestPathSim ./internal/sim with CUVEN_SIM_OUT) and the
// real-time calibration probe (CUVEN_PERF=1 go test -run TestPerfThrottleWindows ./wg with CUVEN_PERF_WINDOWS).
//
//	cuven-throttle-train [-max-false 0.005] [-source sim|sim-stack|realtime] [-eval held.jsonl] [-classifier out.cvnn] windows.jsonl...
//
// It prints R1's and the tuned rule's scores and the detection time per cell. TR1 ships only if it beats R1 (DESIGN12
// rule R); otherwise the command says so and prints R1. -eval scores R1, the shipped TR1 and a baseline on held-out
// records; -classifier trains the U3 classifier and writes its CVNN1 file.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/yujielab/cuven-vpn/core/pathclass"
	"github.com/yujielab/cuven-vpn/core/tinynn"
)

func main() {
	maxFalse := flag.Float64("max-false", 0.005, "the largest false-suspect rate on clean windows TR1 may have")
	source := flag.String("source", "", "use only records from this source (sim, sim-stack or realtime)")
	eval := flag.String("eval", "", "held-out records: score R1, the shipped TR1 and the baseline trained on the inputs")
	classifier := flag.String("classifier", "", "train the U3 classifier on the inputs, write its CVNN1 file here and score it on -eval")
	selectVariants := flag.Bool("select", false, "with -classifier: choose V1 or V2 by the registered cross-validation (docs/roadmap/handoff/u3-v2.md)")
	gateFiles := flag.String("gate", "", "with -classifier: comma-separated held-out files, the primary first; apply the registered gate")
	flag.Parse()
	if *classifier != "" {
		windows := readAll(flag.Args(), *source)
		weight := 1
		if *selectVariants {
			var results []cvResult
			var err error
			weight, results, err = selectVariant(windows, *maxFalse)
			if err != nil {
				fail(err)
			}
			for _, r := range results {
				fmt.Printf("cv band weight %d: in-band policed missed %d/%d, in-band clean, queue and random loss marked %d/%d, errors %d\n",
					r.BandWeight, r.Missed, r.Policed, r.Marked, r.Negatives, r.Errors())
			}
			fmt.Printf("selected band weight %d\n", weight)
		}
		_, data, err := trainVariant(windows, *maxFalse, weight)
		if err != nil {
			fail(err)
		}
		c, err := pathclass.LoadClassifier(data)
		if err != nil {
			fail(fmt.Errorf("the exported classifier does not load: %w", err))
		}
		if err := os.WriteFile(*classifier, data, 0o644); err != nil {
			fail(err)
		}
		fmt.Printf("classifier: %d bytes, digest %x\n", len(data), tinynn.Digest(data))
		if *eval != "" {
			evaluateClassifier(c, readAll([]string{*eval}, ""))
		}
		if *gateFiles != "" {
			files := strings.Split(*gateFiles, ",")
			secondary := map[string][]pathclass.Labelled{}
			for _, name := range files[1:] {
				secondary[name] = readAll([]string{name}, "")
			}
			printGate(gate(c, readAll(files[:1], ""), secondary))
		}
		return
	}
	if *eval != "" {
		evaluate(readAll(flag.Args(), *source), readAll([]string{*eval}, ""))
		return
	}
	var windows []pathclass.Labelled
	for _, name := range flag.Args() {
		f, err := os.Open(name)
		if err != nil {
			fail(err)
		}
		records, err := pathclass.ReadRecords(f)
		_ = f.Close()
		if err != nil {
			fail(fmt.Errorf("%s: %w", name, err))
		}
		for _, r := range records {
			if *source == "" || r.Source == *source {
				windows = append(windows, r.Labelled())
			}
		}
	}
	if len(windows) == 0 {
		fail(fmt.Errorf("no windows"))
	}
	tuned := pathclass.Tune(windows, pathclass.DefaultGrid(), pathclass.Constraint{MaxFalseSuspect: *maxFalse})
	report := func(name string, r pathclass.Rule, s pathclass.Score) {
		fmt.Printf("%-3s suspectLoss %.3f minLost %2d minPackets %4d: miss %.3f (%d/%d policed), false suspect %.4f (%d/%d clean), queue moved %d/%d, lossy marked %d/%d\n",
			name, r.SuspectLoss, r.MinLost, r.MinPackets, s.MissRate(), s.Missed, s.Policed, s.FalseSuspectRate(), s.FalseSuspect, s.Benign, s.QueueLoss, s.Queue, s.LossyLoss, s.Lossy)
	}
	report("R1", pathclass.R1, tuned.Baseline)
	report("TR1", tuned.Rule, tuned.Score)
	if tuned.Rule == pathclass.R1 {
		fmt.Println("TR1 does not beat R1 on these windows: R1 stays.")
	}
	cells := map[string][]pathclass.Labelled{}
	for _, w := range windows {
		cells[w.Cell] = append(cells[w.Cell], w)
	}
	names := make([]string, 0, len(cells))
	for name := range cells {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Println("first action (2 of 3 windows suspect, one for loss), per cell, concatenating runs:")
	for _, name := range names {
		fmt.Printf("  %-20s R1 %-6v TR1 %v\n", name, pathclass.Detection(pathclass.R1, cells[name]), pathclass.Detection(tuned.Rule, cells[name]))
	}
}

// readAll reads labelled windows from files, keeping only source's records when source is set.
func readAll(names []string, source string) []pathclass.Labelled {
	var windows []pathclass.Labelled
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			fail(err)
		}
		records, err := pathclass.ReadRecords(f)
		_ = f.Close()
		if err != nil {
			fail(fmt.Errorf("%s: %w", name, err))
		}
		for _, r := range records {
			if source == "" || r.Source == source {
				windows = append(windows, r.Labelled())
			}
		}
	}
	if len(windows) == 0 {
		fail(fmt.Errorf("no windows in %v", names))
	}
	return windows
}

// evaluate scores R1, the shipped TR1 and the baseline classifier trained on train, all on held-out windows.
func evaluate(train, heldOut []pathclass.Labelled) {
	model := pathclass.TrainLinear(train, 3, 3000)
	guarded := pathclass.Guarded{Rule: pathclass.R1, Model: model, BandLow: 0.01}
	line := func(name string, s pathclass.Score) {
		fmt.Printf("%-12s miss %.3f (%d/%d policed), false suspect %.4f (%d/%d clean), queue moved %d/%d, lossy marked %d/%d\n",
			name, s.MissRate(), s.Missed, s.Policed, s.FalseSuspectRate(), s.FalseSuspect, s.Benign, s.QueueLoss, s.Queue, s.LossyLoss, s.Lossy)
	}
	fmt.Printf("held out: %d windows; trained on %d\n", len(heldOut), len(train))
	line("R1", pathclass.Evaluate(pathclass.R1, heldOut))
	line("TR1", pathclass.Evaluate(pathclass.TR1, heldOut))
	line("R1+baseline", pathclass.EvaluateGuarded(guarded, heldOut))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "cuven-throttle-train:", err)
	os.Exit(1)
}
