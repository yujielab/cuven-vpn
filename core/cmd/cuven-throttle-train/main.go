// Command cuven-throttle-train tunes TR1, the re-tuned throttle window rule (DESIGN12 U3, N3), on labelled windows
// from the path lab: the Cuven Sim (go test -tags sim -run TestPathSim ./internal/sim with CUVEN_SIM_OUT) and the
// real-time calibration probe (CUVEN_PERF=1 go test -run TestPerfThrottleWindows ./wg with CUVEN_PERF_WINDOWS).
//
//	cuven-throttle-train [-max-false 0.005] [-source sim|realtime] windows.jsonl...
//
// It prints R1's and the tuned rule's scores, the detection time per cell and, with -rule, the tuned rule as the
// throttle module's params.json and rule.json fields. TR1 ships only if it beats R1 (DESIGN12 rule R); otherwise the
// command says so and prints R1.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

func main() {
	maxFalse := flag.Float64("max-false", 0.005, "the largest false-suspect rate on clean windows TR1 may have")
	source := flag.String("source", "", "use only records from this source (sim or realtime)")
	flag.Parse()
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

func fail(err error) {
	fmt.Fprintln(os.Stderr, "cuven-throttle-train:", err)
	os.Exit(1)
}
