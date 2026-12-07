//go:build sim

package sim

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

// TestCellsR1 runs every built-in cell and prints how today's rule R1 reads its windows: the baseline TR1 must beat.
func TestCellsR1(t *testing.T) {
	var all []pathclass.Labelled
	for _, cell := range Cells() {
		windows := Run(t, cell, 1)
		suspect, loss := 0, 0
		for _, w := range windows {
			v := pathclass.R1.Assess(w.Window)
			if v.Suspect {
				suspect++
			}
			if v.Loss {
				loss++
			}
		}
		w := windows[len(windows)/2].Window
		t.Logf("%-20s %2d windows, R1 suspect %2d, loss %2d; mid window: sent %d lost %d recv %d missing %d srtt %v min %v %.2f Mbit/s",
			cell.Name, len(windows), suspect, loss, w.Sent, w.Lost, w.Received, w.Missing, w.SRTT, w.MinRTT, float64(w.Bytes*8)/w.Elapsed.Seconds()/1e6)
		all = append(all, windows...)
	}
	s := pathclass.Evaluate(pathclass.R1, all)
	t.Logf("R1: miss %.2f (%d/%d policed), false suspect %.3f (%d/%d), queue windows moved for loss %d/%d",
		s.MissRate(), s.Missed, s.Policed, s.FalseSuspectRate(), s.FalseSuspect, s.Benign, s.QueueLoss, s.Queue)
}

// TestPathSim writes the Sim's labelled windows of every cell over CUVEN_SIM_SEEDS seeds (default 3) to the file
// CUVEN_SIM_OUT as pathclass records, for cmd/cuven-throttle-train; CUVEN_SIM_STACK=1 runs them on the real stack
// (RunStack); CUVEN_SIM_LIBRARY=train or held runs the training or held-out half of Library instead of Cells. (Go runs synctest bubbles only under testing,
// so the path simulator is this test rather than a command.)
func TestPathSim(t *testing.T) {
	out := os.Getenv("CUVEN_SIM_OUT")
	if out == "" {
		t.Skip("set CUVEN_SIM_OUT to a file for the windows")
	}
	seeds := 3
	if s, err := strconv.Atoi(os.Getenv("CUVEN_SIM_SEEDS")); err == nil && s > 0 {
		seeds = s
	}
	// CUVEN_SIM_SEED_BASE starts the seeds there (default 0), so runs over disjoint seed ranges can go in parallel.
	base := 0
	if b, err := strconv.Atoi(os.Getenv("CUVEN_SIM_SEED_BASE")); err == nil && b > 0 {
		base = b
	}
	file, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	cells := Cells()
	switch os.Getenv("CUVEN_SIM_LIBRARY") {
	case "train":
		cells = Library(false)
	case "held":
		cells = Library(true)
	}
	for _, cell := range cells {
		for seed := range seeds {
			run, source := Run, "sim"
			if os.Getenv("CUVEN_SIM_STACK") == "1" {
				run, source = RunStack, "sim-stack"
			}
			for _, l := range run(t, cell, uint64(base+seed)+1) {
				l.Run = uint64(base+seed) + 1
				if err := encoder.Encode(pathclass.RecordOf(source, l)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
