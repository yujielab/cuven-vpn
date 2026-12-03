package sim

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fec"
)

// adaptive returns the recommended tunnel setting for a path of the given RTT: the adaptive schedule over a window
// of 32, a flush of two repairs after RTT/8 (inside RACK's reordering window of min RTT/4; one repair is too
// fragile: when it is lost the recovery misses the window), NACKs after 10 ms and an ARQ
// deadline of 2·RTT + 50 ms (one retransmission round, under the inner RTO).
func adaptive(p Params) Params {
	p.FEC = fec.Config{Window: 32, Step: 32, Repairs: 2}
	p.Adaptive, p.Levels = true, DefaultLevels
	p.FlushAfter, p.FlushRepairs = p.RTT/8, 2
	p.NackDelay, p.Deadline = 10*time.Millisecond, 2*p.RTT+50*time.Millisecond
	return p
}

type cellResult struct {
	good, goodCI, residual, overhead float64
}

func runCell(loss func() LossModel, rtt time.Duration, cc string, n int, setup func(Params) Params) cellResult {
	var good, res, ov []float64
	for seed := range uint64(n) {
		p := base(loss, rtt, cc, seed+1)
		if setup != nil {
			p = setup(p)
		}
		r := Run(p)
		good = append(good, r.GoodputBps/1e6)
		res = append(res, r.ResidualRate())
		ov = append(ov, r.Overhead())
	}
	mg, hg := stats(good)
	mr, _ := stats(res)
	mo, _ := stats(ov)
	return cellResult{mg, hg, mr, mo}
}

// The pass lines the simulation can check: residual ≤ 0.01 % at 3 %, and on a clean path (almost) no extra bytes.
func TestAdaptivePassLines(t *testing.T) {
	clean := runCell(uniform(0), 80*time.Millisecond, "cubic", 3, adaptive)
	lossy := runCell(uniform(0.03), 80*time.Millisecond, "cubic", 5, adaptive)
	t.Logf("clean: %+v; 3 %%: %+v", clean, lossy)
	if clean.overhead > 0.001 {
		t.Errorf("clean path overhead %.3f %%", 100*clean.overhead)
	}
	if lossy.residual > 0.0001 {
		t.Errorf("residual %.4f %% at 3 %%", 100*lossy.residual)
	}
}

// TestSweepAdaptive prints the cell table of the recommended setting against no repair (SIM_SWEEP=adaptive).
func TestSweepAdaptive(t *testing.T) {
	if os.Getenv("SIM_SWEEP") != "adaptive" {
		t.Skip("SIM_SWEEP=adaptive")
	}
	losses := []struct {
		name string
		f    func() LossModel
	}{{"0 %", uniform(0)}, {"1 %", uniform(0.01)}, {"3 %", uniform(0.03)}, {"10 %", uniform(0.10)}, {"GE 3 %", GE(0.03)}}
	fmt.Println("| loss | RTT | inner | no repair Mbit/s | adaptive Mbit/s (95 % CI) | residual % | overhead % |")
	fmt.Println("|---|---|---|---|---|---|---|")
	for _, l := range losses {
		for _, rtt := range []time.Duration{80 * time.Millisecond, 200 * time.Millisecond} {
			for _, cc := range []string{"reno", "cubic"} {
				none := runCell(l.f, rtt, cc, 10, nil)
				a := runCell(l.f, rtt, cc, 10, adaptive)
				fmt.Printf("| %s | %v | %s | %.2f | %.2f ± %.2f | %.4f | %.1f |\n", l.name, rtt, cc, none.good, a.good, a.goodCI, 100*a.residual, 100*a.overhead)
			}
		}
	}
}
