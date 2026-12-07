package sim

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// TestProbeSwitches prints R3's stability probe (SIM_SWEEP=switches): 20 Mbit/s, 80 ms, CUBIC, 60 s, 3 seeds per
// uniform loss: level changes per minute, overhead and time per level.
func TestProbeSwitches(t *testing.T) {
	if os.Getenv("SIM_SWEEP") != "switches" {
		t.Skip("SIM_SWEEP=switches")
	}
	fmt.Println("| loss % | switches/min (3 seeds) | overhead % | Mbit/s | time at levels 0–4 (s, seed 1) |")
	fmt.Println("|---|---|---|---|---|")
	for _, loss := range []float64{0.0002, 0.0005, 0.001, 0.0015, 0.002, 0.003, 0.0035, 0.004, 0.01, 0.012, 0.015, 0.018, 0.03, 0.035, 0.04, 0.045, 0.08} {
		sw, ov, good := "", 0.0, 0.0
		var lt []time.Duration
		for seed := range uint64(3) {
			p := adaptive(base(uniform(loss), 80*time.Millisecond, "cubic", seed+1))
			p.Duration = time.Minute
			r := Run(p)
			sw += fmt.Sprintf("%d ", r.Switches)
			ov += r.Overhead() / 3
			good += r.GoodputBps / 3e6
			if seed == 0 {
				lt = r.LevelTime
			}
		}
		secs := ""
		for _, d := range lt {
			secs += fmt.Sprintf("%.0f ", d.Seconds())
		}
		fmt.Printf("| %.2f | %s| %.1f | %.2f | %s|\n", 100*loss, sw, 100*ov, good, secs)
	}
}
