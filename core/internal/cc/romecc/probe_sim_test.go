package romecc

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// TestSimProbeFalseReset counts the loss probe's verdicts that reset the floor on the 1 BDP path with only random
// loss, where every reset is false (the floor is the path's loss). Without cc-lt-ptest about one verdict in ten
// resets it at 3 % loss; with it, about one in a hundred (at most two in this test), and goodput is not lower. SIMULATED.
func TestSimProbeFalseReset(t *testing.T) {
	longSim(t)
	const (
		dur   = 30 * time.Second
		seeds = 6
	)
	type tally struct {
		checks, resets int
		late           float64
	}
	run := func(r simRow, loss float64) tally {
		var out tally
		path := simPath{rate: simRate, owd: simOWD, buffer: simBDP, loss: loss}
		for seed := range seeds {
			f := &simFlow{name: r.name, ctrl: r.make()}
			runSim(path, []*simFlow{f}, dur, uint64(seed)+101)
			c, n := f.ctrl.(*losstol.BBR1).ProbeStats()
			out.checks, out.resets = out.checks+c, out.resets+n
			out.late += f.goodput(10*time.Second, dur, simRate) / seeds
		}
		return out
	}
	for _, loss := range []float64{0.03, 0.10} {
		for _, pair := range [][2]simRow{
			{{name: "losstol", sender: LossTol}, {name: "losstol+ptest", sender: LossTol, exp: "cc-lt-ptest"}},
			{{name: "lt+confirm+probe64", sender: LossTol, exp: "cc-rttconfirm,cc-lt-probe=64"},
				{name: "lt+confirm+probe64+ptest", sender: LossTol, exp: "cc-rttconfirm,cc-lt-probe=64,cc-lt-ptest"}},
		} {
			old, fixed := run(pair[0], loss), run(pair[1], loss)
			for i, v := range []tally{old, fixed} {
				t.Logf("loss %2.0f%% %-26s verdicts %4d resets %3d (%4.1f %%)  goodput s10-30 %.4f",
					loss*100, pair[i].name, v.checks, v.resets, 100*float64(v.resets)/float64(max(v.checks, 1)), v.late)
			}
			if fixed.checks == 0 || float64(fixed.resets) > 0.02*float64(fixed.checks) {
				t.Errorf("loss %.0f%%: %s reset the floor %d times in %d verdicts", loss*100, pair[1].name, fixed.resets, fixed.checks)
			}
			if fixed.late < old.late-0.002 {
				t.Errorf("loss %.0f%%: %s goodput %.4f, below %s's %.4f", loss*100, pair[1].name, fixed.late, pair[0].name, old.late)
			}
		}
	}
}
