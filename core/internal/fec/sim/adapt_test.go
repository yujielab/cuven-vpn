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
// deadline of 2·RTT + 50 ms (the retransmission buffer's bound; one NACK per gap; at long RTTs the copy often
// arrives after the inner RTO, so it lowers the tunnel's residual rather than beating the inner sender).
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

// arqOnly is the adaptive setting's bounded retransmission alone (the same NACK delay and deadline, no repairs): the
// baseline that shows what the code itself adds.
func arqOnly(p Params) Params {
	p.NackDelay, p.Deadline = 10*time.Millisecond, 2*p.RTT+50*time.Millisecond
	return p
}

// TestSweepAdaptive prints the cell table of the recommended setting against no repair and against ARQ alone
// (SIM_SWEEP=adaptive).
func TestSweepAdaptive(t *testing.T) {
	if os.Getenv("SIM_SWEEP") != "adaptive" {
		t.Skip("SIM_SWEEP=adaptive")
	}
	losses := []struct {
		name string
		f    func() LossModel
	}{{"0 %", uniform(0)}, {"1 %", uniform(0.01)}, {"3 %", uniform(0.03)}, {"10 %", uniform(0.10)}, {"GE 3 %", GE(0.03)}}
	fmt.Println("| loss | RTT | inner | no repair Mbit/s | ARQ only Mbit/s | adaptive Mbit/s (95 % CI) | residual % | overhead % |")
	fmt.Println("|---|---|---|---|---|---|---|---|")
	for _, l := range losses {
		for _, rtt := range []time.Duration{80 * time.Millisecond, 200 * time.Millisecond} {
			for _, cc := range []string{"reno", "cubic"} {
				none := runCell(l.f, rtt, cc, 10, nil)
				arq := runCell(l.f, rtt, cc, 10, arqOnly)
				a := runCell(l.f, rtt, cc, 10, adaptive)
				fmt.Printf("| %s | %v | %s | %.2f | %.2f | %.2f ± %.2f | %.4f | %.1f |\n", l.name, rtt, cc, none.good, arq.good, a.good, a.goodCI, 100*a.residual, 100*a.overhead)
			}
		}
	}
	reorder := func(p Params) Params { p = adaptive(p); p.Reorder = 0.01; return p }
	for _, rtt := range []time.Duration{80 * time.Millisecond, 200 * time.Millisecond} {
		a := runCell(uniform(0), rtt, "cubic", 10, reorder)
		fmt.Printf("| 0 %%, 1 %% adjacent swaps | %v | cubic | | | %.2f ± %.2f | %.4f | %.1f |\n", rtt, a.good, a.goodCI, 100*a.residual, 100*a.overhead)
	}
}

// adapt: up at once only on evidence (the Wilson lower bound over the last 2048 judged seqs past the ceiling below
// the target), down only after the dwell and on evidence too (the upper bound of the loss since the level was
// entered under 70 % of the lower level's ceiling; the first review's case: 7 % then 1.4 %, 0.9 %, 0.05 %).
func TestAdaptSteps(t *testing.T) {
	enc, _ := fec.NewEncoder(fec.Config{Window: 32, Step: 32, Repairs: 2})
	s := &sim{p: Params{Levels: ConstrainedLevels}, enc: enc} // the table is written for the 0.3 % off band
	s.setLevel(0)
	var lost, judged int
	for i, tc := range []struct {
		after time.Duration // since the previous report
		lost  int           // of 2048 more judged seqs
		level int
	}{
		{time.Second, 8, 0},      // 0.39 %, one loss past level 0's old up-threshold: no evidence, stays off
		{time.Second, 20, 1},     // 1 %: lower bound past 0.3 %
		{time.Second, 144, 3},    // 7 %: lower bound past 4 %: straight to level 3
		{time.Second, 28, 3},     // 1.4 %: no step down inside the dwell
		{2 * time.Second, 28, 2}, // after it: 1.4 % since level 3 was entered is over 70 % of 1.5 %: level 2
		{time.Second, 18, 2},     // 0.9 %: dwell again
		{2 * time.Second, 18, 2}, // 0.9 % since, but over 4096 seqs the upper bound (1.34 %) is not under 1.05 %
		{3 * time.Second, 6, 1},  // 42 of 6144 since: upper bound 1.01 %, under 70 % of 1.5 %
		{time.Second, 1, 1},      // 0.05 %: inside the dwell
		{time.Second, 1, 1},
		{time.Second, 1, 0}, // 3 of 6144 since: upper bound 0.19 %, under 70 % of 0.3 %: off
		{0, 0, 0},           // an old or repeated report is ignored
	} {
		s.now += tc.after
		if tc.after > 0 {
			lost, judged = lost+tc.lost, judged+2048
		}
		s.adapt(lost, judged)
		if s.level != tc.level {
			t.Fatalf("step %d (%d of 2048): level %d, want %d", i, tc.lost, s.level, tc.level)
		}
	}
	s.adapt(lost-50, judged-100)
	if s.level != 0 || len(s.reports) == 0 || s.reports[len(s.reports)-1].judged != judged {
		t.Fatal("an older report was taken")
	}
	if hi := wilsonUpper(42, 6144); hi < 0.0100 || hi > 0.0102 {
		t.Fatalf("wilsonUpper(42, 6144) = %v", hi)
	}
	if lo := wilsonLower(0, 100); lo != 0 {
		t.Fatalf("wilsonLower(0, 100) = %v", lo)
	}
	if lo := wilsonLower(20, 2048); lo < 0.005 || lo > 0.006 {
		t.Fatalf("wilsonLower(20, 2048) = %v", lo)
	}
}

// The controller holds still under steady loss: R3's probe (20 Mbit/s, 80 ms, CUBIC, 60 s, 3 seeds) gave 58–80
// switches a minute at 0.2–0.4 % with the per-seq EWMA. Now: at most a few, and no repair bytes at 0.2 %.
func TestAdaptStable(t *testing.T) {
	for _, tc := range []struct {
		levels []Level
		loss   float64
	}{
		// Around the default off band (0.1 %), which R3 looks at.
		{DefaultLevels, 0.0005}, {DefaultLevels, 0.001}, {DefaultLevels, 0.0015}, {DefaultLevels, 0.002},
		{DefaultLevels, 0.0035}, {DefaultLevels, 0.015}, {DefaultLevels, 0.04},
		// Low Data Mode keeps 0.3 %: no repair bytes at 0.2 %.
		{ConstrainedLevels, 0.002}, {ConstrainedLevels, 0.0035},
	} {
		for seed := range uint64(3) {
			p := adaptive(base(uniform(tc.loss), 80*time.Millisecond, "cubic", seed+1))
			p.Levels = tc.levels
			p.Duration = time.Minute
			r := Run(p)
			constrained := tc.levels[0].MaxLoss == ConstrainedLevels[0].MaxLoss
			if r.Switches > 4 || constrained && tc.loss == 0.002 && r.RepairBytes > 0 {
				t.Errorf("%.2f %% (off below %.1f %%) seed %d: %d switches, %d repair bytes, levels %v",
					100*tc.loss, 100*tc.levels[0].MaxLoss, seed, r.Switches, r.RepairBytes, r.LevelTime)
			}
		}
	}
	// No repair bytes at 0.02 % under the default either.
	p := adaptive(base(uniform(0.0002), 80*time.Millisecond, "cubic", 1))
	p.Duration = time.Minute
	if r := Run(p); r.RepairBytes > 0 {
		t.Errorf("0.02 %%: %d repair bytes", r.RepairBytes)
	}
}

// Reordering is not loss: 1 % adjacent swaps on a lossless path keep the repairs off and send no retransmissions.
func TestAdaptReorder(t *testing.T) {
	p := adaptive(base(uniform(0), 80*time.Millisecond, "cubic", 1))
	p.Reorder = 0.01
	r := Run(p)
	if r.Switches != 0 || r.RepairBytes != 0 || r.ARQBytes != 0 || r.Late < r.InnerSent/200 {
		t.Fatalf("%d switches, %d repair bytes, %d ARQ bytes, %d of %d sources late", r.Switches, r.RepairBytes, r.ARQBytes, r.Late, r.InnerSent)
	}
}

// One seed, one result: the simulation is reproducible.
func TestDeterministic(t *testing.T) {
	p := adaptive(base(GE(0.03), 200*time.Millisecond, "cubic", 3))
	a, b := Run(p), Run(p)
	if a.GoodputBps != b.GoodputBps || a.Residual != b.Residual || a.RepairBytes != b.RepairBytes {
		t.Fatalf("%+v\n%+v", a, b)
	}
}

// Under loss the overhead tracks it: ceilings at 1 % and 3 % (80 ms), and the controller sits at the level made for
// the loss most of the time.
func TestAdaptiveOverhead(t *testing.T) {
	for _, tc := range []struct {
		loss, ceiling float64
		level         int
	}{{0.01, 0.15, 1}, {0.03, 0.22, 2}} {
		p := adaptive(base(uniform(tc.loss), 80*time.Millisecond, "cubic", 1))
		r := Run(p)
		var total time.Duration
		for _, d := range r.LevelTime {
			total += d
		}
		if r.Overhead() > tc.ceiling || r.LevelTime[tc.level] < total*7/10 {
			t.Errorf("%.0f %%: overhead %.1f %% (ceiling %.0f %%), level times %v", 100*tc.loss, 100*r.Overhead(), 100*tc.ceiling, r.LevelTime)
		}
	}
}

// R3's case: a long lossy spell must not hold the level after it ends. 3 % for 4 minutes, then a clean path: the
// step-down window slides (the most recent 16,384 judged seqs), so repairs are off again within about that many
// seqs and the dwell (at about 1,700 seqs a second, some 13 s), not for minutes.
func TestAdaptAfterLossySpell(t *testing.T) {
	p := adaptive(base(uniform(0.03), 80*time.Millisecond, "cubic", 1))
	p.Duration, p.LossEnd = 6*time.Minute, 4*time.Minute
	r := Run(p)
	t.Logf("levels %v, %d switches, overhead %.1f %%", r.LevelTime, r.Switches, 100*r.Overhead())
	if r.LevelTime[0] < 2*time.Minute-25*time.Second {
		t.Fatalf("off for only %v of the clean 2 minutes", r.LevelTime[0])
	}
}
