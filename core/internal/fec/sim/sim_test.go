package sim

import (
	"fmt"
	"math"
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fec"
)

func base(loss func() LossModel, rtt time.Duration, cc string, seed uint64) Params {
	return Params{RateBps: 20e6, RTT: rtt, QueueBytes: int(20e6 / 8 * rtt.Seconds()), NewLoss: loss, CC: cc,
		Duration: 30 * time.Second, Seed: seed}
}

func uniform(p float64) func() LossModel { return func() LossModel { return Uniform(p) } }

// mean and 95 % interval half-width over runs.
func stats(xs []float64) (float64, float64) {
	m := 0.0
	for _, x := range xs {
		m += x
	}
	m /= float64(len(xs))
	v := 0.0
	for _, x := range xs {
		v += (x - m) * (x - m)
	}
	if len(xs) > 1 {
		v /= float64(len(xs) - 1)
	}
	return m, 2.262 * math.Sqrt(v/float64(len(xs))) // t(0.975, 9)
}

// The model reproduces the measured collapse: at 3 % loss, 80 ms and 20 Mbit/s, a bare datagram tunnel carrying
// inner CUBIC gets under 1.5 Mbit/s (tlab's bridge: 0.59–0.69); a clean path fills most of the link.
func TestBaselineMatchesBridge(t *testing.T) {
	lossy := Run(base(uniform(0.03), 80*time.Millisecond, "cubic", 1))
	clean := Run(base(uniform(0), 80*time.Millisecond, "cubic", 1))
	t.Logf("3 %%: %.2f Mbit/s; clean: %.2f Mbit/s", lossy.GoodputBps/1e6, clean.GoodputBps/1e6)
	if lossy.GoodputBps > 1.5e6 || clean.GoodputBps < 15e6 {
		t.Fatalf("lossy %.2f, clean %.2f Mbit/s", lossy.GoodputBps/1e6, clean.GoodputBps/1e6)
	}
}

// With the chosen shape and ARQ, residual inner loss at 3 % is at most 0.01 % and goodput recovers.
func TestChosenShapeAt3Percent(t *testing.T) {
	var res []float64
	var good []float64
	for seed := range uint64(10) {
		p := base(uniform(0.03), 80*time.Millisecond, "cubic", seed+1)
		p.FEC, p.NackDelay, p.Deadline, p.FlushAfter = Chosen.FEC, Chosen.NackDelay, Chosen.Deadline, Chosen.FlushAfter
		r := Run(p)
		res = append(res, r.ResidualRate())
		good = append(good, r.GoodputBps/1e6)
	}
	mr, _ := stats(res)
	mg, hg := stats(good)
	t.Logf("residual %.4f %%, goodput %.2f ± %.2f Mbit/s", 100*mr, mg, hg)
	if mr > 0.0001 {
		t.Errorf("residual %.4f %% over 0.01 %%", 100*mr)
	}
}

// Chosen is the recommended shape for wire (see TestSweep's table).
var Chosen = struct {
	FEC                 fec.Config
	NackDelay, Deadline time.Duration
	FlushAfter          time.Duration
}{fec.Config{Window: 32, Step: 16, Repairs: 2}, 10 * time.Millisecond, 150 * time.Millisecond, 5 * time.Millisecond}

// TestSweep prints the table behind the choice (SIM_SWEEP=1; takes minutes).
func TestSweep(t *testing.T) {
	if os.Getenv("SIM_SWEEP") == "" {
		t.Skip("SIM_SWEEP=1")
	}
	shapes := []struct {
		name string
		fec  fec.Config
	}{
		{"none", fec.Config{}},
		{"W32 S16 R2 (12.5 %)", fec.Config{Window: 32, Step: 16, Repairs: 2}},
		{"W32 S16 R1 (6.25 %)", fec.Config{Window: 32, Step: 16, Repairs: 1}},
		{"W32 S8 R1 (12.5 %)", fec.Config{Window: 32, Step: 8, Repairs: 1}},
		{"W32 S8 R2 (25 %)", fec.Config{Window: 32, Step: 8, Repairs: 2}},
		{"W16 S8 R2 (25 %)", fec.Config{Window: 16, Step: 8, Repairs: 2}},
	}
	arqs := []time.Duration{0, 150 * time.Millisecond}
	losses := []struct {
		name string
		f    func() LossModel
	}{{"1 %", uniform(0.01)}, {"3 %", uniform(0.03)}, {"10 %", uniform(0.10)}, {"GE 3 %", GE(0.03)}}
	fmt.Println("| loss | RTT | cc | shape | ARQ | goodput Mbit/s (95 % CI) | residual % | overhead % |")
	fmt.Println("|---|---|---|---|---|---|---|---|")
	for _, l := range losses {
		for _, rtt := range []time.Duration{80 * time.Millisecond, 200 * time.Millisecond} {
			for _, cc := range []string{"reno", "cubic"} {
				for _, sh := range shapes {
					for _, d := range arqs {
						if sh.fec.Window == 0 && d == 0 && cc == "reno" && false {
							continue
						}
						var good, res, ov []float64
						for seed := range uint64(10) {
							p := base(l.f, rtt, cc, seed+1)
							p.FEC, p.NackDelay, p.Deadline, p.FlushAfter = sh.fec, 10*time.Millisecond, d, 5*time.Millisecond
							r := Run(p)
							good = append(good, r.GoodputBps/1e6)
							res = append(res, r.ResidualRate())
							ov = append(ov, r.Overhead())
						}
						mg, hg := stats(good)
						mr, _ := stats(res)
						mo, _ := stats(ov)
						fmt.Printf("| %s | %v | %s | %s | %v | %.2f ± %.2f | %.4f | %.1f |\n", l.name, rtt, cc, sh.name, d, mg, hg, 100*mr, 100*mo)
					}
				}
			}
		}
	}
}

// The inner packet must be protected: the simulation is void otherwise.
func TestInnerPacketProtected(t *testing.T) {
	if InnerPacket-4 > fec.MaxProtected {
		t.Fatalf("InnerPacket %d is over fec.MaxProtected %d", InnerPacket, fec.MaxProtected)
	}
}

// TestSweepFlush prints the table that picks the repair time bound (SIM_SWEEP=flush): the bound trades repair
// overhead at full rate against recovery inside RACK's reordering window at low rates.
func TestSweepFlush(t *testing.T) {
	if os.Getenv("SIM_SWEEP") != "flush" {
		t.Skip("SIM_SWEEP=flush")
	}
	shapes := []fec.Config{{Window: 32, Step: 16, Repairs: 2}, {Window: 32, Step: 32, Repairs: 2}, {Window: 32, Step: 16, Repairs: 1}}
	losses := []struct {
		name string
		f    func() LossModel
	}{{"0 %", uniform(0)}, {"1 %", uniform(0.01)}, {"3 %", uniform(0.03)}, {"10 %", uniform(0.10)}, {"GE 3 %", GE(0.03)}}
	fmt.Println("| loss | RTT | cc | shape | flush | goodput Mbit/s (95 % CI) | residual % | overhead % |")
	fmt.Println("|---|---|---|---|---|---|---|---|")
	for _, l := range losses {
		for _, rtt := range []time.Duration{80 * time.Millisecond, 200 * time.Millisecond} {
			for _, cc := range []string{"reno", "cubic"} {
				for _, sh := range shapes {
					for _, flush := range []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond} {
						var good, res, ov []float64
						for seed := range uint64(10) {
							p := base(l.f, rtt, cc, seed+1)
							p.FEC, p.NackDelay, p.Deadline, p.FlushAfter = sh, 10*time.Millisecond, 150*time.Millisecond, flush
							r := Run(p)
							good = append(good, r.GoodputBps/1e6)
							res = append(res, r.ResidualRate())
							ov = append(ov, r.Overhead())
						}
						mg, hg := stats(good)
						mr, _ := stats(res)
						mo, _ := stats(ov)
						fmt.Printf("| %s | %v | %s | W%d S%d R%d | %v | %.2f ± %.2f | %.4f | %.1f |\n", l.name, rtt, cc,
							sh.Window, sh.Step, sh.Repairs, flush, mg, hg, 100*mr, 100*mo)
					}
				}
			}
		}
	}
}
