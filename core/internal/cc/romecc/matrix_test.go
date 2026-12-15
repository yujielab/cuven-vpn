package romecc

import (
	"fmt"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The field lab's link: 20 Mbit/s and 80 ms.
const (
	simRate = 2.5e6
	simOWD  = 40 * time.Millisecond
	simBDP  = 200_000
)

// simRow is a sender as the lab would configure it: -rome-quic-cc and -rome-exp (with builtin=off).
type simRow struct {
	name, sender, exp string
	brutal            float64 // Hysteria 2's Brutal at this rate instead
}

func (r simRow) make() congestion.Controller {
	if r.brutal > 0 {
		return newSimBrutal(r.brutal)
	}
	exp.Set("builtin=off," + r.exp) // a row names every switch it has; the built-in ones are not added to it
	defer exp.Set("")
	return New(r.sender)
}

var simRows = []simRow{
	{name: "bbr1", sender: BBR1},
	{name: "bbrq", sender: BBRQ},
	{name: "bbrq+confirm", sender: BBRQ, exp: "cc-rttconfirm"},
	{name: "bbrq+confirm+drain", sender: BBRQ, exp: "cc-rttconfirm,cc-drain"},
	{name: "losstol plain", sender: LossTol, exp: "cc-lt-plain"},
	{name: "losstol", sender: LossTol},
	{name: "losstol+ptest", sender: LossTol, exp: "cc-lt-ptest"},
	{name: "losstol+confirm", sender: LossTol, exp: "cc-rttconfirm"},
	{name: "lt+confirm+probe64", sender: LossTol, exp: "cc-rttconfirm,cc-lt-probe=64"},
	{name: "lt+confirm+drain", sender: LossTol, exp: "cc-rttconfirm,cc-drain"},
	{name: "lt+conf+drain+bias1", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-bias=1"},
	{name: "lt+conf+drain+p64+pt", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-probe=64,cc-lt-ptest"},
	{name: "lt all (bias1,p64)", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-bias=1,cc-lt-probe=64"},
}

// simCell is one row's outcome on one path, averaged over seeds.
type simCell struct {
	early, late float64 // goodput as a share of ref: seconds 2 to 10 (the lab's window) and 10 to the end
	queue, q95  float64 // the FIFO's delay over seconds 2 to the end: median and 95th percentile, ms
	wire        float64 // bytes sent per byte delivered
	floor       float64 // losstol's floor at the end
}

func (c simCell) String() string {
	return fmt.Sprintf("goodput %.4f / %.4f  queue %4.1f ms (p95 %4.1f)  wire %.3f  floor %.3f",
		c.early, c.late, c.queue, c.q95, c.wire, c.floor)
}

// rpm is the simulated counterpart of the lab's RPM: 60000 over the base RTT plus the FIFO's median delay.
func (c simCell) rpm(base time.Duration) float64 {
	return 60000 / (float64(base)/float64(time.Millisecond) + c.queue)
}

func floorOf(c congestion.Controller) float64 {
	if a, ok := c.(losstol.AmbientLossSetter); ok {
		return a.AmbientLoss()
	}
	return 0
}

func simCellOf(r simRow, path simPath, ref float64, dur time.Duration, seeds int) simCell {
	var c simCell
	n := float64(seeds)
	for seed := range seeds {
		f := &simFlow{name: r.name, ctrl: r.make()}
		s := runSim(path, []*simFlow{f}, dur, uint64(seed)+1)
		q, q95 := s.queueDelay(2*time.Second, dur)
		c.early += f.goodput(2*time.Second, 10*time.Second, ref) / n
		c.late += f.goodput(10*time.Second, dur, ref) / n
		c.queue, c.q95 = c.queue+q/n, c.q95+q95/n
		c.wire += float64(f.sentBytes) / float64(sum(f.delivered)) / n
		c.floor += floorOf(f.ctrl) / n
	}
	return c
}

// TestSimMatrix is the simulated counterpart of the lab's bulk rows: one bulk flow on the 20 Mbit/s, 80 ms link
// with 0, 3 and 10 % random loss, over a 1 BDP FIFO and over the 1 s FIFO of the bloated path. It logs the table
// (go test -v) and holds what the senders are chosen for. The numbers are SIMULATED (see sim_test.go for what the
// model leaves out): they rank senders, the lab measures them.
func TestSimMatrix(t *testing.T) {
	longSim(t)
	rows := append(append([]simRow(nil), simRows...), simRow{name: "brutal", brutal: simRate})
	const dur = 30 * time.Second
	got := map[string]simCell{}
	for _, fifo := range []struct {
		name   string
		buffer int
		seeds  int
	}{{"1 BDP", simBDP, 2}, {"1 s", simRate, 1}} {
		for _, loss := range []float64{0, 0.03, 0.10} {
			for _, r := range rows {
				c := simCellOf(r, simPath{rate: simRate, owd: simOWD, buffer: fifo.buffer, loss: loss}, simRate, dur, fifo.seeds)
				got[fmt.Sprintf("%s/%.0f/%s", fifo.name, loss*100, r.name)] = c
				t.Logf("FIFO %-5s loss %2.0f%% %-20s %v  RPM %.0f", fifo.name, loss*100, r.name, c, c.rpm(2*simOWD))
			}
		}
	}
	cell := func(fifo string, loss int, row string) simCell { return got[fmt.Sprintf("%s/%d/%s", fifo, loss, row)] }
	for _, fifo := range []string{"1 BDP", "1 s"} {
		// A clean path: losstol is bbrq (no floor), and confirming the minimum RTT removes PROBE_RTT's dips.
		if a, b := cell(fifo, 0, "losstol"), cell(fifo, 0, "bbrq"); a.early != b.early || a.late != b.late || a.floor != 0 {
			t.Errorf("%s clean: losstol %v differs from bbrq %v", fifo, a, b)
		}
		if a, b := cell(fifo, 0, "bbrq+confirm"), cell(fifo, 0, "bbrq"); a.late < 0.999 || b.late > 0.997 || cell(fifo, 0, "bbr1").late > b.late {
			t.Errorf("%s clean: bbrq+confirm %.4f, bbrq %.4f, bbr1 %.4f: want confirm at the line's rate and PROBE_RTT's cost in the others",
				fifo, a.late, b.late, cell(fifo, 0, "bbr1").late)
		}
		for _, loss := range []int{3, 10} {
			p := float64(loss) / 100
			// BBRv1 delivers what the loss leaves of the line; losstol pays it back and keeps the queue short.
			if b := cell(fifo, loss, "bbrq"); b.early > 1-p+0.02 {
				t.Errorf("%s %d %%: bbrq %.4f, more than the loss leaves: the model is off", fifo, loss, b.early)
			}
			for _, r := range simRows {
				if r.sender != LossTol || r.exp == "cc-lt-plain" {
					continue
				}
				// Four fifths of the loss paid back in the lab's window; later PROBE_RTT's cost comes off too.
				c := cell(fifo, loss, r.name)
				if c.early < 1-0.2*p || c.late < 1-0.3*p-0.008 {
					t.Errorf("%s %d %%: %s goodput %.4f / %.4f, want at least four fifths of the loss paid back", fifo, loss, r.name, c.early, c.late)
				}
				if c.queue > 10 || c.floor > 1.4*p { // the floor at the end of the run: a loss probe may just have reset it
					t.Errorf("%s %d %%: %s queue %.1f ms, floor %.3f", fifo, loss, r.name, c.queue, c.floor)
				}
			}
			// The switches' reason: close to Brutal's goodput, and at 10 % loss with less of a queue than Brutal's.
			brutal := cell(fifo, loss, "brutal")
			if c := cell(fifo, loss, "lt+confirm+probe64"); c.early < brutal.early-0.006 || (loss == 10 && c.queue > brutal.queue) {
				t.Errorf("%s %d %%: losstol with cc-rttconfirm and cc-lt-probe=64 %v against Brutal %v", fifo, loss, c, brutal)
			}
			if c := cell(fifo, loss, "lt all (bias1,p64)"); c.early < brutal.early-0.01 || (loss == 10 && c.queue > brutal.queue) {
				t.Errorf("%s %d %%: losstol with every switch %v against Brutal %v", fifo, loss, c, brutal)
			}
		}
	}
}

// TestSimShallowBuffer: over a FIFO of a tenth of the BDP every PROBE_BW probe overflows. Rome's losstol must not
// learn that loss as the path's (Cuven Solomon's, which learns from every queue-free round, does), and on a short
// path the senders must hold their goodput.
func TestSimShallowBuffer(t *testing.T) {
	longSim(t)
	rows := append(append([]simRow(nil), simRows...), simRow{name: "brutal", brutal: simRate})
	const dur = 30 * time.Second
	shallow := simPath{rate: simRate, owd: simOWD, buffer: simBDP / 10}
	got := map[string]simCell{}
	for _, r := range rows {
		c := simCellOf(r, shallow, simRate, dur, 1)
		got[r.name] = c
		t.Logf("shallow (20 kB) clean  %-20s %v", r.name, c)
	}
	for _, row := range []string{"losstol", "lt+confirm+drain", "lt all (bias1,p64)"} {
		if c := got[row]; c.floor != 0 || c.wire > got["bbrq"].wire+0.002 {
			t.Errorf("shallow buffer, clean: %s learned its own overshoot: %v (bbrq %v)", row, c, got["bbrq"])
		}
	}
	if c := got["losstol plain"]; c.floor == 0 {
		t.Logf("losstol plain no longer learns its own overshoot here (floor %.3f): the phase rule's reason is gone", c.floor)
	}
	shallow.loss = 0.03
	for _, r := range rows {
		c := simCellOf(r, shallow, simRate, dur, 1)
		t.Logf("shallow (20 kB) 3 %%    %-20s %v", r.name, c)
		if r.sender == LossTol && r.exp != "cc-lt-plain" && (c.floor > 0.045 || c.early < 0.975) {
			t.Errorf("shallow buffer, 3 %% loss: %s %v", r.name, c)
		}
	}
	short := simPath{rate: simRate, owd: 5 * time.Millisecond, buffer: simRate / 100, loss: 0.03}
	for _, r := range rows {
		c := simCellOf(r, short, simRate, dur, 1)
		t.Logf("10 ms path, 3 %%        %-20s %v", r.name, c)
		if r.sender == LossTol && c.early < 0.985 {
			t.Errorf("10 ms path, 3 %% loss: %s %v", r.name, c)
		}
	}
}

// TestSimPolicer: a 10 Mbit/s token bucket of 30 kB on a 50 Mbit/s line. Every sender that keeps sending gets the
// token rate (in this model a delivered packet is goodput whatever was lost around it), so pacing at the detected
// token rate could only save what is sent in vain: 8 % for BBRv1, a third for losstol, whose floor takes the
// policer's loss for the path's up to its cap, and more than five times the goodput for Brutal told the line's rate.
func TestSimPolicer(t *testing.T) {
	longSim(t)
	const token = 1.25e6
	path := simPath{rate: 6.25e6, owd: simOWD, buffer: 1 << 22, policeRate: token, policeBurst: 30000}
	rows := append(append([]simRow(nil), simRows...),
		simRow{name: "lt max 10 %", sender: LossTol, exp: "cc-lt-max=10"},
		simRow{name: "losstol+police", sender: LossTol, exp: "cc-lt-police"},
		simRow{name: "lt+c+d+p64+police", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-probe=64,cc-lt-police"},
		simRow{name: "lt+c+d+police", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-police"},
		simRow{name: "brutal at 50", brutal: 6.25e6}, simRow{name: "brutal at 10", brutal: token})
	for _, loss := range []float64{0, 0.03} {
		path.loss = loss
		for _, r := range rows {
			c := simCellOf(r, path, token, 30*time.Second, 1)
			t.Logf("policer, loss %.0f %%  %-20s %v", loss*100, r.name, c)
			if c.early < 0.985 || c.late < 0.96 {
				t.Errorf("policer, loss %.0f %%: %s got %.4f / %.4f of the token rate", loss*100, r.name, c.early, c.late)
			}
			switch {
			case r.name == "brutal at 50" && c.wire < 5:
				t.Errorf("Brutal at the line's rate sent %.2f bytes per byte delivered: the policer model is off", c.wire)
			case r.name == "lt max 10 %" && c.wire > 1.25+loss:
				t.Errorf("losstol capped at 10 %% sent %.2f bytes per byte delivered", c.wire)
			case r.name == "lt+c+d+police" && c.wire > 1.17:
				t.Errorf("losstol with the policer guard sent %.2f bytes per byte delivered", c.wire)
			case r.sender == LossTol && c.wire > 1.45+loss:
				t.Errorf("%s sent %.2f bytes per byte delivered under the policer", r.name, c.wire)
			}
		}
	}
}

// TestSimFairness: each sender against one NewReno flow on a clean link (the fork's NewReno, both started together),
// and against itself with 3 % random loss. losstol has no floor on a clean path, so it shares as its BBRv1 does;
// Brutal leaves NewReno nothing.
func TestSimFairness(t *testing.T) {
	longSim(t)
	rows := append(append([]simRow(nil), simRows...), simRow{name: "newreno", sender: NewReno}, simRow{name: "brutal", brutal: simRate})
	const dur = 40 * time.Second
	share := map[string]float64{}
	for _, buffer := range []int{simBDP, 5 * simBDP} {
		for _, r := range rows {
			a, b := &simFlow{name: r.name, ctrl: r.make()}, &simFlow{name: "reno", ctrl: congestion.NewReno()}
			s := runSim(simPath{rate: simRate, owd: simOWD, buffer: buffer}, []*simFlow{a, b}, dur, 5)
			q, _ := s.queueDelay(10*time.Second, dur)
			ga, gb := a.goodput(10*time.Second, dur, simRate), b.goodput(10*time.Second, dur, simRate)
			share[fmt.Sprintf("%d/%s", buffer/simBDP, r.name)] = gb
			t.Logf("FIFO %d BDP  %-20s %.3f  NewReno %.3f  queue %5.1f ms  floor %.3f", buffer/simBDP, r.name, ga, gb, q, floorOf(a.ctrl))
			if r.sender == LossTol && floorOf(a.ctrl) != 0 {
				t.Errorf("%s learned a floor of %.3f from a competitor's queue", r.name, floorOf(a.ctrl))
			}
		}
		k := fmt.Sprintf("%d/", buffer/simBDP)
		if share[k+"losstol"] != share[k+"bbrq"] {
			t.Errorf("FIFO %d BDP: NewReno gets %.3f beside losstol and %.3f beside bbrq", buffer/simBDP, share[k+"losstol"], share[k+"bbrq"])
		}
		if share[k+"brutal"] > 0.05 || share[k+"bbrq"] < 0.05 {
			t.Errorf("FIFO %d BDP: NewReno gets %.3f beside Brutal and %.3f beside bbrq", buffer/simBDP, share[k+"brutal"], share[k+"bbrq"])
		}
	}
	for _, r := range rows {
		if r.sender == NewReno {
			continue
		}
		a, b := &simFlow{name: r.name, ctrl: r.make()}, &simFlow{name: r.name, ctrl: r.make(), start: 5 * time.Second}
		s := runSim(simPath{rate: simRate, owd: simOWD, buffer: simBDP, loss: 0.03}, []*simFlow{a, b}, dur, 5)
		q, _ := s.queueDelay(15*time.Second, dur)
		ga, gb := a.goodput(15*time.Second, dur, simRate), b.goodput(15*time.Second, dur, simRate)
		t.Logf("two flows, 3 %% loss  %-20s %.3f + %.3f = %.3f  queue %5.1f ms  floors %.3f %.3f", r.name, ga, gb, ga+gb, q,
			floorOf(a.ctrl), floorOf(b.ctrl))
		if r.sender == LossTol && (ga+gb < 0.95 || min(ga, gb) < 0.2) {
			t.Errorf("two %s flows at 3 %% loss: %.3f and %.3f of the line", r.name, ga, gb)
		}
	}
}
