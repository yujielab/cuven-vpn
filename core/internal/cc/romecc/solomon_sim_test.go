package romecc

import (
	"fmt"
	"math"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// Cuven Solomon's carrier senders in this package's simulation (sim_test.go; SIMULATED, see there for what the model
// leaves out). Solomon's controllers come from core/internal/cc/solcc, the constructors its client (upload) and
// relay (download) call, with and without the low-queue drain switch (CUVEN_R18_CC_DRAIN):
//
//	std bbr1      the shipped 标准 download: the client asks bb1, the relay sends with BBRv1 (also HY2-bbr's sender)
//	std losstol   the shipped 标准 upload (and the relay's -trm-cc losstol)
//	drain bbr1    solcc.BBRv1 with the switch
//	drain losstol solcc.LossTol with the switch
type solRow struct {
	name  string
	make_ func() congestion.Controller
}

func solWith(sw string, f func() congestion.Controller) func() congestion.Controller {
	return func() congestion.Controller {
		o := solcc.Parse(sw, "")
		solcc.Set(&o)
		defer solcc.Set(nil)
		return f()
	}
}

var solRows = []solRow{
	{"std bbr1", solWith("", solcc.BBRv1)},
	{"std losstol", solWith("", solcc.LossTol)},
	{"drain bbr1", solWith("drain", solcc.BBRv1)},
	{"drain losstol", solWith("drain", solcc.LossTol)},
	{"dc bbr1", solWith("drain,confirm", solcc.BBRv1)},
	{"dc losstol", solWith("drain,confirm", solcc.LossTol)},
	{"dc lt max40", solWith("drain,confirm,ltmax=40", solcc.LossTol)},
	{"dc lt40 police", solWith("drain,confirm,ltmax=40,ltpolice", solcc.LossTol)},
	{"dc dm1 losstol", solWith("drain,confirm,drainmax=1", solcc.LossTol)},
	{"dc dm2 losstol", solWith("drain,confirm,drainmax=2", solcc.LossTol)},
	{"brutal", func() congestion.Controller { return newSimBrutal(simRate) }},
}

func solCell(r solRow, path simPath, dur time.Duration, seeds int) simCell {
	var c simCell
	n := float64(seeds)
	for seed := range seeds {
		f := &simFlow{name: r.name, ctrl: r.make_()}
		s := runSim(path, []*simFlow{f}, dur, uint64(seed)+1)
		q, q95 := s.queueDelay(2*time.Second, dur)
		c.early += f.goodput(2*time.Second, 10*time.Second, simRate) / n
		c.late += f.goodput(10*time.Second, dur, simRate) / n
		c.queue, c.q95 = c.queue+q/n, c.q95+q95/n
		c.wire += float64(f.sentBytes) / float64(sum(f.delivered)) / n
		c.floor += floorOf(f.ctrl) / n
	}
	return c
}

func solSeeds() int {
	if v := os.Getenv("CUVEN_SOLCC_SEEDS"); v != "" {
		var n int
		if _, err := fmt.Sscan(v, &n); err == nil && n > 0 {
			return n
		}
	}
	return 3
}

// TestSolSimExplore logs every Solomon cell (go test -run TestSolSimExplore -v).
func TestSolSimExplore(t *testing.T) {
	longSim(t)
	const dur = 30 * time.Second
	seeds := solSeeds()
	for _, fifo := range []struct {
		name   string
		buffer int
	}{{"1 BDP", simBDP}, {"1 s", simRate}} {
		for _, burst := range []time.Duration{0, 5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond} {
			for _, r := range solRows {
				c := solCell(r, simPath{rate: simRate, owd: simOWD, buffer: fifo.buffer, ackBurst: burst}, dur, seeds)
				t.Logf("rpm FIFO %-5s ackburst %2d ms %-14s %v  RPM %.0f", fifo.name, burst/time.Millisecond, r.name, c, c.rpm(2*simOWD))
			}
		}
	}
	for _, loss := range []float64{0.03, 0.10, 0.20, 0.30} {
		for _, after := range []bool{false, true} {
			for _, r := range solRows {
				c := solCell(r, simPath{rate: simRate, owd: simOWD, buffer: simBDP, loss: loss, lossAfter: after}, dur, seeds)
				t.Logf("loss %2.0f%% after=%v %-14s %v  waste %.3f", loss*100, after, r.name, c, c.wire-1/(1-loss))
			}
		}
	}
	_ = math.Inf
}

// simCubic is a CUBIC sender (RFC 9438, as Linux's) for the fairness rows: rpmlab's (core/internal/rometest/rpmlab,
// cubic_test.go), with its own pacing at 1.25 (2 in slow start) times the window over the smoothed RTT.
type simCubic struct {
	rtt                     congestion.RTT
	mss                     int
	cwnd, ssthresh          float64
	wMax, wLastMax, k, wEst float64
	epoch                   time.Time
	largest, recovery       int64
}

func newSimCubic() *simCubic { return &simCubic{ssthresh: math.Inf(1), recovery: -1} }

func (c *simCubic) Start(s congestion.State) {
	c.rtt, c.mss = s.RTT, s.MaxDatagramSize
	if c.cwnd == 0 {
		c.cwnd = float64(10 * c.mss)
	}
}
func (c *simCubic) OnPacketSent(p congestion.SentPacket) { c.largest = max(c.largest, p.PacketNumber) }
func (c *simCubic) OnRTTUpdated()                        {}
func (c *simCubic) OnPacketAcked(int64, int)             {}
func (c *simCubic) OnSpuriousLoss(int64)                 {}
func (c *simCubic) OnPTO(time.Time)                      {}
func (c *simCubic) SetMaxDatagramSize(n int)             { c.mss = n }
func (c *simCubic) Window() int                          { return int(c.cwnd) }
func (c *simCubic) CanSend(inFlight int) bool            { return float64(inFlight) < c.cwnd }

func (c *simCubic) OnCongestionEvent(pn int64, _ bool) {
	if pn <= c.recovery {
		return
	}
	c.recovery = c.largest
	if c.cwnd < c.wLastMax {
		c.wMax = c.cwnd * (1 + 0.7) / 2
	} else {
		c.wMax = c.cwnd
	}
	c.wLastMax = c.cwnd
	c.cwnd = max(c.cwnd*0.7, float64(2*c.mss))
	c.ssthresh = c.cwnd
	c.epoch = time.Time{}
}

func (c *simCubic) OnAckEvent(e congestion.AckEvent) {
	acked := 0
	for _, a := range e.Acked {
		if a.PacketNumber > c.recovery {
			acked += a.Bytes
		}
	}
	if acked == 0 {
		return
	}
	if c.cwnd < c.ssthresh {
		c.cwnd += float64(acked)
		return
	}
	mss := float64(c.mss)
	if c.epoch.IsZero() {
		c.epoch, c.wEst, c.k = e.Time, c.cwnd, 0
		if c.wMax > c.cwnd {
			c.k = math.Cbrt((c.wMax - c.cwnd) / mss / 0.4)
		}
	}
	t := e.Time.Sub(c.epoch).Seconds() + c.rtt.SmoothedRTT().Seconds()
	target := 0.4*math.Pow(t-c.k, 3)*mss + c.wMax
	if c.wMax == 0 {
		target = c.cwnd + mss
	}
	target = min(target, 1.5*c.cwnd)
	c.wEst += 3 * (1 - 0.7) / (1 + 0.7) * float64(acked) / c.cwnd * mss
	if target > c.cwnd {
		c.cwnd += (target - c.cwnd) / c.cwnd * float64(acked)
	} else {
		c.cwnd += 0.01 * float64(acked) / c.cwnd * mss
	}
	c.cwnd = max(c.cwnd, c.wEst)
}

func (c *simCubic) PacingRate() float64 {
	srtt := c.rtt.SmoothedRTT()
	if srtt <= 0 {
		srtt = 100 * time.Millisecond
	}
	gain := 1.25
	if c.cwnd < c.ssthresh {
		gain = 2
	}
	return gain * c.cwnd / srtt.Seconds()
}

// TestSolSimFairness logs the share one CUBIC flow keeps beside each Solomon sender (the fairness cost of the drain).
func TestSolSimFairness(t *testing.T) {
	longSim(t)
	const dur = 40 * time.Second
	for _, fifo := range []struct {
		name   string
		buffer int
	}{{"1 BDP", simBDP}, {"1 s", simRate}} {
		for _, burst := range []time.Duration{0, 5 * time.Millisecond} {
			for _, r := range solRows {
				var ga, gb, q float64
				seeds := solSeeds()
				for seed := range seeds {
					a, b := &simFlow{name: r.name, ctrl: r.make_()}, &simFlow{name: "cubic", ctrl: newSimCubic()}
					s := runSim(simPath{rate: simRate, owd: simOWD, buffer: fifo.buffer, ackBurst: burst}, []*simFlow{a, b}, dur, uint64(seed)+5)
					qq, _ := s.queueDelay(10*time.Second, dur)
					n := float64(seeds)
					ga += a.goodput(10*time.Second, dur, simRate) / n
					gb += b.goodput(10*time.Second, dur, simRate) / n
					q += qq / n
				}
				t.Logf("fair FIFO %-5s ackburst %d ms %-14s %.3f  CUBIC %.3f  queue %5.1f ms", fifo.name, burst/time.Millisecond, r.name, ga, gb, q)
			}
		}
	}
}

// TestSolSimPolicer logs Solomon's senders under a token-bucket policer at a fifth of the line (the matrix's
// policed path), with and without 3 % random loss: goodput as a share of the token rate, and the wire bytes per
// byte delivered (a higher ltmax pays more of the policer's drops back).
func TestSolSimPolicer(t *testing.T) {
	longSim(t)
	const token = 1.25e6
	path := simPath{rate: 6.25e6, owd: simOWD, buffer: 1 << 22, policeRate: token, policeBurst: 30000}
	for _, loss := range []float64{0, 0.03} {
		path.loss = loss
		for _, r := range solRows {
			if r.name == "brutal" {
				r.make_ = func() congestion.Controller { return newSimBrutal(6.25e6) } // configured at the line's rate
			}
			var c simCell
			for seed := range solSeeds() {
				f := &simFlow{name: r.name, ctrl: r.make_()}
				runSim(path, []*simFlow{f}, 30*time.Second, uint64(seed)+1)
				n := float64(solSeeds())
				c.early += f.goodput(2*time.Second, 10*time.Second, token) / n
				c.late += f.goodput(10*time.Second, 30*time.Second, token) / n
				c.wire += float64(f.sentBytes) / float64(sum(f.delivered)) / n
				c.floor += floorOf(f.ctrl) / n
			}
			t.Logf("policer loss %.0f%% %-14s goodput %.4f / %.4f  wire %.3f  floor %.3f", loss*100, r.name, c.early, c.late, c.wire, c.floor)
		}
	}
}
