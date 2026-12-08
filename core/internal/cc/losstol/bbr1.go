package losstol

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// BBR1 is the loss-tolerant mode on top of quic-go's BBRv1 (congestion.BBRv1): BBRv1 keeps its own model, window and
// gain cycle, which held about 90 % of the link in shield's lossy A/B, and BBR1 only pays the path's random loss back
// on top, as the own-core controller does: the window and the pacing rate are multiplied by 1/(1−floor), floor capped
// at MaxLoss. The floor is learned from queue-free rounds (the round's minimum RTT within an eighth of the min RTT
// plus 2 ms), decays, and is checked by a loss probe: one round in probeEveryRounds sent without the compensation; if
// the probes' loss is well under the floor, it was the sender's own overshoot and the floor drops to it.
//
// It is SelfPacing, with BBRv1's own pacer (pacer.go) at PacingRate (BBRv1's rate times the compensation). Every congestion.Controller method runs on the connection's run loop; SetAmbientLoss and AmbientLoss may be
// called from any goroutine.
type BBR1 struct {
	cfg   Config
	inner congestion.Controller
	rtt   congestion.RTT

	floor float64
	hint  atomic.Uint64
	// published is floorEff for other goroutines (AmbientLoss).
	published atomic.Uint64
	// labRate is the core's pacing rate at the last round's end, for other goroutines (LabPacingRate).
	labRate atomic.Uint64

	minRTT      time.Duration
	minRTTStamp time.Time

	roundStart  time.Time
	roundAcked  int
	roundLost   int
	roundPkts   int
	roundRTTMin time.Duration
	rounds      int

	probing    bool
	probeAcked int
	probeLost  int

	pace pacer
}

// probeEveryRounds: one round in this many is sent uncompensated (the loss probe).
const probeEveryRounds = 16

var (
	_ congestion.Controller = (*BBR1)(nil)
	_ congestion.SelfPacing = (*BBR1)(nil)
	_ congestion.Resumer    = (*BBR1)(nil)
	_ AmbientLossSetter     = (*BBR1)(nil)
	_ AmbientLossSetter     = (*Controller)(nil)
)

// AmbientLossSetter is a loss-tolerant controller that takes an outside measure of the path's random loss (the
// FEC egress's judged loss): both the own-core Controller and BBR1.
type AmbientLossSetter interface {
	SetAmbientLoss(p float64)
	AmbientLoss() float64
}

// NewBBR1 returns the BBRv1-core loss-tolerant controller with cfg.
func NewBBR1(cfg Config) *BBR1 { return &BBR1{cfg: cfg.withDefaults(), inner: congestion.BBRv1()} }

func (b *BBR1) SetAmbientLoss(p float64) {
	if !(p >= 0) {
		p = 0
	}
	b.hint.Store(math.Float64bits(math.Min(p, 1)))
}

func (b *BBR1) AmbientLoss() float64 { return math.Float64frombits(b.published.Load()) }

func (b *BBR1) floorEff() float64 {
	f := math.Max(b.floor, math.Float64frombits(b.hint.Load()))
	if f < b.cfg.DetectFloor {
		return 0
	}
	return math.Min(f, b.cfg.MaxLoss)
}

func (b *BBR1) compensation() float64 {
	if b.cfg.NoCompensation || b.probing {
		return 1
	}
	return 1 / (1 - b.floorEff())
}

func (b *BBR1) Start(s congestion.State) {
	b.inner.Start(s)
	b.rtt = s.RTT
	b.floor, b.minRTT, b.minRTTStamp = 0, 0, time.Time{}
	b.roundStart = s.Now
	b.roundAcked, b.roundLost, b.roundPkts, b.roundRTTMin, b.rounds = 0, 0, 0, 0, 0
	b.probing, b.probeAcked, b.probeLost = false, 0, 0
	b.published.Store(0)
	b.pace = pacer{mss: max(s.MaxDatagramSize, 1200), rateFunc: b.PacingRate}
}

// Until random loss is detected (and during a probe round) BBR1 is BBRv1 exactly: window, CanSend and pacing are
// BBRv1's own, so a connection's start, its handshake and a clean path see no difference at all (shield's decision
// run had three tunnels that did not come up with losstol, one at 0 % loss; not reproduced, so every difference at
// start is removed). Its own pacer is kept warm (sent on every packet) for when the compensation applies.
func (b *BBR1) compensating() bool { return b.compensation() != 1 }

func (b *BBR1) TimeUntilSend() time.Time {
	if !b.compensating() {
		if sp, ok := b.inner.(congestion.SelfPacing); ok {
			return sp.TimeUntilSend()
		}
	}
	return b.pace.timeUntilSend()
}

func (b *BBR1) HasPacingBudget(now time.Time) bool {
	if !b.compensating() {
		if sp, ok := b.inner.(congestion.SelfPacing); ok {
			return sp.HasPacingBudget(now)
		}
	}
	return b.pace.hasBudget(now)
}

func (b *BBR1) OnPacketSent(p congestion.SentPacket) {
	b.inner.OnPacketSent(p)
	b.pace.sent(p.Time, p.Bytes)
}

func (b *BBR1) OnRTTUpdated() {
	b.inner.OnRTTUpdated()
	if b.rtt == nil {
		return
	}
	r := b.rtt.LatestRTT()
	if r <= 0 {
		return
	}
	if b.roundRTTMin == 0 || r < b.roundRTTMin {
		b.roundRTTMin = r
	}
}

// Resume forwards careful resume (LOSSY-5) to BBRv1, as patch 19 asks of a wrapper: without it a reconnect's
// rearm, which plain BBRv1 takes, would be dropped.
func (b *BBR1) Resume(cwnd int, rtt time.Duration) {
	if r, ok := b.inner.(congestion.Resumer); ok {
		r.Resume(cwnd, rtt)
	}
}

func (b *BBR1) OnCongestionEvent(pn int64, ecn bool) { b.inner.OnCongestionEvent(pn, ecn) }
func (b *BBR1) OnPacketAcked(pn int64, prior int)    { b.inner.OnPacketAcked(pn, prior) }
func (b *BBR1) OnSpuriousLoss(pn int64)              { b.inner.OnSpuriousLoss(pn) }
func (b *BBR1) OnPTO(now time.Time)                  { b.inner.OnPTO(now) }
func (b *BBR1) SetMaxDatagramSize(size int) {
	b.inner.SetMaxDatagramSize(size)
	if size > 0 {
		b.pace.mss = size
	}
}

func (b *BBR1) OnAckEvent(e congestion.AckEvent) {
	b.inner.OnAckEvent(e)
	for _, a := range e.Acked {
		b.roundAcked += a.Bytes
		b.roundPkts++
		if b.probing {
			b.probeAcked++
		}
	}
	for _, l := range e.Lost {
		if l.NoCongestion {
			continue
		}
		b.roundLost += l.Bytes
		b.roundPkts++
		if b.probing {
			b.probeLost++
		}
	}
	if b.rtt != nil {
		if r := b.rtt.LatestRTT(); r > 0 && (b.minRTT == 0 || r <= b.minRTT || e.Time.Sub(b.minRTTStamp) > minRTTWindow) {
			b.minRTT, b.minRTTStamp = r, e.Time
		}
	}
	if b.minRTT > 0 && e.Time.Sub(b.roundStart) >= b.minRTT {
		b.endRound(e.Time)
	}
}

// endRound updates the floor once per min RTT of time. Probe rounds count by the packets acknowledged or lost
// during them; with the RTT's lag that is mostly what the previous round sent, which only blurs the probe.
func (b *BBR1) endRound(now time.Time) {
	b.floor *= floorDecay
	if b.roundPkts >= minRoundPackets && b.roundRTTMin > 0 && !b.probing {
		standing := b.roundRTTMin - b.minRTT
		if standing <= b.minRTT/8+2*time.Millisecond {
			loss := float64(b.roundLost) / float64(b.roundAcked+b.roundLost)
			b.floor += floorAlpha * (math.Min(loss, b.cfg.MaxLoss) - b.floor)
		}
	}
	b.rounds++
	b.probing = b.floorEff() > 0 && b.rounds%probeEveryRounds == 0
	if n := b.probeAcked + b.probeLost; !b.probing && n > 0 {
		f := b.floorEff()
		if f == 0 {
			b.probeAcked, b.probeLost = 0, 0
		} else if n >= 64 && float64(n) >= 4/f {
			if pl := float64(b.probeLost) / float64(n); pl < f/2 {
				b.floor = pl
			}
			b.probeAcked, b.probeLost = 0, 0
		}
	}
	b.roundStart, b.roundAcked, b.roundLost, b.roundPkts, b.roundRTTMin = now, 0, 0, 0, 0
	b.published.Store(math.Float64bits(b.floorEff()))
	b.labRate.Store(math.Float64bits(b.inner.PacingRate()))
}

func (b *BBR1) Window() int {
	if !b.compensating() {
		return b.inner.Window()
	}
	w := float64(b.inner.Window()) * b.compensation()
	return int(math.Min(w, 1<<30))
}

func (b *BBR1) CanSend(inFlight int) bool {
	if !b.compensating() {
		return b.inner.CanSend(inFlight)
	}
	return inFlight < b.Window()
}

func (b *BBR1) PacingRate() float64 {
	if !b.compensating() {
		return b.inner.PacingRate()
	}
	return b.inner.PacingRate() * b.compensation()
}

// LabPacingRate is the core's pacing rate in bytes per second at the end of the last round, before the loss
// compensation (a lab aid, safe from any goroutine).
func (b *BBR1) LabPacingRate() float64 { return math.Float64frombits(b.labRate.Load()) }
