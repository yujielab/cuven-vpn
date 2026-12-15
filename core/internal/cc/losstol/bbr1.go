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
	// Config.ProbeTest: the packet numbers the current loss probe sent (−1: none yet); its verdict counts their
	// fates, not the acknowledgements that happen to arrive during the probe round.
	probeLo, probeHi int64
	// Config.PoliceHold: until holdUntil the floor is held at most at holdFloor (the probe's loss when it last
	// reset the floor); hold is the last hold's length and holdEnd when it ended.
	holdUntil, holdEnd time.Time
	holdFloor          float64
	hold               time.Duration
	// probeChecks and probeResets count the loss probe's verdicts and the floor resets among them (ProbeStats).
	probeChecks, probeResets int

	// Config.PhaseAware: the inner BBRv1 overshot by design at some point of this round (hot) or the last (wasHot).
	hot, wasHot bool
	// Config.FastFloor: the rounds the floor has learned from, up to 1/floorAlpha.
	learned int

	// book refunds spurious losses and keeps outages out of the floor (lossbook.go).
	book lossBook
	// pub is the raw floor for readers off the run loop (floorsource.go).
	pub floorPub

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
func NewBBR1(cfg Config) *BBR1 {
	cfg = cfg.withDefaults()
	inner := congestion.BBRv1()
	if cfg.Inner != nil {
		inner = cfg.Inner()
	}
	return &BBR1{cfg: cfg, inner: inner, book: lossBook{off: cfg.NoLossBook}}
}

// Inner is the BBRv1 that b wraps.
func (b *BBR1) Inner() congestion.Controller { return b.inner }

func (b *BBR1) SetAmbientLoss(p float64) {
	if !(p >= 0) {
		p = 0
	}
	b.hint.Store(math.Float64bits(math.Min(p, 1)))
}

func (b *BBR1) AmbientLoss() float64 { return math.Float64frombits(b.published.Load()) }

func (b *BBR1) floorEff() float64 { return b.effOf(b.floor) }

// effOf is floorEff for a floor of floor.
func (b *BBR1) effOf(floor float64) float64 {
	f := math.Max(floor, math.Float64frombits(b.hint.Load()))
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
	b.probeChecks, b.probeResets = 0, 0
	b.probeLo, b.probeHi = -1, -1
	b.holdUntil, b.holdEnd, b.holdFloor, b.hold = time.Time{}, time.Time{}, 0, 0
	b.hot, b.wasHot, b.learned = b.cfg.PhaseAware, b.cfg.PhaseAware, 0 // a start is STARTUP
	// The book starts over with the floor: Start also runs after a path migration, and an outage there must not
	// "unlearn" a round of the old path (learned went below 0 and the floor to NaN: the R21 review's G3-1).
	b.book = lossBook{off: b.cfg.NoLossBook}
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

// seen is the bytes in flight as the inner BBRv1 is shown them (Config.ScaleInFlight).
func (b *BBR1) seen(inFlight int) int {
	if !b.cfg.ScaleInFlight || !b.compensating() {
		return inFlight
	}
	return int(float64(inFlight) / b.compensation())
}

// notePhase marks the round hot while the inner BBRv1 overshoots by design (Config.PhaseAware).
func (b *BBR1) notePhase() {
	if !b.cfg.PhaseAware || b.hot {
		return
	}
	if ph, ok := b.inner.(congestion.BBRPhaser); ok {
		startup, probeRTT, gain := ph.BBRPhase()
		b.hot = startup || probeRTT || gain > 1
	}
}

func (b *BBR1) OnPacketSent(p congestion.SentPacket) {
	if b.cfg.ProbeTest && b.probing {
		if b.probeLo < 0 {
			b.probeLo = p.PacketNumber
		}
		b.probeHi = p.PacketNumber
	}
	p.PriorInFlight = b.seen(p.PriorInFlight)
	b.inner.OnPacketSent(p)
	b.pace.sent(p.Time, p.Bytes)
	b.notePhase()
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
func (b *BBR1) OnPacketAcked(pn int64, prior int)    { b.inner.OnPacketAcked(pn, b.seen(prior)) }

// OnSpuriousLoss takes a loss that was only a late packet back out of the loss model (lossbook.go): out of the
// round that counted it, if that round is the current one or the one waiting to be learned, and out of the loss
// probe's count.
func (b *BBR1) OnSpuriousLoss(pn int64) {
	b.inner.OnSpuriousLoss(pn)
	e, ok := b.book.refund(pn)
	if !ok {
		return
	}
	switch int(e.round) {
	case b.rounds:
		b.roundLost -= int(e.bytes)
		b.roundAcked += int(e.bytes)
	case b.rounds - 1:
		if f, ok := b.book.refundPrev(int(e.bytes), b.cfg.MaxLoss); ok {
			b.floor = f
			b.published.Store(math.Float64bits(b.floorEff()))
		}
	}
	if e.probe && b.probeLost > 0 {
		b.probeLost--
		b.probeAcked++
	}
}

func (b *BBR1) OnPTO(now time.Time) {
	b.book.pto()
	b.inner.OnPTO(now)
}

func (b *BBR1) SetMaxDatagramSize(size int) {
	b.inner.SetMaxDatagramSize(size)
	if size > 0 {
		b.pace.mss = size
	}
}

func (b *BBR1) OnAckEvent(e congestion.AckEvent) {
	if b.cfg.ScaleInFlight {
		scaled := e
		scaled.PriorInFlight = b.seen(e.PriorInFlight)
		b.inner.OnAckEvent(scaled)
	} else {
		b.inner.OnAckEvent(e)
	}
	b.notePhase()
	if len(e.Acked) > 0 {
		b.book.acked()
	}
	for _, a := range e.Acked {
		b.roundAcked += a.Bytes
		b.roundPkts++
		if b.inProbe(a.PacketNumber) {
			b.probeAcked++
		}
	}
	for _, l := range e.Lost {
		if l.NoCongestion {
			continue
		}
		b.roundLost += l.Bytes
		b.roundPkts++
		probe := b.inProbe(l.PacketNumber)
		if probe {
			b.probeLost++
		}
		b.book.lost(l.PacketNumber, l.Bytes, b.rounds, probe)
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

// inProbe reports whether the fate of packet pn counts toward the loss probe: with Config.ProbeTest, pn is one the
// probe sent; without it, the probe round is in progress (its acknowledgements are mostly the previous round's
// packets, which under a policer were sent compensated: the probe then measured the compensation's own loss).
func (b *BBR1) inProbe(pn int64) bool {
	if !b.cfg.ProbeTest {
		return b.probing
	}
	return b.probeLo >= 0 && pn >= b.probeLo && pn <= b.probeHi
}

// endRound updates the floor once per min RTT of time. Probe rounds count by the packets acknowledged or lost
// during them; with the RTT's lag that is mostly what the previous round sent, which only blurs the probe.
func (b *BBR1) endRound(now time.Time) {
	clear := b.roundRTTMin > 0 && b.roundRTTMin-b.minRTT <= b.minRTT/8+2*time.Millisecond
	// lossbook.go: an outage's rounds are not learned, and the round before one is unlearned.
	eligible := b.roundPkts >= minRoundPackets && clear && !b.probing && !b.hot && !b.wasHot
	loss, learn, undo := b.book.judge(b.roundAcked, b.roundLost, eligible, b.cfg.MaxLoss)
	if undo {
		b.floor = b.book.prev.before
		if b.book.prev.fast && b.learned > 0 {
			b.learned--
		}
	}
	if !b.cfg.DecayOnQueue || (b.roundRTTMin > 0 && !clear) {
		b.floor *= floorDecay
	}
	before, alpha, fast := b.floor, floorAlpha, false
	if learn {
		if b.cfg.FastFloor && b.learned < int(1/floorAlpha) {
			b.learned++
			alpha, fast = 1/float64(max(b.learned, 1)), true
		}
		b.floor += alpha * (math.Min(loss, b.cfg.MaxLoss) - b.floor)
	}
	b.book.close(b.roundAcked, b.roundLost, learn, before, b.floor, alpha, fast)
	if b.cfg.PoliceHold && now.Before(b.holdUntil) {
		b.floor = math.Min(b.floor, b.holdFloor)
	}
	b.wasHot, b.hot = b.hot, false
	b.notePhase()
	b.rounds++
	wasProbing := b.probing
	every := b.cfg.ProbeEvery
	if b.cfg.PoliceHold && !b.holdEnd.IsZero() && now.Sub(b.holdEnd) < policeHoldMax && every > probeEveryRounds {
		every = probeEveryRounds // a policer was seen lately: check the floor at the default pace (cc-lt-probe=64)
	}
	b.probing = b.floorEff() > 0 && every > 0 && b.rounds%every == 0
	if b.probing && !wasProbing {
		b.probeLo, b.probeHi = -1, -1 // a new probe: the last one's packets have long been decided
	}
	// The verdict waits one round past the probe, as the floor's learning does: the probe's spurious losses have
	// been refunded by then (lossbook.go).
	if n := b.probeAcked + b.probeLost; b.book.off {
		if !b.probing && n > 0 { // without the book: at once, against the floor as it stands
			b.checkProbe(n, now)
		}
	} else if !b.probing && !wasProbing && n > 0 {
		b.checkProbeAt(n, now, b.effOf(before))
	}
	b.book.touched(b.floor)
	b.roundStart, b.roundAcked, b.roundLost, b.roundPkts, b.roundRTTMin = now, 0, 0, 0, 0
	b.published.Store(math.Float64bits(b.floorEff()))
	b.pub.publish(b.floor, learn, b.holdEnd, now)
}

// checkProbe judges the loss probe's n packets against the floor. Without Config.ProbeTest the floor drops to the
// probes' loss once they are at least 64 packets and 4/floor, if that loss is under half the floor. At a floor that
// is the path's true loss this resets it falsely: 4/floor packets hold only four expected losses, and fewer than
// two of them come about one probe in ten (9 % at 3 % loss in romecc's simulation).
//
// With Config.ProbeTest the floor drops only when the probes' loss is under half the floor and that many losses or
// fewer would come with probability under probeAlpha if the floor were the path's loss (the binomial tail): a
// sender's own overshoot (probes nearly loss-free against the floor) still resets it at the first verdict, and a
// probe that is low by chance is kept and more probes added to it, up to probeMaxExpected expected losses, after
// which it is dropped as consistent with the floor.
//
// With Config.PoliceHold a reset also holds the floor at most at the probe's loss for a while (policeHoldMin,
// doubling up to policeHoldMax while resets keep coming): loss that goes away when the sender stops paying it back
// was the compensation's own, a token-bucket policer's drops, and learning it again at once only brings them back.
func (b *BBR1) checkProbe(n int, now time.Time) { b.checkProbeAt(n, now, b.floorEff()) }

// checkProbeAt is checkProbe against the floor f. A round's end judges the probe against the floor before the round
// that just ended was learned: that round's spurious losses have not been refunded yet (lossbook.go) and would
// otherwise decide whether and how the probe is judged.
func (b *BBR1) checkProbeAt(n int, now time.Time, f float64) {
	if f == 0 {
		b.probeAcked, b.probeLost = 0, 0
		return
	}
	if n < 64 || float64(n) < 4/f {
		return
	}
	pl := float64(b.probeLost) / float64(n)
	if !b.cfg.ProbeTest {
		b.probeChecks++
		if pl < f/2 {
			b.floor = pl
			b.probeResets++
		}
		b.probeAcked, b.probeLost = 0, 0
		return
	}
	if pl < f/2 && binomialCDF(b.probeLost, n, f) < probeAlpha {
		b.probeChecks++
		b.probeResets++
		b.floor = pl
		b.probeAcked, b.probeLost = 0, 0
		if b.cfg.PoliceHold {
			if !b.holdEnd.IsZero() && now.Sub(b.holdEnd) < policeHoldMax {
				b.hold = min(2*b.hold, policeHoldMax)
			} else {
				b.hold = policeHoldMin
			}
			b.holdFloor, b.holdUntil = pl, now.Add(b.hold)
			b.holdEnd = b.holdUntil
		}
		return
	}
	if pl >= f/2 || float64(n)*f >= probeMaxExpected {
		b.probeChecks++
		b.probeAcked, b.probeLost = 0, 0
	}
}

// Config.PoliceHold: the shortest and the longest hold of the floor after a reset.
const (
	policeHoldMin = 10 * time.Second
	policeHoldMax = 80 * time.Second
)

// Config.ProbeTest: the false reset rate allowed per verdict, and how many expected losses a low probe may gather
// before it is judged consistent with the floor.
const (
	probeAlpha       = 0.005
	probeMaxExpected = 64
)

// binomialCDF is P(X ≤ k) for X ~ Binomial(n, p), 0 < p < 1.
func binomialCDF(k, n int, p float64) float64 {
	if k >= n {
		return 1
	}
	// pmf(0) = (1−p)^n; pmf(i+1) = pmf(i)·(n−i)/(i+1)·p/(1−p), in logs against underflow for large n.
	lq, r := math.Log1p(-p), math.Log(p)-math.Log1p(-p)
	logPMF, sum := float64(n)*lq, 0.0
	for i := 0; i <= k; i++ {
		sum += math.Exp(logPMF)
		logPMF += math.Log(float64(n-i)) - math.Log(float64(i+1)) + r
	}
	return math.Min(sum, 1)
}

// ProbeStats returns how many verdicts the loss probe gave since the start and how many of them reset the floor.
// For tests and diagnosis; it must be called on the connection's run loop (or after it ended).
func (b *BBR1) ProbeStats() (checks, resets int) { return b.probeChecks, b.probeResets }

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
	if b.cfg.ScaleInFlight {
		return b.inner.CanSend(b.seen(inFlight))
	}
	return inFlight < b.Window()
}

func (b *BBR1) PacingRate() float64 {
	if !b.compensating() {
		return b.inner.PacingRate()
	}
	return b.inner.PacingRate() * b.compensation() * (1 + b.cfg.PaceBias)
}
