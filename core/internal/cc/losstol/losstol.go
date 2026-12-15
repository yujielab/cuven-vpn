// Package losstol is a loss-tolerant outer congestion controller for the QUIC carrier (DESIGN19 LOSSY-2, track
// r17): a delivery-rate paced controller that tells random (non-congestive) loss from congestion and does not back
// off for the former.
//
// The model, per round trip:
//   - Bandwidth is the windowed maximum of delivery-rate samples over the last 10 rounds (BBR's sampler).
//   - Random loss is learned as the ambient loss floor: the loss fraction of rounds that saw no queue (mean RTT within
//     a small margin of the minimum). Loss with no queue behind it is not the bottleneck's.
//   - The sender paces at gain × bandwidth / (1 − floor), so a path that drops a fraction p of packets at random
//     still delivers at the bottleneck rate (a sender that pays the floor back, as Brutal does, but only up to the
//     measured floor and never above MaxLoss).
//   - Loss above the floor plus a margin, together with a queue (RTT inflation), or held for three rounds (a
//     policer), or an ECN CE mark, is congestion: the bandwidth model is multiplied by Beta (0.85) at most once per
//     round. That bounded response keeps it reasonably fair against loss-based flows that share the bottleneck.
//   - A loss probe: every fourth gain cycle the down phase (gain 0.75) is sent without the floor's compensation; if
//     the loss of its packets is well under the floor, the floor was the sender's own overshoot (a policer or a full
//     shallow buffer feeding back into the estimate) and is reset to what the probe saw. Random loss is unchanged by
//     a lower rate; self-induced loss is not.
//   - The floor also decays slowly, so it must keep being re-earned.
//
// An outside measure of the path's random loss (the FEC egress's judged loss, LOSSY-1) can be given with
// SetAmbientLoss; the controller uses the larger of it and its own floor.
//
// Every method of the congestion.Controller runs on the connection's run loop (patch 19's contract);
// SetAmbientLoss and AmbientLoss may be called from any goroutine.
package losstol

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// Config tunes a controller; the zero value takes every default.
type Config struct {
	// MaxLoss caps the ambient loss the sender pays back (default 0.25: at most 1.33 × the delivered rate).
	MaxLoss float64
	// Margin is the absolute loss above the floor (scaled by 1.5) that counts as excess (default 0.01).
	Margin float64
	// Beta is the multiplicative decrease of the bandwidth model on congestion (default 0.85).
	Beta float64
	// DetectFloor: an ambient loss under it is treated as none (no compensation; default 0.005).
	DetectFloor float64
	// NoCompensation keeps the floor's measurement but never paces above the delivered rate (a lab arm).
	NoCompensation bool
	// QueueBackoff backs off for a standing queue (three rounds with a queue over a quarter of the min RTT) and for
	// excess loss with a queue. Off by default, as BBRv1: shield's lossy A/B (1 BDP buffer) had losstol at 60–75 %
	// of the link even at 1 % loss, where BBRv1 kept about 90 %; a 2×BDP window keeps a standing queue there by
	// design. Off, only ECN, a held excess loss (policer) and loss over MaxLoss back off.
	QueueBackoff bool
	// NoAckHeight leaves the measured ACK aggregation out of the window (BBRv1 adds it; a lab arm).
	NoAckHeight bool
	// OwnCore makes NewQUIC the own-core controller (Controller: its own bandwidth model and gain cycle) instead of
	// BBR1 (quic-go's BBRv1 with the loss compensation on top). Off by default: in shield's lossy A/B the own core
	// trailed BBRv1 by 25–40 % for reasons the simulation does not reproduce, so the default keeps BBRv1's model.
	OwnCore bool

	// NoLossBook turns the loss book off (lossbook.go, R21): spurious losses are not refunded, an outage's rounds
	// are learned like any other, and BBR1's loss probe is judged at once. Read when the controller is built. The
	// book is on by default on unit-test evidence only; this is the way back to the learning before it.
	NoLossBook bool

	// The fields below tune BBR1 only, and are zero for every sender that existed before Cuven Rome's (NewQUIC with
	// the Default configuration): Rome's loss-tolerant flavours set them (core/internal/cc/romecc).

	// Inner makes the BBRv1 that BBR1 wraps (nil: congestion.BBRv1).
	Inner func() congestion.Controller
	// ScaleInFlight shows the inner BBRv1 the bytes in flight divided by the compensation, the share of them that
	// will arrive, instead of multiplying its window: every in-flight test BBRv1 makes against its own BDP then
	// holds under compensation (the end of DRAIN and of PROBE_BW's drain, and the start of PROBE_RTT's 200 ms when
	// PROBE_RTT keeps a share of the BDP: with a window 1/(1−floor) larger the bytes in flight never come down to
	// it, and PROBE_RTT never ends).
	ScaleInFlight bool
	// PhaseAware leaves the rounds that carry the inner BBRv1's own overshoot out of the floor: STARTUP, DRAIN,
	// PROBE_RTT and PROBE_BW's probe (gain above 1), and the round after each, whose acknowledgements are still
	// theirs. It needs an inner controller that reports its phase (congestion.BBRPhaser).
	PhaseAware bool
	// DecayOnQueue applies the floor's decay only to rounds with a standing queue (the rounds the floor cannot be
	// learned from: with a queue the path's loss cannot be told from the bottleneck's, so the floor must fade),
	// instead of every round. Decaying every round also holds the floor under the loss measured, by about 6.5 %
	// of it, and by more with PhaseAware, which learns from fewer rounds.
	DecayOnQueue bool
	// FastFloor makes the floor the running mean of the first rounds it learns from (weight 1/n until that is down
	// to floorAlpha, an eighth), so the loss is paid back within a few round trips of leaving STARTUP instead of
	// some twenty.
	FastFloor bool
	// ProbeEvery is how often a round is sent uncompensated, the loss probe (0: probeEveryRounds, 16; below 0: never).
	ProbeEvery int
	// PaceBias is added to the pacing rate, as a share of it, while the floor is paid back (0.01: 1 % more). At
	// exactly the bottleneck's rate a random shortfall of arrivals is capacity lost for good; a little more keeps a
	// few packets queued to cover it. The queue this builds is bounded by BBRv1's window and emptied by PROBE_BW's
	// drain, so it wants the inner BBRv1's drain-to-target.
	PaceBias float64
	// ProbeTest resets the floor from the loss probe only on significant evidence (BBR1.checkProbe): the probes'
	// loss under half the floor, and that unlikely (under probeAlpha) if the floor were the path's loss. Without it a
	// floor equal to the path's loss is reset by chance about one probe verdict in ten. It also counts the fates of
	// the packets the probe sent (by packet number) instead of those acknowledged or lost during the probe round,
	// which are mostly the previous, compensated round's: under a token-bucket policer the probe then measured the
	// compensation's own overshoot and never cleared a floor learned from the policer's drops.
	ProbeTest bool
	// PoliceHold (with ProbeTest): when the loss probe resets the floor, hold it at most at the probe's loss for 10 s,
	// doubling up to 80 s while resets keep coming (BBR1.checkProbe): a token-bucket policer drops what the
	// compensation sends above its rate, and a floor learned again at once pays those drops back again.
	PoliceHold bool
}

func (c Config) withDefaults() Config {
	if c.MaxLoss <= 0 || c.MaxLoss > 0.5 {
		c.MaxLoss = 0.25
	}
	if c.Margin <= 0 {
		c.Margin = 0.01
	}
	if c.Beta <= 0 || c.Beta >= 1 {
		c.Beta = 0.85
	}
	if c.DetectFloor <= 0 {
		c.DetectFloor = 0.005
	}
	if c.ProbeEvery == 0 {
		c.ProbeEvery = probeEveryRounds
	}
	return c
}

const (
	startupGain  = 2.885
	drainGain    = 1 / 2.885
	cwndGain     = 2.0
	bwWindow     = 10 // rounds
	minRTTWindow = 10 * time.Second
	initialRing  = 64
	// maxRing bounds the tracked packets: 16,384 × 48 B = 768 KiB per connection, room for about 785 Mbit/s in
	// flight at 200 ms (R3 final audit: it was 65,536 entries of 120 B, 7.5 MiB). A packet sent while the ring is
	// full is left untracked: its acknowledgement or loss still counts in delivered and the loss model (by the bytes
	// the event reports), it only gives no delivery-rate sample.
	maxRing = 1 << 14
	// probeEvery: one cycle in probeEvery sends its down phase uncompensated (the loss probe).
	probeEvery = 4
	// floorAlpha is the EWMA weight of one queue-free round in the floor.
	floorAlpha = 0.125
	// floorDecay is applied to the floor every round (about 0.5 after 70 rounds without fresh evidence).
	floorDecay = 0.99
	// minRoundPackets: rounds resolving fewer packets do not update the loss model.
	minRoundPackets = 8
)

var cycleGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

type mode uint8

const (
	modeStartup mode = iota
	modeDrain
	modeCruise
)

// pkt is one tracked packet, 48 bytes: times are nanoseconds since the controller's epoch (Start's Now).
type pkt struct {
	pn            int64 // -1: empty
	sent          int64
	deliveredTime int64
	firstSent     int64
	delivered     int64
	bytes         int32
	flags         uint8
}

const (
	pktAppLimited uint8 = 1 << iota
	pktProbe            // sent during an uncompensated loss-probe phase
)

type bwEntry struct {
	round int64
	bw    float64 // bytes per second
}

// Controller is the loss-tolerant controller. Make it with New.
type Controller struct {
	cfg Config
	mss int
	rtt congestion.RTT

	ring []pkt
	// epoch is Start's Now: pkt times count from it. firstPN is the first packet number sent since Start (-1: none
	// yet); a later packet missing from the ring was left untracked (counted in untracked), not sent before Start.
	epoch     time.Time
	firstPN   int64
	untracked uint64

	delivered       int64
	deliveredTime   time.Time
	firstSentTime   time.Time
	appLimitedUntil int64

	round              int64
	nextRoundDelivered int64
	roundAcked         int
	roundLost          int
	roundPkts          int
	roundRTTSum        time.Duration
	roundRTTN          int
	roundRTTMin        time.Duration
	roundCE            bool
	lastBackoffRound   int64
	excessRounds       int
	queueRounds        int

	bw [bwWindow]bwEntry
	// ACK aggregation (BBRv1's max_ack_height): bytes acknowledged beyond what the bandwidth model expects since the
	// aggregation epoch began, windowed max over bwWindow rounds; added to the window.
	ackHeight     [bwWindow]bwEntry
	aggEpochStart time.Time
	aggEpochBytes int

	minRTT      time.Duration
	minRTTStamp time.Time

	floor float64
	hint  atomic.Uint64 // float64 bits

	mode         mode
	fullBW       float64
	fullBWRounds int
	cycle        int
	cycleStart   time.Time
	cycles       int
	probing      bool // the current phase is the uncompensated loss probe
	probeAcked   int
	probeLost    int

	inflight    int
	initialCwnd int

	// book refunds spurious losses and keeps outages out of the floor (lossbook.go).
	book lossBook
	// pub is the raw floor for readers off the run loop (floorsource.go).
	pub floorPub
}

var _ congestion.AppLimitedAware = (*Controller)(nil)

// New returns a controller with cfg, started by the connection (Start).
func New(cfg Config) *Controller {
	cfg = cfg.withDefaults()
	return &Controller{cfg: cfg, book: lossBook{off: cfg.NoLossBook}}
}

// Default is the configuration NewQUIC uses (the zero value: every default). A lab knob: set it before connections
// install the controller (QueueBackoff, NoAckHeight, NoCompensation are the A/B arms).
var Default Config

// NewQUIC returns the loss-tolerant controller with the Default configuration as a patch 19 congestion.Controller:
// BBR1 (BBRv1 with the loss compensation), or the own-core Controller with Default.OwnCore. Both are
// AmbientLossSetters.
func NewQUIC() congestion.Controller {
	cfg := DefaultConfig()
	if cfg.OwnCore {
		return New(cfg)
	}
	return NewBBR1(cfg)
}

// lossBookOff is SetLossBook's switch.
var lossBookOff atomic.Bool

// SetLossBook turns the loss book on (the default) or off for the senders built from the Default configuration
// from now on: Cuven Solomon's (NewQUIC, and solcc's, which starts from DefaultConfig). A sender that is already
// built keeps what it was built with. Safe from any goroutine. Cuven Rome's senders have their own configuration
// and switch (romecc, "cc-lossbook").
func SetLossBook(on bool) { lossBookOff.Store(!on) }

// DefaultConfig is Default with SetLossBook's switch applied.
func DefaultConfig() Config {
	cfg := Default
	cfg.NoLossBook = cfg.NoLossBook || lossBookOff.Load()
	return cfg
}

// SetAmbientLoss gives the controller an outside measure of the path's random loss (a fraction, 0 to 1), such as
// the FEC egress's judged loss; 0 withdraws it. Safe from any goroutine.
func (c *Controller) SetAmbientLoss(p float64) {
	if !(p >= 0) {
		p = 0
	}
	c.hint.Store(math.Float64bits(math.Min(p, 1)))
}

// AmbientLoss is the loss the sender currently pays back (0: none detected).
func (c *Controller) AmbientLoss() float64 { return c.floorEff() }

func (c *Controller) floorEff() float64 {
	f := math.Max(c.floor, math.Float64frombits(c.hint.Load()))
	if f < c.cfg.DetectFloor {
		return 0
	}
	return math.Min(f, c.cfg.MaxLoss)
}

// Start (re)starts the controller on installation and after a path migration.
func (c *Controller) Start(s congestion.State) {
	hint := c.hint.Load()
	notify := c.pub.notify.Load() // a reader's subscription outlives a restart (a path migration)
	cfg := c.cfg
	*c = Controller{cfg: cfg, rtt: s.RTT, mss: max(s.MaxDatagramSize, 1200), book: lossBook{off: cfg.NoLossBook}}
	c.hint.Store(hint)
	c.pub.notify.Store(notify)
	c.ring = make([]pkt, initialRing)
	for i := range c.ring {
		c.ring[i].pn = -1
	}
	c.inflight = max(s.BytesInFlight, 0)
	c.initialCwnd = max(10*c.mss, c.inflight+c.mss)
	c.deliveredTime, c.firstSentTime = s.Now, s.Now
	c.lastBackoffRound = -1
	c.epoch, c.firstPN = s.Now, -1
}

func (c *Controller) ns(t time.Time) int64       { return t.Sub(c.epoch).Nanoseconds() }
func (c *Controller) at(ns int64) time.Time      { return c.epoch.Add(time.Duration(ns)) }
func (c *Controller) wasUntracked(pn int64) bool { return c.firstPN >= 0 && pn >= c.firstPN }

// store tracks p, growing the ring up to maxRing; it reports false when the ring is full where p would go (p is then
// not tracked: a live packet is never overwritten).
func (c *Controller) store(p pkt) bool {
	for {
		i := p.pn & int64(len(c.ring)-1)
		if o := c.ring[i]; o.pn < 0 || o.pn == p.pn {
			c.ring[i] = p
			return true
		}
		if len(c.ring) >= maxRing {
			return false
		}
		old := c.ring
		c.ring = make([]pkt, 2*len(old))
		for j := range c.ring {
			c.ring[j].pn = -1
		}
		for _, o := range old {
			if o.pn >= 0 {
				c.ring[o.pn&int64(len(c.ring)-1)] = o
			}
		}
	}
}

func (c *Controller) take(pn int64) (pkt, bool) {
	if pn < 0 || len(c.ring) == 0 {
		return pkt{}, false
	}
	i := pn & int64(len(c.ring)-1)
	p := c.ring[i]
	if p.pn != pn {
		return pkt{}, false
	}
	c.ring[i].pn = -1
	return p, true
}

func (c *Controller) OnPacketSent(p congestion.SentPacket) {
	if !p.AckEliciting || c.ring == nil {
		return
	}
	if p.PriorInFlight <= 0 {
		c.firstSentTime, c.deliveredTime = p.Time, p.Time
	}
	c.inflight = max(p.PriorInFlight, 0) + p.Bytes
	if c.firstPN < 0 && p.PacketNumber >= 0 {
		c.firstPN = p.PacketNumber
	}
	var flags uint8
	if c.appLimitedUntil > c.delivered {
		flags |= pktAppLimited
	}
	if c.probing {
		flags |= pktProbe
	}
	if !c.store(pkt{
		pn: p.PacketNumber, bytes: int32(p.Bytes), sent: c.ns(p.Time),
		delivered: c.delivered, deliveredTime: c.ns(c.deliveredTime), firstSent: c.ns(c.firstSentTime), flags: flags,
	}) {
		c.untracked++
	}
}

func (c *Controller) OnRTTUpdated() {
	if c.rtt == nil {
		return
	}
	r := c.rtt.LatestRTT()
	if r <= 0 {
		return
	}
	c.roundRTTSum += r
	c.roundRTTN++
	if c.roundRTTMin == 0 || r < c.roundRTTMin {
		c.roundRTTMin = r
	}
}

func (c *Controller) OnCongestionEvent(_ int64, ecn bool) {
	if ecn {
		c.roundCE = true
	}
}

func (c *Controller) OnPacketAcked(int64, int) {}

// OnSpuriousLoss takes a loss that was only a late packet back out of the loss model (lossbook.go).
func (c *Controller) OnSpuriousLoss(pn int64) {
	e, ok := c.book.refund(pn)
	if !ok {
		return
	}
	switch int64(e.round) {
	case c.round:
		c.roundLost -= int(e.bytes)
		c.roundAcked += int(e.bytes)
	case c.round - 1:
		if f, ok := c.book.refundPrev(int(e.bytes), c.cfg.MaxLoss); ok {
			c.floor = f
		}
	}
	if e.probe && c.probeLost > 0 {
		c.probeLost--
		c.probeAcked++
	}
}

func (c *Controller) OnPTO(time.Time) { c.book.pto() }

func (c *Controller) SetMaxDatagramSize(size int) {
	if size > 0 {
		c.mss = size
	}
}

func (c *Controller) OnAppLimited(inflight int) {
	c.appLimitedUntil = max(c.delivered+int64(inflight), 1)
}

func (c *Controller) OnAckEvent(e congestion.AckEvent) {
	if c.ring == nil {
		return
	}
	var (
		sample      float64
		sampleFrom  int64 = -1
		sampleAppLt bool
		roundEnded  bool
		resolved    int
	)
	ackedBytes := 0
	if len(e.Acked) > 0 {
		c.book.acked()
	}
	for _, a := range e.Acked {
		p, ok := c.take(a.PacketNumber)
		if !ok {
			if c.wasUntracked(a.PacketNumber) { // sent while the ring was full: counted, but no rate sample
				resolved += a.Bytes
				ackedBytes += a.Bytes
				c.delivered += int64(a.Bytes)
				c.deliveredTime = e.Time
				c.roundAcked += a.Bytes
				c.roundPkts++
			}
			continue
		}
		bytes := int(p.bytes)
		resolved += bytes
		ackedBytes += bytes
		c.delivered += int64(bytes)
		c.deliveredTime = e.Time
		c.firstSentTime = c.at(p.sent)
		c.roundAcked += bytes
		c.roundPkts++
		if p.flags&pktProbe != 0 {
			c.probeAcked++
		}
		if p.delivered >= c.nextRoundDelivered {
			roundEnded = true
		}
		if p.delivered > sampleFrom {
			sendElapsed := time.Duration(p.sent - p.firstSent)
			ackElapsed := e.Time.Sub(c.at(p.deliveredTime))
			interval := max(sendElapsed, ackElapsed)
			if interval > 0 && (c.minRTT == 0 || interval >= c.minRTT/2) {
				sampleFrom = p.delivered
				sample = float64(c.delivered-p.delivered) / interval.Seconds()
				sampleAppLt = p.flags&pktAppLimited != 0
			}
		}
	}
	for _, l := range e.Lost {
		p, ok := c.take(l.PacketNumber)
		probe := ok && p.flags&pktProbe != 0
		if !ok && !c.wasUntracked(l.PacketNumber) {
			continue
		}
		resolved += l.Bytes
		if l.NoCongestion {
			continue
		}
		c.roundLost += l.Bytes
		c.roundPkts++
		if probe {
			c.probeLost++
		}
		c.book.lost(l.PacketNumber, l.Bytes, int(c.round), probe)
	}
	c.inflight = max(e.PriorInFlight-resolved, 0)
	c.updateAckHeight(e.Time, ackedBytes)
	if c.appLimitedUntil > 0 && c.delivered > c.appLimitedUntil {
		c.appLimitedUntil = 0
	}
	if c.rtt != nil {
		if r := c.rtt.LatestRTT(); r > 0 && (c.minRTT == 0 || r <= c.minRTT || e.Time.Sub(c.minRTTStamp) > minRTTWindow) {
			c.minRTT, c.minRTTStamp = r, e.Time
		}
	}
	if sampleFrom >= 0 && sample > 0 && (!sampleAppLt || sample >= c.maxBW()) {
		c.updateBW(sample)
	}
	if roundEnded {
		c.nextRoundDelivered = c.delivered
		c.endRound()
		c.round++
	}
	c.advance(e.Time)
}

func (c *Controller) updateBW(s float64) {
	e := &c.bw[c.round%bwWindow]
	if e.round != c.round || e.bw == 0 {
		*e = bwEntry{round: c.round, bw: s}
		return
	}
	e.bw = math.Max(e.bw, s)
}

// updateAckHeight tracks ACK aggregation as BBRv1 does: an epoch starts when the bytes acknowledged fall behind
// the bandwidth model; while they run ahead of it, the excess is a measure of how bursty the ACKs are.
func (c *Controller) updateAckHeight(now time.Time, acked int) {
	if acked == 0 {
		return
	}
	bw := c.maxBW()
	expected := bw * now.Sub(c.aggEpochStart).Seconds()
	if bw == 0 || c.aggEpochStart.IsZero() || float64(c.aggEpochBytes+acked) <= expected {
		c.aggEpochStart, c.aggEpochBytes = now, acked
		return
	}
	c.aggEpochBytes += acked
	excess := float64(c.aggEpochBytes) - expected
	e := &c.ackHeight[c.round%bwWindow]
	if e.round != c.round {
		*e = bwEntry{round: c.round, bw: excess}
	} else {
		e.bw = math.Max(e.bw, excess)
	}
}

func (c *Controller) maxAckHeight() float64 {
	var m float64
	for _, e := range c.ackHeight {
		if e.round > c.round-bwWindow && e.bw > m {
			m = e.bw
		}
	}
	return m
}

func (c *Controller) maxBW() float64 {
	var m float64
	for _, e := range c.bw {
		if e.round > c.round-bwWindow && e.bw > m {
			m = e.bw
		}
	}
	return m
}

// endRound updates the loss model and responds to congestion, once per round trip.
func (c *Controller) endRound() {
	defer func() {
		c.roundAcked, c.roundLost, c.roundPkts, c.roundRTTSum, c.roundRTTN, c.roundCE = 0, 0, 0, 0, 0, false
		c.roundRTTMin = 0
	}()
	queued, clear := false, false
	if c.roundRTTN > 0 && c.minRTT > 0 {
		// The round's smallest RTT sample is its standing queue: receivers delay ACKs (QUIC's max_ack_delay, up to
		// 25 ms), which inflates the mean and the maximum of a round's samples but not its minimum.
		standing := c.roundRTTMin - c.minRTT
		queued = standing > c.minRTT/4+2*time.Millisecond
		clear = standing <= c.minRTT/8+2*time.Millisecond
	}
	// A queue-free round's loss is the path's, not the bottleneck's. Startup and probe-up rounds are left out: their
	// overshoot is ours. An outage's rounds are not learned, and the round before one is unlearned (lossbook.go).
	eligible := c.roundPkts >= minRoundPackets && clear && c.mode == modeCruise && cycleGains[c.cycle] <= 1
	pathLoss, learn, undo := c.book.judge(c.roundAcked, c.roundLost, eligible, c.cfg.MaxLoss)
	if undo {
		c.floor = c.book.prev.before
	}
	c.floor *= floorDecay
	before := c.floor
	if learn {
		c.floor += floorAlpha * (math.Min(pathLoss, c.cfg.MaxLoss) - c.floor)
	}
	c.book.close(c.roundAcked, c.roundLost, learn, before, c.floor, floorAlpha, false)
	c.pub.publish(c.floor, learn, time.Time{}, time.Time{})
	if queued {
		c.queueRounds++
	} else {
		c.queueRounds = 0
	}
	congested := c.roundCE
	if c.roundPkts >= minRoundPackets && c.roundAcked+c.roundLost > 0 {
		loss := float64(c.roundLost) / float64(c.roundAcked+c.roundLost)
		f := c.floorEff()
		excess := loss > 1.5*f+c.cfg.Margin
		if excess && clear {
			c.excessRounds++
		} else {
			c.excessRounds = 0
		}
		switch {
		case excess && queued && c.cfg.QueueBackoff:
			congested = true
		case loss > c.cfg.MaxLoss+c.cfg.Margin && queued:
			congested = true // past what the sender may ever pay back
		case excess && clear && c.mode == modeCruise && c.excessRounds >= 3:
			// A policer: excess loss with no queue, held. A round with a queue is not one (a policer drops with
			// none), and where a queue stands the floor cannot be learned, so random loss would look like excess.
			congested = true
		}
	}
	if c.cfg.QueueBackoff && c.mode == modeCruise && c.queueRounds >= 3 {
		congested = true // a standing queue of more than a quarter of the min RTT
		c.queueRounds = 0
	}
	if congested && c.lastBackoffRound != c.round {
		c.lastBackoffRound = c.round
		for i := range c.bw {
			c.bw[i].bw *= c.cfg.Beta
		}
		if c.mode == modeStartup {
			c.mode = modeDrain
		}
		c.excessRounds = 0
	}
	if c.mode == modeStartup {
		bw := c.maxBW()
		if bw >= c.fullBW*1.25 {
			c.fullBW, c.fullBWRounds = bw, 0
		} else if c.fullBWRounds++; c.fullBWRounds >= 3 {
			c.mode = modeDrain
		}
	}
}

// advance moves Drain to Cruise and the gain cycle along, and settles the loss probe.
func (c *Controller) advance(now time.Time) {
	if c.mode == modeDrain && c.inflight <= c.bdp(1) {
		c.mode, c.cycle, c.cycleStart = modeCruise, 2, now
	}
	if c.mode != modeCruise || c.minRTT == 0 {
		return
	}
	if now.Sub(c.cycleStart) < c.minRTT {
		return
	}
	c.cycle = (c.cycle + 1) % len(cycleGains)
	c.cycleStart = now
	if c.cycle == 0 {
		c.cycles++
	}
	c.probing = c.cycle == 1 && c.cycles%probeEvery == 0 && c.floorEff() > 0
	c.settleProbe()
}

// settleProbe compares the uncompensated probes' loss with the floor once enough of their packets resolved.
func (c *Controller) settleProbe() {
	n := c.probeAcked + c.probeLost
	f := c.floorEff()
	if f == 0 {
		c.probeAcked, c.probeLost = 0, 0
		return
	}
	if n < 64 || float64(n) < 4/f {
		return
	}
	pl := float64(c.probeLost) / float64(n)
	if pl < f/2 {
		c.floor = pl
	}
	c.probeAcked, c.probeLost = 0, 0
}

func (c *Controller) gain() float64 {
	switch c.mode {
	case modeStartup:
		return startupGain
	case modeDrain:
		return drainGain
	}
	return cycleGains[c.cycle]
}

// compensation is the factor the floor is paid back with (1: none).
func (c *Controller) compensation() float64 {
	if c.cfg.NoCompensation || c.probing {
		return 1
	}
	return 1 / (1 - c.floorEff())
}

func (c *Controller) bdp(gain float64) int {
	bw := c.maxBW()
	if bw == 0 || c.minRTT == 0 {
		return c.initialCwnd
	}
	return int(gain * bw * c.minRTT.Seconds())
}

func (c *Controller) Window() int {
	bw := c.maxBW()
	if bw == 0 || c.minRTT == 0 {
		return max(c.initialCwnd, 4*c.mss)
	}
	g := cwndGain
	if c.mode == modeStartup {
		g = startupGain
	}
	w := float64(c.bdp(g))*c.compensation() + float64(3*c.mss)
	if !c.cfg.NoAckHeight && c.mode != modeStartup {
		w += c.maxAckHeight()
	}
	return max(int(math.Min(w, 1<<30)), 4*c.mss)
}

func (c *Controller) CanSend(inFlight int) bool { return inFlight < c.Window() }

func (c *Controller) PacingRate() float64 {
	bw := c.maxBW()
	var rate float64
	if bw == 0 {
		srtt := 100 * time.Millisecond
		if c.rtt != nil && c.rtt.SmoothedRTT() > 0 {
			srtt = c.rtt.SmoothedRTT()
		}
		rate = startupGain * float64(c.initialCwnd) / srtt.Seconds()
	} else {
		rate = c.gain() * bw * c.compensation()
	}
	return math.Max(rate, float64(4*c.mss))
}
