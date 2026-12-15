// Package qcap is a queue cap for the QUIC carrier's upload controller (r18, latency under load): a wrapper that
// keeps the controller it wraps (TCP-TERM's loss-tolerant BBRv1) in charge of everything, and only bounds the bytes
// in flight while the path shows a standing queue of the sender's own making.
//
// BBRv1 holds up to one bandwidth-delay product in the bottleneck's queue by design (a window of 2 × BDP, a
// bandwidth filter that keeps the highest sample of ten rounds): 40–50 ms of standing queue on an 80 ms path with
// a deep buffer, which every request sharing the uplink waits behind. The cap is FAST TCP's equilibrium used as a
// ceiling. Once per round trip, from the round's lowest RTT sample r and the path's minimum m:
//
//	queue q = r − m, target T = m/8 (4 ms at least, 20 ms at most)
//	q > T:  cap = B × (m + T) / (m + q), B the most bytes in flight during the round
//	q ≤ T:  cap grows by T/m (at least 1/16) per round, and is dropped once it is above the inner window
//
// The scaling needs no bandwidth estimate and no loss model: whatever share of B is lost or still unacknowledged
// scales with it, so the loss-tolerant controller's compensation is kept. With no queue the cap does not exist and
// the connection is the inner controller's, packet for packet; that includes its start-up and every lossy path
// whose loss is not congestion.
//
// A queue that is not the sender's (a competing flow that fills the buffer) does not drain when the sender backs
// off. The cap gives up when the queue has stayed above twice the target for competeRounds consecutive capped
// rounds, and stays off for a hold that doubles each time (10 s to 80 s), so a delay-bounded flow is never starved
// by a loss-based one for longer than that test takes. The cap is also never below a quarter of the inner window.
//
// Every congestion.Controller method runs on the connection's run loop (patch 19's contract).
package qcap

import (
	"time"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// Config tunes the cap; the zero value takes every default.
type Config struct {
	// TargetDivisor: the target queue is the minimum RTT divided by it (default 8).
	TargetDivisor int
	// MinTarget and MaxTarget bound the target queue (defaults 4 ms and 20 ms).
	MinTarget, MaxTarget time.Duration
	// Futile counts toward giving up every capped round whose queue is still above the target, not only those
	// above twice the target. Without it a queue that cutting cannot drain but that stays under twice the target
	// (ACK aggregation on the return path: every round's lowest RTT sample is late by up to the aggregation's
	// period) makes the cap cut each round down to its floor, and the inner window follows the delivery rate down
	// (simulated, 20 ms aggregation at 80 ms: 3 % of the line). Cuven Rome's cc-qcap sets it.
	Futile bool
}

func (c Config) withDefaults() Config {
	if c.TargetDivisor <= 0 {
		c.TargetDivisor = 8
	}
	if c.MinTarget <= 0 {
		c.MinTarget = 4 * time.Millisecond
	}
	if c.MaxTarget < c.MinTarget {
		c.MaxTarget = max(20*time.Millisecond, c.MinTarget)
	}
	return c
}

const (
	// minRTTBucket: the minimum RTT is the lowest sample of the last two to three buckets (10–15 s), longer than
	// BBRv1's own 10 s minimum-RTT window, so the drain of its PROBE_RTT is always inside.
	minRTTBucket = 5 * time.Second
	// competeRounds consecutive capped rounds with the queue above twice the target: the queue is not ours.
	competeRounds = 8
	// minHold and maxHold bound the time the cap stays off after it gave up.
	minHold = 10 * time.Second
	maxHold = 80 * time.Second
	// minPackets is the least the cap leaves in flight.
	minPackets = 4
	// minRoundSamples: a round with fewer RTT samples does not move the cap.
	minRoundSamples = 4
)

// Stats are the cap's counters, for tests and the lab.
type Stats struct {
	// Rounds counts round trips; Capped those that ended with the cap in place; Engaged the times the cap was put
	// in place; GaveUp the times it was dropped because the queue was not the sender's.
	Rounds, Capped, Engaged, GaveUp uint64
	// Cap is the cap in bytes (0: none); Queue the last round's standing queue; MinRTT the path minimum.
	Cap           int
	Queue, MinRTT time.Duration
}

// Controller is the queue cap around an inner controller.
type Controller struct {
	cfg   Config
	inner congestion.Controller
	pace  congestion.SelfPacing
	rtt   congestion.RTT
	mss   int

	buckets     [3]time.Duration // minimum RTT per bucket; 0: empty
	bucketStart time.Time

	roundStart   time.Time
	roundRTTMin  time.Duration
	roundSamples int
	roundMaxInFl int
	lastRTT      time.Duration

	cap       int  // 0: no cap
	cut       bool // the cap was lowered in the previous round: its effect is not in this round's samples yet
	competing int
	hold      time.Duration
	holdUntil time.Time

	stats Stats
}

var (
	_ congestion.Controller      = (*Controller)(nil)
	_ congestion.SelfPacing      = (*Controller)(nil)
	_ congestion.Resumer         = (*Controller)(nil)
	_ congestion.AppLimitedAware = (*Controller)(nil)
	_ congestion.BypassExcluding = (*Controller)(nil)
)

// Wrap returns inner under the queue cap. A controller that does not pace itself is returned as it is: the cap
// forwards the inner pacer and has none of its own.
func Wrap(inner congestion.Controller, cfg Config) congestion.Controller {
	pace, ok := inner.(congestion.SelfPacing)
	if !ok {
		return inner
	}
	return &Controller{cfg: cfg.withDefaults(), inner: inner, pace: pace}
}

// Inner returns the wrapped controller.
func (c *Controller) Inner() congestion.Controller { return c.inner }

// Stats returns the counters (run loop only, as every method).
func (c *Controller) Stats() Stats {
	s := c.stats
	s.Cap, s.MinRTT = c.cap, c.minRTT()
	return s
}

func (c *Controller) Start(s congestion.State) {
	c.inner.Start(s)
	c.rtt = s.RTT
	c.mss = max(s.MaxDatagramSize, 1200)
	c.buckets, c.bucketStart = [3]time.Duration{}, s.Now
	c.roundStart, c.roundRTTMin, c.roundSamples, c.roundMaxInFl, c.lastRTT = s.Now, 0, 0, 0, 0
	c.cap, c.cut, c.competing, c.hold, c.holdUntil = 0, false, 0, 0, time.Time{}
	c.stats = Stats{}
}

func (c *Controller) minRTT() time.Duration {
	var m time.Duration
	for _, b := range c.buckets {
		if b > 0 && (m == 0 || b < m) {
			m = b
		}
	}
	return m
}

func (c *Controller) target(m time.Duration) time.Duration {
	return min(max(m/time.Duration(c.cfg.TargetDivisor), c.cfg.MinTarget), c.cfg.MaxTarget)
}

func (c *Controller) OnPacketSent(p congestion.SentPacket) {
	c.inner.OnPacketSent(p)
	if p.AckEliciting {
		c.roundMaxInFl = max(c.roundMaxInFl, p.PriorInFlight+p.Bytes)
	}
}

func (c *Controller) OnRTTUpdated() {
	c.inner.OnRTTUpdated()
	if c.rtt == nil {
		return
	}
	r := c.rtt.LatestRTT()
	if r <= 0 {
		return
	}
	c.lastRTT = r
	c.roundSamples++
	if c.roundRTTMin == 0 || r < c.roundRTTMin {
		c.roundRTTMin = r
	}
	if c.buckets[0] == 0 || r < c.buckets[0] {
		c.buckets[0] = r
	}
}

func (c *Controller) OnAckEvent(e congestion.AckEvent) {
	c.inner.OnAckEvent(e)
	if e.Time.Sub(c.bucketStart) >= minRTTBucket {
		c.buckets[2], c.buckets[1], c.buckets[0] = c.buckets[1], c.buckets[0], 0
		c.bucketStart = e.Time
	}
	m := c.minRTT()
	if m <= 0 {
		return
	}
	// A round is one round trip as the path is now (the last sample, queue included): what was sent in it has been
	// acknowledged by its end.
	if e.Time.Sub(c.roundStart) >= max(m, c.lastRTT) {
		c.endRound(e.Time, m)
	}
}

func (c *Controller) endRound(now time.Time, m time.Duration) {
	c.stats.Rounds++
	defer func() {
		c.roundStart, c.roundRTTMin, c.roundSamples, c.roundMaxInFl = now, 0, 0, 0
		if c.cap > 0 {
			c.stats.Capped++
		}
	}()
	if c.roundSamples < minRoundSamples || c.roundRTTMin <= 0 {
		c.cut = false
		return
	}
	t := c.target(m)
	q := max(c.roundRTTMin-m, 0)
	c.stats.Queue = q
	inner := c.inner.Window()
	floor := max(minPackets*c.mss, inner/4)
	switch {
	case q > t && c.cut:
		// The previous round's cut is not in these samples yet (they were sent before it): wait one round.
		c.cut = false
		if c.cap > 0 && (q > 2*t || c.cfg.Futile) {
			c.competing++
		}
	case q > t && now.Before(c.holdUntil):
		// The queue was found not to be ours: the inner controller alone until the hold ends.
	case q > t:
		b := c.roundMaxInFl
		if c.cap > 0 {
			b = min(b, c.cap)
		}
		if b <= 0 {
			return
		}
		next := int(float64(b) * float64(m+t) / float64(m+q))
		next = max(next, floor)
		if c.cap == 0 {
			if next >= inner {
				return
			}
			c.stats.Engaged++
			c.competing = 0
		} else if q > 2*t || c.cfg.Futile {
			c.competing++
		}
		c.cap, c.cut = next, true
		if c.competing >= competeRounds {
			// Capped rounds did not drain it: a competing flow's queue. Give the window back and stay off.
			c.cap, c.cut, c.competing = 0, false, 0
			c.hold = min(max(2*c.hold, minHold), maxHold)
			c.holdUntil = now.Add(c.hold)
			c.stats.GaveUp++
		}
	default:
		c.cut, c.competing = false, 0
		if c.cap == 0 {
			if c.hold > 0 && !now.Before(c.holdUntil) {
				c.hold = 0 // a round without a queue after the hold: start over at the shortest one
			}
			return
		}
		growth := max(float64(t)/float64(m), 1.0/16)
		c.cap = max(c.cap+int(float64(c.cap)*growth), c.cap+c.mss)
		if c.cap >= inner {
			c.cap = 0
		}
	}
}

func (c *Controller) Window() int {
	w := c.inner.Window()
	if c.cap > 0 {
		return max(min(w, c.cap), 1)
	}
	return w
}

func (c *Controller) CanSend(inFlight int) bool {
	if c.cap > 0 && inFlight >= c.cap {
		return false
	}
	return c.inner.CanSend(inFlight)
}

func (c *Controller) PacingRate() float64                  { return c.inner.PacingRate() }
func (c *Controller) TimeUntilSend() time.Time             { return c.pace.TimeUntilSend() }
func (c *Controller) HasPacingBudget(now time.Time) bool   { return c.pace.HasPacingBudget(now) }
func (c *Controller) OnCongestionEvent(pn int64, ecn bool) { c.inner.OnCongestionEvent(pn, ecn) }
func (c *Controller) OnPacketAcked(pn int64, prior int)    { c.inner.OnPacketAcked(pn, prior) }
func (c *Controller) OnSpuriousLoss(pn int64)              { c.inner.OnSpuriousLoss(pn) }
func (c *Controller) OnPTO(now time.Time)                  { c.inner.OnPTO(now) }

func (c *Controller) SetMaxDatagramSize(size int) {
	c.inner.SetMaxDatagramSize(size)
	if size > 0 {
		c.mss = size
	}
}

// Resume forwards careful resume (LOSSY-5), as patch 19 asks of a wrapper.
func (c *Controller) Resume(cwnd int, rtt time.Duration) {
	if r, ok := c.inner.(congestion.Resumer); ok {
		r.Resume(cwnd, rtt)
	}
}

func (c *Controller) OnAppLimited(bytesInFlight int) {
	if a, ok := c.inner.(congestion.AppLimitedAware); ok {
		a.OnAppLimited(bytesInFlight)
	}
}

func (c *Controller) ExcludesBypass() bool {
	b, ok := c.inner.(congestion.BypassExcluding)
	return ok && b.ExcludesBypass()
}

// SetAmbientLoss and AmbientLoss forward the loss-tolerant controller's outside loss measure (losstol's
// AmbientLossSetter), so the FEC egress keeps feeding it through the cap.
func (c *Controller) SetAmbientLoss(p float64) {
	if a, ok := c.inner.(interface{ SetAmbientLoss(float64) }); ok {
		a.SetAmbientLoss(p)
	}
}

func (c *Controller) AmbientLoss() float64 {
	if a, ok := c.inner.(interface{ AmbientLoss() float64 }); ok {
		return a.AmbientLoss()
	}
	return 0
}

// NotifyFloor is the inner sender's (losstol.FloorNotifier); ok is false when it has none.
func (c *Controller) NotifyFloor(fn func(losstol.FloorSample)) (ok bool) {
	if f, is := c.inner.(losstol.FloorNotifier); is {
		f.NotifyFloor(fn)
		return true
	}
	return false
}

// RawFloor is the inner sender's (losstol.FloorSource), if it has one; ok is false otherwise.
func (c *Controller) RawFloor() (s losstol.FloorSample, ok bool) {
	if f, is := c.inner.(losstol.FloorSource); is {
		return f.RawFloor(), true
	}
	return s, false
}
