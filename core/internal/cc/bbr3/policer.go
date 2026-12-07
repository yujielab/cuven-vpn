package bbr3

import (
	"math"
	"time"
)

// LOSSY-3 (DESIGN19 §2.1; Solomon push): a token-bucket policer model in front of BBRv3. BBRv3 answers a policer
// only through inflight_hi and keeps probing into the bucket: the E6 policer cell measured it at about half the
// policed rate. Like Linux tcp_bbr's long-term sampling:
//   - Two consecutive sampling intervals, each with at least policerLoss of its packets lost, whose delivery rates
//     agree within an eighth, are taken as a policer.
//   - The pacing rate is then capped at their mean for policerRounds round trips.
//   - The next sample decides again.
// Pacing only: the controller's own model is untouched.

// PolicerModel is the switch (on by default in the push).
var PolicerModel = true

// PolicerFadeGuard (R3 final audit P2) keeps a deep fade from passing for a policer. Two nearly empty lossy intervals
// (a fade: almost nothing delivered) agree within policerFloor, so the model capped pacing near 0–500 B/s for
// policerRounds round trips and the connection stalled for seconds after the fade. With the guard:
//   - a rate under policerMinRate is never taken as a policer (no token bucket that slow is worth modelling; the
//     controller's own loss response handles it), and a cap is never under it;
//   - recovery: while capped, every policerProbeEvery-th sampling interval paces at policerProbeGain × the cap; if
//     it delivers more than policerRelease × the cap without policer-level loss, the bucket is gone and the cap is
//     released. A real policer drops the probe's excess, and the cap holds.
var PolicerFadeGuard = true

const (
	policerLoss   = 0.20 // share of the interval's bytes lost
	policerAgree  = 0.125
	policerFloor  = 500.0 // bytes/s: rates closer than this always agree (Linux: 4 kbit/s)
	policerRounds = 48

	policerMinRate    = 12_500.0 // bytes/s (100 kbit/s)
	policerProbeEvery = 4
	policerProbeGain  = 1.25
	policerRelease    = 1.1
)

type policer struct {
	start           time.Time
	delivered, lost int
	prevRate        float64 // the last lossy interval's rate; 0: none
	capRate         float64 // bytes/s; 0: not policed
	capUntil        time.Time
	// PolicerFadeGuard's recovery probe: capped intervals counted since the cap; probing is the current one.
	cappedIntervals int
	probing         bool
}

// observe adds one ACK event's bytes at now with the path's minimum RTT.
func (p *policer) observe(now time.Time, delivered, lost int, minRTT time.Duration) {
	if !PolicerModel {
		p.capRate = 0
		return
	}
	if p.start.IsZero() {
		p.start = now
	}
	p.delivered += delivered
	p.lost += lost
	interval := max(4*minRTT, 200*time.Millisecond)
	d := now.Sub(p.start)
	if d < interval {
		return
	}
	rate := float64(p.delivered) / d.Seconds()
	lossy := p.lost > 0 && float64(p.lost) >= policerLoss*float64(p.lost+p.delivered)
	if PolicerFadeGuard && p.capRate > 0 {
		if p.probing && !lossy && rate > policerRelease*p.capRate {
			p.capRate, p.capUntil = 0, time.Time{} // the probe got through: no bucket any more
		}
		p.cappedIntervals++
		p.probing = p.capRate > 0 && p.cappedIntervals%policerProbeEvery == 0
	}
	switch {
	case !lossy:
		p.prevRate = 0
	case PolicerFadeGuard && rate < policerMinRate:
		p.prevRate = 0 // a fade, not a token bucket
	case p.prevRate > 0 && math.Abs(rate-p.prevRate) <= max(policerAgree*p.prevRate, policerFloor):
		p.capRate = (rate + p.prevRate) / 2
		p.capUntil = now.Add(time.Duration(policerRounds) * max(minRTT, 10*time.Millisecond))
		p.prevRate = 0
		p.cappedIntervals, p.probing = 0, false
	default:
		p.prevRate = rate
	}
	if !p.capUntil.IsZero() && now.After(p.capUntil) {
		p.capRate, p.capUntil = 0, time.Time{}
	}
	if p.capRate == 0 {
		p.probing = false
	}
	p.start, p.delivered, p.lost = now, 0, 0
}

// cap limits rate to the policed rate while one is held.
func (p *policer) cap(rate float64) float64 {
	c := p.capRate
	if c <= 0 {
		return rate
	}
	if PolicerFadeGuard {
		c = max(c, policerMinRate)
		if p.probing {
			c *= policerProbeGain
		}
	}
	return min(rate, c)
}
