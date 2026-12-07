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

const (
	policerLoss   = 0.20 // share of the interval's bytes lost
	policerAgree  = 0.125
	policerFloor  = 500.0 // bytes/s: rates closer than this always agree (Linux: 4 kbit/s)
	policerRounds = 48
)

type policer struct {
	start           time.Time
	delivered, lost int
	prevRate        float64 // the last lossy interval's rate; 0: none
	capRate         float64 // bytes/s; 0: not policed
	capUntil        time.Time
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
	switch {
	case !lossy:
		p.prevRate = 0
	case p.prevRate > 0 && math.Abs(rate-p.prevRate) <= max(policerAgree*p.prevRate, policerFloor):
		p.capRate = (rate + p.prevRate) / 2
		p.capUntil = now.Add(time.Duration(policerRounds) * max(minRTT, 10*time.Millisecond))
		p.prevRate = 0
	default:
		p.prevRate = rate
	}
	if !p.capUntil.IsZero() && now.After(p.capUntil) {
		p.capRate, p.capUntil = 0, time.Time{}
	}
	p.start, p.delivered, p.lost = now, 0, 0
}

// cap limits rate to the policed rate while one is held.
func (p *policer) cap(rate float64) float64 {
	if p.capRate > 0 && rate > p.capRate {
		return p.capRate
	}
	return rate
}
