package losstol

import "time"

// pacer is BBRv1's pacer (quic-go's internal/congestion/bbr/pacer.go) at a rate the controller names: a token bucket
// whose burst is 4 ms of the rate or 10 packets, whichever is larger. The connection's own token bucket bursts only
// about 2 ms of the rate, which a busy event loop (a userspace proxy, a gVisor stack) can turn into a rate ceiling;
// the loss-tolerant controllers pace themselves the way the BBRv1 they are measured against does.
type pacer struct {
	budget   float64 // bytes, at last
	last     time.Time
	mss      int
	rateFunc func() float64
}

const (
	pacerBurstPackets = 10
	pacerBurstDelay   = 4 * time.Millisecond
	pacerMinDelay     = time.Millisecond
)

func (p *pacer) maxBurst() float64 {
	return max(p.rateFunc()*pacerBurstDelay.Seconds(), float64(pacerBurstPackets*p.mss))
}

func (p *pacer) budgetAt(now time.Time) float64 {
	if p.last.IsZero() {
		return p.maxBurst()
	}
	b := p.budget
	if d := now.Sub(p.last); d > 0 {
		b += p.rateFunc() * d.Seconds()
	}
	return min(b, p.maxBurst())
}

func (p *pacer) sent(now time.Time, size int) {
	p.budget = max(p.budgetAt(now)-float64(size), 0)
	p.last = now
}

func (p *pacer) timeUntilSend() time.Time {
	if p.last.IsZero() || p.budget >= float64(p.mss) {
		return time.Time{}
	}
	rate := p.rateFunc()
	if rate <= 0 {
		return p.last.Add(pacerMinDelay)
	}
	d := time.Duration((float64(p.mss) - p.budget) / rate * float64(time.Second))
	return p.last.Add(max(pacerMinDelay, d+1))
}

func (p *pacer) hasBudget(now time.Time) bool { return p.budgetAt(now) >= float64(p.mss) }
