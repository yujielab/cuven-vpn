package cuventransport

import (
	"math"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// simRTT is the simulation's RTT statistics.
type simRTT struct{ srtt, min, latest time.Duration }

func (r *simRTT) SmoothedRTT() time.Duration { return r.srtt }
func (r *simRTT) MinRTT() time.Duration      { return r.min }
func (r *simRTT) LatestRTT() time.Duration   { return r.latest }

// turboSim is a fluid model of a path for the turbo controller: random loss p, then a drop-tail bottleneck of line
// bytes per second with a queue of queueMax bytes, and a base RTT. Feedback reaches the controller one base RTT
// after the bytes left the sender.
type turboSim struct {
	rate, line, p float64
	base          time.Duration
	queueMax      float64
}

// turboRun is what the second half of a run measured.
type turboRun struct {
	pace     float64 // mean pacing rate, bytes/s
	delivery float64 // mean rate leaving the bottleneck, bytes/s
	overflow float64 // share of the bytes sent that the bottleneck's queue dropped
	sent     float64 // wire bytes sent per byte delivered
	delay    float64 // mean queueing delay, seconds
}

func (s turboSim) run(seconds int) turboRun {
	const step = 5 * time.Millisecond
	turbo := newRomeTurbo(s.rate, func(float64, bool) {})
	rtt := &simRTT{srtt: s.base, min: s.base, latest: s.base}
	now := time.Unix(1_800_000_000, 0)
	turbo.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: 1200})
	type feedback struct {
		at          time.Time
		acked, lost float64
		sample      time.Duration
	}
	var pending []feedback
	var queue, ackedFrac, lostFrac float64
	var r turboRun
	var steps int
	total := time.Duration(seconds) * time.Second
	for t := time.Duration(0); t < total; t += step {
		now = now.Add(step)
		pace := turbo.PacingRate()
		sent := pace * step.Seconds()
		arriving := sent * (1 - s.p)
		in := queue + arriving
		out := min(in, s.line*step.Seconds())
		queue = in - out
		overflow := 0.0
		if queue > s.queueMax {
			overflow, queue = queue-s.queueMax, s.queueMax
		}
		delay := time.Duration(queue / s.line * float64(time.Second))
		pending = append(pending, feedback{at: now.Add(s.base + delay), acked: out, lost: sent - arriving + overflow, sample: s.base + delay})
		for len(pending) > 0 && !pending[0].at.After(now) {
			f := pending[0]
			pending = pending[1:]
			ackedFrac += f.acked
			lostFrac += f.lost
			acked, lost := math.Floor(ackedFrac), math.Floor(lostFrac)
			ackedFrac -= acked
			lostFrac -= lost
			rtt.latest = f.sample
			rtt.srtt = (7*rtt.srtt + f.sample) / 8
			rtt.min = min(rtt.min, f.sample)
			turbo.OnRTTUpdated()
			turbo.OnAckEvent(congestion.AckEvent{Time: now, Acked: []congestion.AckedPacket{{Bytes: int(acked)}},
				Lost: []congestion.LostPacket{{Bytes: int(lost)}}})
		}
		if t >= total/2 {
			steps++
			r.pace += pace
			r.delivery += out / step.Seconds()
			r.overflow += overflow
			r.sent += sent
			r.delay += delay.Seconds()
		}
	}
	r.overflow /= r.sent
	r.sent /= r.delivery * step.Seconds()
	r.pace /= float64(steps)
	r.delivery /= float64(steps)
	r.delay /= float64(steps)
	return r
}

// TestRomeTurboQueueGuard (§9.2): turbo compensates random loss as before, but no longer compensates the loss of its
// own queue. Asked for 3 % more than the line carries (the line rate counts packet headers, R does not), the old
// controller ran away to R/0.8 and kept the queue full; this one stays at the line rate with a short queue.
func TestRomeTurboQueueGuard(t *testing.T) {
	const line = 2_500_000.0 // 20 Mbit/s
	base := 80 * time.Millisecond
	bdp := line * base.Seconds()
	for _, tc := range []struct {
		name string
		sim  turboSim
		// Bounds on the second half of a 60 s run.
		minDelivery, maxOverflow, maxDelay float64
		pace                               [2]float64
	}{
		{"over the line by 3 %", turboSim{rate: 1.03 * line, line: line, base: base, queueMax: bdp},
			0.97 * line, 0.02, 0.025, [2]float64{0.9 * line, 1.1 * line}},
		{"10 % random loss, no bottleneck", turboSim{rate: line, line: 10 * line, p: 0.1, base: base, queueMax: bdp},
			0.89 * line, 0, 0.001, [2]float64{line / 0.9 * 0.99, line / 0.9 * 1.01}},
		{"10 % random loss before the line", turboSim{rate: line, line: line, p: 0.1, base: base, queueMax: bdp},
			0.95 * line, 0.02, 0.025, [2]float64{0.95 * line / 0.9, 1.15 * line / 0.9}},
		{"1 s FIFO, over the line by 3 %", turboSim{rate: 1.03 * line, line: line, base: base, queueMax: line},
			0.97 * line, 0, 0.025, [2]float64{0.9 * line, 1.1 * line}},
	} {
		r := tc.sim.run(60)
		t.Logf("%s: pace %.3f, delivery %.3f of the line, overflow %.2f %%, %.3f sent per delivered, queue %.1f ms",
			tc.name, r.pace/line, r.delivery/line, 100*r.overflow, r.sent, 1000*r.delay)
		if r.delivery < tc.minDelivery || r.overflow > tc.maxOverflow || r.delay > tc.maxDelay ||
			r.pace < tc.pace[0] || r.pace > tc.pace[1] {
			t.Errorf("%s: pace %.0f (want %.0f to %.0f), delivery %.0f (want ≥ %.0f), overflow %.3f (≤ %.3f), queue %.3f s (≤ %.3f)",
				tc.name, r.pace, tc.pace[0], tc.pace[1], r.delivery, tc.minDelivery, r.overflow, tc.maxOverflow, r.delay, tc.maxDelay)
		}
	}
}

// A loss timer's event (losses, no acknowledgement) does not end a turbo round (§9.2), and a round without an RTT
// sample counts as neither queued nor clean.
func TestRomeTurboRounds(t *testing.T) {
	turbo := newRomeTurbo(1<<20, func(float64, bool) {})
	rtt := &simRTT{srtt: 50 * time.Millisecond, min: 50 * time.Millisecond, latest: 50 * time.Millisecond}
	now := time.Unix(1_800_000_000, 0)
	turbo.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: 1200})
	start := turbo.roundStart
	now = now.Add(80 * time.Millisecond)
	turbo.OnAckEvent(congestion.AckEvent{Time: now, Lost: []congestion.LostPacket{{Bytes: 1200}}})
	if turbo.roundStart != start || turbo.roundLost != 1200 {
		t.Fatalf("a loss-only event ended the round (start moved %v, round lost %d)", turbo.roundStart.Sub(start), turbo.roundLost)
	}
	now = now.Add(10 * time.Millisecond)
	turbo.OnAckEvent(congestion.AckEvent{Time: now, Acked: []congestion.AckedPacket{{Bytes: 12000}}}) // no RTT sample
	if turbo.roundStart != now || turbo.cleanAcked != 0 || turbo.cleanLost != 0 || turbo.cap != 0 {
		t.Fatalf("a round without an RTT sample: start %v, clean %d/%d, cap %v", turbo.roundStart.Sub(start), turbo.cleanAcked, turbo.cleanLost, turbo.cap)
	}
}
