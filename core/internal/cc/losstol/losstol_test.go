package losstol

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

type simRTT struct{ latest, min, smoothed time.Duration }

func (r *simRTT) SmoothedRTT() time.Duration { return r.smoothed }
func (r *simRTT) MinRTT() time.Duration      { return r.min }
func (r *simRTT) LatestRTT() time.Duration   { return r.latest }

// simulate runs one bulk flow through a bottleneck of rate bytes/s with a FIFO of buffer bytes, a one-way delay of
// owd each way, and random loss p before the bottleneck. It returns goodput in bytes/s.
func simulate(t *testing.T, ctrl congestion.Controller, rate float64, buffer int, owd time.Duration, p float64,
	dur time.Duration) float64 {
	return simulateJitter(t, ctrl, rate, buffer, owd, p, dur, 0)
}

// simulateJitter is simulate with each ACK delayed by a uniform 0..jitter (a receiver's delayed ACKs: QUIC's
// max_ack_delay is 25 ms). ACKs stay in order.
func simulateJitter(t *testing.T, ctrl congestion.Controller, rate float64, buffer int, owd time.Duration, p float64,
	dur time.Duration, jitter time.Duration) float64 {
	t.Helper()
	const size = 1200
	rng := rand.New(rand.NewPCG(1, 2))
	start := time.Unix(1000, 0)
	now := start
	rtt := &simRTT{}
	ctrl.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: size})
	type ack struct {
		at time.Time
		pn int64
	}
	var (
		acks       []ack
		sent       = map[int64]time.Time{}
		inflight   int
		pn         int64
		nextSend   = now
		lastDepart = now
		delivered  int
		queued     []time.Time // departure times of packets in the bottleneck
	)
	for now.Sub(start) < dur {
		// Next event: an ACK or a send.
		if len(acks) > 0 && !acks[0].at.After(nextSend) {
			a := acks[0]
			acks = acks[1:]
			now = a.at
			s, ok := sent[a.pn]
			if !ok {
				continue
			}
			r := now.Sub(s)
			rtt.latest = r
			if rtt.min == 0 || r < rtt.min {
				rtt.min = r
			}
			if rtt.smoothed == 0 {
				rtt.smoothed = r
			} else {
				rtt.smoothed = (7*rtt.smoothed + r) / 8
			}
			ctrl.OnRTTUpdated()
			ev := congestion.AckEvent{Time: now, PriorInFlight: inflight, Acked: []congestion.AckedPacket{{PacketNumber: a.pn, Bytes: size}}}
			delete(sent, a.pn)
			inflight -= size
			delivered += size
			for q, ts := range sent {
				if q < a.pn-3 {
					_ = ts
					delete(sent, q)
					inflight -= size
					ctrl.OnCongestionEvent(q, false)
					ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: q, Bytes: size})
				}
			}
			ctrl.OnPacketAcked(a.pn, ev.PriorInFlight)
			ctrl.OnAckEvent(ev)
			continue
		}
		now = nextSend
		if !ctrl.CanSend(inflight) {
			if len(acks) == 0 {
				t.Fatal("stalled: window closed with nothing in flight to acknowledge")
			}
			nextSend = acks[0].at
			continue
		}
		ctrl.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: size, PriorInFlight: inflight, AckEliciting: true})
		sent[pn] = now
		inflight += size
		nextSend = now.Add(time.Duration(float64(size) / ctrl.PacingRate() * float64(time.Second)))
		for len(queued) > 0 && !queued[0].After(now.Add(owd)) {
			queued = queued[1:]
		}
		if rng.Float64() >= p && len(queued)*size < buffer {
			d := lastDepart
			if d.Before(now.Add(owd)) {
				d = now.Add(owd)
			}
			d = d.Add(time.Duration(float64(size) / rate * float64(time.Second)))
			lastDepart = d
			queued = append(queued, d)
			at := d.Add(owd)
			if jitter > 0 {
				at = at.Add(time.Duration(rng.Int64N(int64(jitter))))
			}
			if n := len(acks); n > 0 && at.Before(acks[n-1].at) {
				at = acks[n-1].at
			}
			acks = append(acks, ack{at: at, pn: pn})
		}
		pn++
	}
	return float64(delivered) / dur.Seconds()
}

func TestRandomLossGoodput(t *testing.T) {
	const rate = 2.5e6 // 20 Mbit/s
	for _, p := range []float64{0, 0.01, 0.03, 0.10} {
		c := New(Config{})
		got := simulate(t, c, rate, 64*1200, 40*time.Millisecond, p, 30*time.Second)
		t.Logf("loss %.0f%%: goodput %.1f%% of the bottleneck, floor %.3f", p*100, got/rate*100, c.AmbientLoss())
		if got < 0.6*rate*(1-p) {
			t.Errorf("loss %.0f%%: goodput %.0f B/s, want ≥ 60%% of %.0f", p*100, got, rate*(1-p))
		}
	}
}

func TestNoLossDoesNotCompensate(t *testing.T) {
	c := New(Config{})
	simulate(t, c, 2.5e6, 64*1200, 40*time.Millisecond, 0, 10*time.Second)
	if f := c.AmbientLoss(); f != 0 {
		t.Errorf("clean path: floor %.4f, want 0", f)
	}
}

// A shallow buffer drops our own overshoot: the floor must not learn it as random loss and pin the rate above the
// bottleneck.
func TestShallowBufferNoRunaway(t *testing.T) {
	const rate = 2.5e6
	c := New(Config{})
	got := simulate(t, c, rate, 6*1200, 40*time.Millisecond, 0, 30*time.Second)
	t.Logf("shallow buffer: goodput %.1f%%, floor %.3f", got/rate*100, c.AmbientLoss())
	if f := c.AmbientLoss(); f > 0.05 {
		t.Errorf("shallow buffer: floor %.3f, want ≤ 0.05", f)
	}
	if got < 0.6*rate {
		t.Errorf("shallow buffer: goodput %.0f B/s", got)
	}
}

// Delayed ACKs (QUIC's max_ack_delay, 25 ms) inflate a round's mean and maximum RTT but not its minimum: the floor
// must still be learned, or the controller backs off on every random loss (shield's lossy A/B, 2026-12-07: 30 %
// under BBRv1; this cell fell to 7.6 % before the standing-queue fix).
func TestRandomLossWithACKJitter(t *testing.T) {
	const rate = 2.5e6
	for _, p := range []float64{0.03, 0.10} {
		c := New(Config{})
		got := simulateJitter(t, c, rate, 128*1200, 40*time.Millisecond, p, 30*time.Second, 25*time.Millisecond)
		if got < 0.85*rate {
			t.Errorf("loss %.0f%% with 25 ms ACK jitter: %.1f%% of the bottleneck, want ≥ 85%%", p*100, got/rate*100)
		}
	}
}
