package bbr3

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// fadeLink is a one-flow packet simulation of the QUIC adapter (policer model included): a bottleneck of rate
// bytes/s with a FIFO of buffer bytes, owd each way, random loss loss(t) before the bottleneck, and optionally a
// token-bucket policer of policeRate bytes/s (burst one BDP) in front of it. ACK-driven loss detection by packet
// threshold (3), as QUIC's.
type fadeLink struct {
	rate       float64
	buffer     int
	owd        time.Duration
	loss       func(t time.Duration) float64
	policeRate float64
}

// run returns the bytes delivered in each second of dur.
func (l fadeLink) run(seed uint64, dur time.Duration) []float64 {
	const size = 1200
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	start := time.Unix(1000, 0)
	now := start
	rtt := &fakeRTT{}
	ctrl := &QUIC{rng: rand.New(rand.NewPCG(seed, 7))}
	ctrl.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: size})
	type ack struct {
		at time.Time
		pn int64
	}
	var (
		acks       []ack
		sent       = map[int64]time.Time{}
		order      []int64 // packet numbers in flight, ascending
		inflight   int
		pn         int64
		nextSend   = now
		lastDepart = now
		queued     []time.Time
		perSec     = make([]float64, int(dur/time.Second)+1)
		tokens     = l.policeRate * (2 * l.owd).Seconds()
		lastToken  = now
	)
	bdpBurst := tokens
	for now.Sub(start) < dur {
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
			ev := congestion.AckEvent{Time: now, PriorInFlight: inflight,
				Acked: []congestion.AckedPacket{{PacketNumber: a.pn, Bytes: size}}}
			delete(sent, a.pn)
			inflight -= size
			perSec[int(now.Sub(start)/time.Second)] += size
			keep := order[:0]
			for _, q := range order {
				switch {
				case q == a.pn:
				case q < a.pn-3:
					if _, live := sent[q]; live {
						delete(sent, q)
						inflight -= size
						ctrl.OnCongestionEvent(q, false)
						ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: q, Bytes: size})
					}
				default:
					if _, live := sent[q]; live {
						keep = append(keep, q)
					}
				}
			}
			order = keep
			ctrl.OnPacketAcked(a.pn, ev.PriorInFlight)
			ctrl.OnAckEvent(ev)
			continue
		}
		now = nextSend
		if !ctrl.CanSend(inflight) {
			if len(acks) == 0 {
				// Nothing to acknowledge: a timeout declares everything in flight lost.
				now = now.Add(max(2*rtt.smoothed, 200*time.Millisecond))
				ev := congestion.AckEvent{Time: now, PriorInFlight: inflight}
				for _, q := range order {
					if _, live := sent[q]; live {
						delete(sent, q)
						ctrl.OnCongestionEvent(q, false)
						ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: q, Bytes: size})
					}
				}
				order, inflight = order[:0], 0
				ctrl.OnAckEvent(ev)
				nextSend = now
				continue
			}
			nextSend = acks[0].at
			continue
		}
		ctrl.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: size, PriorInFlight: inflight,
			AckEliciting: true})
		sent[pn] = now
		order = append(order, pn)
		inflight += size
		rate := ctrl.PacingRate()
		nextSend = now.Add(time.Duration(float64(size) / rate * float64(time.Second)))
		for len(queued) > 0 && !queued[0].After(now.Add(l.owd)) {
			queued = queued[1:]
		}
		pass := rng.Float64() >= l.loss(now.Sub(start))
		if pass && l.policeRate > 0 {
			tokens = math.Min(bdpBurst, tokens+l.policeRate*now.Sub(lastToken).Seconds())
			lastToken = now
			if tokens >= size {
				tokens -= size
			} else {
				pass = false
			}
		}
		if pass && len(queued)*size < l.buffer {
			d := lastDepart
			if d.Before(now.Add(l.owd)) {
				d = now.Add(l.owd)
			}
			d = d.Add(time.Duration(float64(size) / l.rate * float64(time.Second)))
			lastDepart = d
			queued = append(queued, d)
			acks = append(acks, ack{at: d.Add(l.owd), pn: pn})
		}
		pn++
	}
	return perSec
}

func sum(xs []float64) float64 {
	s := 0.0
	for _, x := range xs {
		s += x
	}
	return s
}

// meanCI is the mean and a 95 % confidence half-width (t, n−1 degrees of freedom; n ≤ 10).
func meanCI(xs []float64) (float64, float64) {
	n := float64(len(xs))
	m := sum(xs) / n
	v := 0.0
	for _, x := range xs {
		v += (x - m) * (x - m)
	}
	t := [...]float64{0, 12.71, 4.30, 3.18, 2.78, 2.57, 2.45, 2.36, 2.31, 2.26}[len(xs)-1]
	return m, t * math.Sqrt(v/(n-1)/n)
}

// The R3 cells: a deep fade (98 % loss for 3 s at 20 Mbit/s, 80 ms, 1 BDP buffer) then recovery; the clean path;
// and a 1 MB/s token-bucket policer. Goodput in Mbit/s, n seeds per arm, PolicerFadeGuard off and on.
func abFade(t *testing.T, n int) (fadeOff, fadeOn, cleanOff, cleanOn, polOff, polOn []float64) {
	t.Helper()
	const rate = 2.5e6
	fade := fadeLink{rate: rate, buffer: 166 * 1200, owd: 40 * time.Millisecond, loss: func(d time.Duration) float64 {
		if d >= 8*time.Second && d < 11*time.Second {
			return 0.98
		}
		return 0
	}}
	clean := fadeLink{rate: rate, buffer: 166 * 1200, owd: 40 * time.Millisecond, loss: func(time.Duration) float64 { return 0 }}
	policed := clean
	policed.policeRate = 1e6
	mbit := func(b float64, secs float64) float64 { return b * 8 / secs / 1e6 }
	saved := PolicerFadeGuard
	t.Cleanup(func() { PolicerFadeGuard = saved })
	for seed := range uint64(n) {
		for _, on := range []bool{false, true} {
			PolicerFadeGuard = on
			f := fade.run(seed+1, 20*time.Second)
			c := clean.run(seed+1, 20*time.Second)
			p := policed.run(seed+1, 20*time.Second)
			after := mbit(sum(f[11:16]), 5) // the 5 s after the fade ends
			cl := mbit(sum(c[2:20]), 18)
			po := mbit(sum(p[2:20]), 18)
			if on {
				fadeOn, cleanOn, polOn = append(fadeOn, after), append(cleanOn, cl), append(polOn, po)
			} else {
				fadeOff, cleanOff, polOff = append(fadeOff, after), append(cleanOff, cl), append(polOff, po)
			}
		}
	}
	return
}

// TestPolicerFadeAB logs the A/B (guard off and on, n = 10) and fails if the guard changes the clean path.
func TestPolicerFadeAB(t *testing.T) {
	fadeOff, fadeOn, cleanOff, cleanOn, polOff, polOn := abFade(t, 10)
	t.Logf("fade per seed off %.1f", fadeOff)
	t.Logf("fade per seed on  %.1f", fadeOn)
	for _, row := range []struct {
		name    string
		off, on []float64
	}{{"fade, 5 s after", fadeOff, fadeOn}, {"clean", cleanOff, cleanOn}, {"policer 8 Mbit/s", polOff, polOn}} {
		mo, co := meanCI(row.off)
		mn, cn := meanCI(row.on)
		t.Logf("%-18s off %.2f ± %.2f  on %.2f ± %.2f Mbit/s (n=%d)", row.name, mo, co, mn, cn, len(row.on))
	}
	for i := range cleanOff {
		if cleanOn[i] != cleanOff[i] {
			t.Errorf("clean path changed by the guard: seed %d %.3f → %.3f", i+1, cleanOff[i], cleanOn[i])
		}
	}
}

// R3 final audit P2: after a deep fade the connection is not left capped near nothing: every seed delivers at
// least 8 Mbit/s in the 5 s after the fade on a 20 Mbit/s path (without the guard, 3 seeds of 10 stall near 0).
func TestPolicerNoStallAfterFade(t *testing.T) {
	_, fadeOn, _, _, _, _ := abFade(t, 10)
	for i, g := range fadeOn {
		if g < 8 {
			t.Errorf("seed %d: %.2f Mbit/s in the 5 s after the fade", i+1, g)
		}
	}
}

// The policer model alone: two nearly empty lossy intervals (a fade) set no cap, and a cap is never under
// policerMinRate.
func TestPolicerFadeIsNotAPolicer(t *testing.T) {
	var p policer
	now := time.Unix(1000, 0)
	minRTT := 80 * time.Millisecond
	p.observe(now, 0, 0, minRTT)
	for range 3 {
		now = now.Add(400 * time.Millisecond)
		p.observe(now, 1200, 30*1200, minRTT) // 3 kB/s delivered, 96 % lost
	}
	if r := p.cap(2.5e6); r < policerMinRate {
		t.Fatalf("a fade capped pacing at %.0f B/s", r)
	}
	p.capRate = 100 // a cap however it came to be is never under the floor
	if r := p.cap(2.5e6); r < policerMinRate {
		t.Fatalf("cap %.0f B/s under the floor", r)
	}
}
