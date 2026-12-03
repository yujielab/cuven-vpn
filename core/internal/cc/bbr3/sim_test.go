package bbr3

import (
	"math/rand/v2"
	"time"
)

// link is a deterministic, packet-level bottleneck for the tests: a sender with data (always, at appRate, or in
// bursts of burst bytes every period), a drop-tail queue at rate bytes per second, a one-way delay each way, seeded
// random loss, optional ECN CE marking above ceAbove queued bytes, and acknowledgements that cover every ackEvery
// arrived packets or wait at most ackDelay (one ACK per packet when ackEvery ≤ 1). The sender detects loss as QUIC
// does (RFC 9002: three packets, or 9/8 of the smoothed RTT, behind an acknowledged one). Simplified: a PTO declares
// everything outstanding lost at once (QUIC would send probes first).
type link struct {
	rate       float64 // Bytes per second.
	delay      time.Duration
	queueBytes float64
	loss       float64
	mss        int

	appRate  float64 // Bytes per second the application offers; 0 with no bursts is a bulk sender.
	burst    float64 // Bytes offered every period (on/off traffic).
	period   time.Duration
	ackEvery int
	ackDelay time.Duration
	ceAbove  float64 // Queued bytes above which a packet is marked CE; 0 is no ECN.
}

// traceEvent is one recorded transport event: what a replay feeds the controller.
type traceEvent struct {
	Kind        byte
	At          time.Time
	PN          uint64 // evSend.
	Size        int    // evSend.
	InFlight    int    // Before the packet (evSend) or after the event.
	Acked, Lost []uint64
	RTT         time.Duration
	ECNCE       int `json:",omitempty"`
}

const (
	evSend byte = iota
	evAck
	evPTO
)

type flight struct {
	pn     uint64
	sent   time.Time
	size   int
	state  PacketState
	lostAt bool // Dropped on the path.
	ce     bool
	arrive time.Time // Back at the sender, had it been acknowledged at once.
}

// simStats is what a run measured.
type simStats struct {
	delivered    float64 // Bytes acknowledged after warmup.
	offered      float64 // Bytes offered in bursts after warmup.
	rttSum       time.Duration
	rttN         int
	modes        map[Mode]int
	transitions  [][2]Mode
	probeRTTs    int
	idleRestarts int
	zeroPacing   int
	invariantErr error
	events       []traceEvent // Recorded events, when record is set.
}

// run drives c over l for dur; warmup is excluded from the throughput and RTT figures.
func (l link) run(c *Controller, seed uint64, start time.Time, dur, warmup time.Duration, record bool) simStats {
	r := rand.New(rand.NewPCG(seed, 0xbb3))
	st := simStats{modes: map[Mode]int{}}
	now := start
	end := start.Add(dur)
	app := l.appRate > 0 || l.burst > 0
	var (
		pn          uint64
		inflight    int
		out         []*flight // Outstanding, in packet-number (and arrival) order.
		linkFree    = start
		nextSend    = start
		appCredit   float64
		lastApp     = start
		nextBurst   = start
		largestAck  uint64
		srtt        time.Duration
		lastAckTime = start
		prevMode    = c.Mode()
	)
	ackEvery := max(l.ackEvery, 1)
	ptoAfter := func() time.Duration {
		if srtt == 0 {
			return time.Second
		}
		return 3 * srtt
	}
	for now.Before(end) {
		// The application's offer.
		if l.appRate > 0 {
			appCredit = min(appCredit+l.appRate*now.Sub(lastApp).Seconds(), float64(64*l.mss))
			lastApp = now
		}
		for l.burst > 0 && !nextBurst.After(now) {
			appCredit += l.burst
			if nextBurst.Sub(start) >= warmup {
				st.offered += l.burst
			}
			nextBurst = nextBurst.Add(l.period)
		}
		// The next ACK: when ackEvery delivered packets have arrived, or the first has waited ackDelay.
		next := end
		var pending []*flight
		for _, f := range out {
			if !f.lostAt {
				pending = append(pending, f)
				if len(pending) == ackEvery {
					break
				}
			}
		}
		ackAt := end
		if len(pending) > 0 {
			if len(pending) == ackEvery {
				ackAt = pending[ackEvery-1].arrive
			}
			if ackEvery > 1 {
				if t := pending[0].arrive.Add(l.ackDelay); t.Before(ackAt) {
					ackAt = t
				}
			}
		}
		if ackAt.Before(next) {
			next = ackAt
		}
		canSend := c.CanSend(inflight)
		if app && appCredit < float64(l.mss) {
			canSend = false
			if inflight < c.Window() {
				c.SetAppLimited(inflight)
			}
			wake := end
			if l.appRate > 0 {
				wake = now.Add(max(time.Duration((float64(l.mss)-appCredit)/l.appRate*float64(time.Second)), time.Microsecond))
			}
			if l.burst > 0 && nextBurst.Before(wake) {
				wake = nextBurst
			}
			if wake.Before(next) {
				next = wake
			}
		}
		if canSend {
			t := nextSend
			if t.Before(now) {
				t = now
			}
			if t.Before(next) {
				next = t
			}
		}
		if len(out) > 0 {
			if t := lastAckTime.Add(ptoAfter()); t.Before(next) {
				next = t
			}
		}
		if next.After(now) {
			now = next
		}
		if !now.Before(end) {
			break
		}
		switch {
		case !ackAt.After(now):
			ev := AckEvent{Now: now}
			rec := traceEvent{Kind: evAck, At: now}
			var newest *flight
			kept := out[:0]
			for _, f := range out {
				if !f.lostAt && !f.arrive.After(now) {
					ev.Acked = append(ev.Acked, f.state)
					rec.Acked = append(rec.Acked, f.pn)
					inflight -= f.size
					newest = f
					if f.ce {
						ev.ECNCE++
					}
					if now.Sub(start) >= warmup {
						st.delivered += float64(f.size)
					}
					continue
				}
				kept = append(kept, f)
			}
			out = kept
			ev.RTT = now.Sub(newest.sent)
			rec.RTT, rec.ECNCE = ev.RTT, ev.ECNCE
			if now.Sub(start) >= warmup {
				st.rttSum += ev.RTT
				st.rttN++
			}
			if srtt == 0 {
				srtt = ev.RTT
			} else {
				srtt = (7*srtt + ev.RTT) / 8
			}
			largestAck = max(largestAck, newest.pn)
			lastAckTime = now
			kept = out[:0]
			for _, f := range out {
				if f.pn+3 <= largestAck || (f.pn < largestAck && now.Sub(f.sent) > srtt*9/8) {
					ev.Lost = append(ev.Lost, f.state)
					rec.Lost = append(rec.Lost, f.pn)
					inflight -= f.size
					continue
				}
				kept = append(kept, f)
			}
			out = kept
			ev.InFlight, rec.InFlight = inflight, inflight
			if record {
				st.events = append(st.events, rec)
			}
			c.OnAck(&ev)
		case canSend && !nextSend.After(now):
			pn++
			size := l.mss
			if record {
				st.events = append(st.events, traceEvent{Kind: evSend, At: now, PN: pn, Size: size, InFlight: inflight})
			}
			idle := c.idleRestart
			ps := c.OnPacketSent(now, size, inflight)
			if !idle && c.idleRestart {
				st.idleRestarts++
			}
			inflight += size
			if app {
				appCredit -= float64(size)
			}
			f := &flight{pn: pn, sent: now, size: size, state: ps}
			// The bottleneck: random loss, then the drop-tail queue.
			depart := linkFree
			if depart.Before(now) {
				depart = now
			}
			queued := depart.Sub(now).Seconds() * l.rate
			switch {
			case r.Float64() < l.loss, queued+float64(size) > l.queueBytes:
				f.lostAt = true
			default:
				f.ce = l.ceAbove > 0 && queued > l.ceAbove
				depart = depart.Add(time.Duration(float64(size) / l.rate * float64(time.Second)))
				linkFree = depart
				f.arrive = depart.Add(2 * l.delay)
			}
			out = append(out, f)
			rate := c.PacingRate()
			if rate <= 0 {
				st.zeroPacing++
				rate = 1e9
			}
			nextSend = now.Add(time.Duration(float64(size) / rate * float64(time.Second)))
		case len(out) > 0 && !lastAckTime.Add(ptoAfter()).After(now):
			// PTO: everything outstanding is declared lost.
			if record {
				st.events = append(st.events, traceEvent{Kind: evPTO, At: now, InFlight: inflight})
			}
			c.OnPTO(now, inflight)
			ev := AckEvent{Now: now}
			rec := traceEvent{Kind: evAck, At: now}
			for _, f := range out {
				ev.Lost = append(ev.Lost, f.state)
				rec.Lost = append(rec.Lost, f.pn)
				inflight -= f.size
			}
			out = out[:0]
			ev.InFlight, rec.InFlight = inflight, inflight
			if record {
				st.events = append(st.events, rec)
			}
			c.OnAck(&ev)
			lastAckTime = now
		}
		if err := c.Check(); err != nil && st.invariantErr == nil {
			st.invariantErr = err
		}
		if m := c.Mode(); m != prevMode {
			st.transitions = append(st.transitions, [2]Mode{prevMode, m})
			if m == ProbeRTT {
				st.probeRTTs++
			}
			prevMode = m
		}
		st.modes[c.Mode()]++
	}
	return st
}
