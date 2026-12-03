package bbr3

import (
	"math/rand/v2"
	"time"
)

// link is a deterministic, packet-level bottleneck for the tests: a sender that always has data (or the app-limited
// pattern of appRate), a drop-tail queue at rate bytes per second, a one-way delay each way, seeded random loss and
// an acknowledgement for every packet. The sender detects loss as QUIC does (RFC 9002: three packets or 9/8 of the
// RTT after a later packet was acknowledged) and runs a PTO when nothing has been acknowledged for long.
type link struct {
	rate       float64 // Bytes per second.
	delay      time.Duration
	queueBytes float64
	loss       float64
	appRate    float64 // Bytes per second the application offers; 0 is a bulk sender.
	mss        int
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
	arrive time.Time
}

// simStats is what a run measured.
type simStats struct {
	delivered    float64 // Bytes acknowledged after warmup.
	sentAfter    float64
	rttSum       time.Duration
	rttN         int
	modes        map[Mode]int
	transitions  [][2]Mode
	probeRTTs    int
	invariantErr error
	events       []traceEvent // Recorded events, when record is set.
}

// run drives c over l for dur; warmup is excluded from the throughput and RTT figures.
func (l link) run(c *Controller, seed uint64, start time.Time, dur, warmup time.Duration, record bool) simStats {
	r := rand.New(rand.NewPCG(seed, 0xbb3))
	st := simStats{modes: map[Mode]int{}}
	now := start
	end := start.Add(dur)
	var (
		pn          uint64
		inflight    int
		out         []*flight // Outstanding, in packet-number order.
		linkFree    = start
		nextSend    = start
		appCredit   float64
		lastApp     = start
		largestAck  uint64
		srtt        time.Duration
		lastAckTime = start
		prevMode    = c.Mode()
	)
	ptoAfter := func() time.Duration {
		if srtt == 0 {
			return time.Second
		}
		return 3 * srtt
	}
	for now.Before(end) {
		// The next event: an acknowledgement arriving, a send, or the PTO.
		next := end
		var ackDue *flight
		for _, f := range out {
			if !f.lostAt && (ackDue == nil || f.arrive.Before(ackDue.arrive)) {
				ackDue = f
			}
		}
		if ackDue != nil && ackDue.arrive.Before(next) {
			next = ackDue.arrive
		}
		canSend := c.CanSend(inflight)
		if l.appRate > 0 {
			appCredit = min(appCredit+l.appRate*now.Sub(lastApp).Seconds(), float64(64*l.mss))
			lastApp = now
			if appCredit < float64(l.mss) {
				canSend = false
				if inflight < c.Window() {
					c.SetAppLimited(inflight)
				}
				wait := time.Duration((float64(l.mss) - appCredit) / l.appRate * float64(time.Second))
				if t := now.Add(max(wait, time.Microsecond)); t.Before(next) {
					next = t
				}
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
		if !next.After(now) {
			next = now
		}
		now = next
		if !now.Before(end) {
			break
		}
		switch {
		case ackDue != nil && !ackDue.arrive.After(now):
			ev := AckEvent{Now: now, Acked: []PacketState{ackDue.state}, RTT: now.Sub(ackDue.sent)}
			rec := traceEvent{Kind: evAck, At: now, Acked: []uint64{ackDue.pn}, RTT: ev.RTT}
			if srtt == 0 {
				srtt = ev.RTT
			} else {
				srtt = (7*srtt + ev.RTT) / 8
			}
			if ackDue.pn > largestAck {
				largestAck = ackDue.pn
			}
			lastAckTime = now
			kept := out[:0]
			for _, f := range out {
				switch {
				case f == ackDue:
					inflight -= f.size
					if now.Sub(start) >= warmup {
						st.delivered += float64(f.size)
						st.rttSum += ev.RTT
						st.rttN++
					}
				case f.pn+3 <= largestAck || (f.pn < largestAck && now.Sub(f.sent) > srtt*9/8):
					ev.Lost = append(ev.Lost, f.state)
					rec.Lost = append(rec.Lost, f.pn)
					inflight -= f.size
				default:
					kept = append(kept, f)
				}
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
			ps := c.OnPacketSent(now, size, inflight)
			if record {
				st.events = append(st.events, traceEvent{Kind: evSend, At: now, PN: pn, Size: size, InFlight: inflight})
			}
			inflight += size
			if l.appRate > 0 {
				appCredit -= float64(size)
			}
			if now.Sub(start) >= warmup {
				st.sentAfter += float64(size)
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
				depart = depart.Add(time.Duration(float64(size) / l.rate * float64(time.Second)))
				linkFree = depart
				f.arrive = depart.Add(2 * l.delay)
			}
			out = append(out, f)
			rate := c.PacingRate()
			if rate <= 0 {
				rate = 1e9
			}
			nextSend = now.Add(time.Duration(float64(size) / rate * float64(time.Second)))
		case len(out) > 0 && !lastAckTime.Add(ptoAfter()).After(now):
			// PTO: everything outstanding is declared lost after the probe.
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
