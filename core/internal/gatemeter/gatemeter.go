// Package gatemeter is the gate of Cuven Solomon's gated reliable carriage (NEG rcg, cuventransport/gated_carriage.go):
// one direction's decision whether its data rides the reliable stream now. It is its own package so that the
// controller simulation (internal/cc/romecc) can drive it with the real senders.
package gatemeter

import "time"

const (
	// Interval is the sampling period; MinSent the packets an interval needs for a loss sample.
	Interval = 250 * time.Millisecond
	MinSent  = 20
	alpha    = 0.25
	// The loss gate: on above LossOn, off below LossOff.
	LossOn  = 0.01
	LossOff = 0.005
	// The backlog gate, on the smoothed share of intervals found backlogged: on above backlogOn (seven
	// intervals, 1.75 s, from none: the simulation's plain BBRv1 held an application-limited flow back for over a
	// second at 10 % loss), off below backlogOff (seven intervals from all).
	backlogOn  = 0.85
	backlogOff = 0.2
	// An interval is backlogged when the sender was busy for at least busyShare of it.
	busyShare = 0.5
	// maxSteps bounds the intervals one late sample stands for (a writer that was idle or blocked for seconds).
	maxSteps = 40
)

// Stats are the connection's cumulative packet counters. Lost may decrease: quic-go takes a packet back out when a
// loss proves spurious.
type Stats struct{ Sent, Lost uint64 }

// Meter is one direction's gate. Not safe for concurrent use: the writer goroutine owns it.
//
// Backlogged is the sender's own state, never a comparison with its congestion window: under BBR the window of an
// application-limited flow follows the flow's own delivery rate (about twice it), so "offered against window" reads
// the same one half for a 2 Mbit/s call as for bulk. The writer reports busy instead (Busy): its send queue is
// still not empty after it took an envelope (QUIC is holding the writer back: the window or the pacer is the
// limit), or, on the stream lane, the stream holds unsent bytes. An application-limited sender is busy for moments;
// one the connection limits is busy all the time.
type Meter struct {
	at         time.Time
	sent, lost uint64
	busy       bool
	busyAt     time.Time
	busyTime   time.Duration
	loss       float64
	backlog    float64
	primed     bool
	lossy      bool
	backlogged bool
}

// New returns a gate in the open state: DATAGRAMs. A session, a reconnect or a carrier swap therefore starts as a
// session without rcg does, on clean paths too, and moves to the stream only on evidence (a loss sample over
// LossOn and 1.75 s of backlog). The cost: a bulk transfer that starts on a lossy path meets the raw loss, under
// loss repair, for those first two seconds.
func New() *Meter { return &Meter{} }

// Busy records the sender's state from now on: whether data is waiting that the connection does not take.
func (m *Meter) Busy(now time.Time, busy bool) {
	if m == nil {
		return
	}
	if m.busy && !m.busyAt.IsZero() {
		m.busyTime += now.Sub(m.busyAt)
	}
	m.busy, m.busyAt = busy, now
}

// Reliable reports whether data envelopes ride the stream now; stats is read at most once per Interval. A nil
// meter never does.
func (m *Meter) Reliable(now time.Time, stats func() Stats) bool {
	if m == nil {
		return false
	}
	if !m.at.IsZero() && now.Sub(m.at) < Interval {
		return m.lossy && m.backlogged
	}
	s := stats()
	if m.at.IsZero() {
		m.at, m.sent, m.lost, m.busyTime = now, s.Sent, s.Lost, 0
		if m.busy {
			m.busyAt = now
		}
		return m.lossy && m.backlogged
	}
	m.Busy(now, m.busy) // book the time up to now
	elapsed := now.Sub(m.at)
	sample := 0.0
	if float64(m.busyTime) >= busyShare*float64(elapsed) {
		sample = 1
	}
	// A sample that comes late stands for every interval it spans, so an idle writer's gate is open at its next
	// envelope and a writer blocked for seconds is backlogged at once.
	for range min(max(int(elapsed/Interval), 1), maxSteps) {
		m.backlog += alpha * (sample - m.backlog)
	}
	switch {
	case m.backlog > backlogOn:
		m.backlogged = true
	case m.backlog < backlogOff:
		m.backlogged = false
	}
	// The loss sample, once the window holds enough packets (it stays open until then). Lost is rebased on every
	// sample and a decrease counts as none: unsigned, one packet taken back read as 100 % loss.
	if ds := s.Sent - m.sent; s.Sent >= m.sent && ds >= MinSent {
		dl := max(int64(s.Lost)-int64(m.lost), 0)
		rate := min(float64(dl)/float64(ds), 1)
		if !m.primed {
			m.loss, m.primed = rate, true
		} else {
			m.loss += alpha * (rate - m.loss)
		}
		switch {
		case m.loss > LossOn:
			m.lossy = true
		case m.loss < LossOff:
			m.lossy = false
		}
		m.sent, m.lost = s.Sent, s.Lost
	} else if s.Sent < m.sent || s.Lost < m.lost {
		m.sent, m.lost = min(m.sent, s.Sent), min(m.lost, s.Lost) // a counter went back: rebase
	}
	m.at, m.busyTime = now, 0
	return m.lossy && m.backlogged
}

// Loss is the smoothed loss of the connection's packets (0 before the first sample).
func (m *Meter) Loss() float64 {
	if m == nil {
		return 0
	}
	return m.loss
}

// State reports the two conditions (tests and diagnostics).
func (m *Meter) State() (lossy, backlogged bool) { return m.lossy, m.backlogged }
