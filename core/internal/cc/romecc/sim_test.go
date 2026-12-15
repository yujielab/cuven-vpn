package romecc

import (
	"container/heap"
	"math/rand/v2"
	"sort"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// A deterministic, packet-level model of the field lab's emulated link, for comparing senders: bulk flows through one
// bottleneck (a drop-tail FIFO at a fixed rate, optionally behind a token-bucket policer), Bernoulli loss before it,
// a fixed delay each way, and a receiver that acknowledges as quic-go does (every second packet, at once when a
// packet is missing, after 25 ms otherwise; or decimated as patch 28). The sender detects loss as RFC 9002 does
// (three packets, or 9/8 of the RTT, behind an acknowledged one) and calls the controller in the connection's order.
//
// What it leaves out, so its numbers are SIMULATED and only rank senders: the stream layer (every delivered packet
// counts as goodput, as a bulk transfer with retransmissions approaches), header overhead (the link's rate is in
// packet bytes), flow control, the CPU, ACK loss and reordering. The built-in BBRv1 and NewReno are the fork's own
// code, driven through the public controller interface.

type simPath struct {
	rate        float64       // the bottleneck, bytes per second
	owd         time.Duration // one-way delay, each way
	buffer      int           // the FIFO, bytes
	loss        float64       // random loss before the bottleneck
	lossAfter   bool          // the random loss is after the bottleneck instead (a lossy last hop): lost packets use the line
	policeRate  float64       // a token bucket before the FIFO, bytes per second; 0: none
	policeBurst float64       // its depth, bytes
	decimate    bool          // the receiver decimates its ACKs (patch 28)
	ackBurst    time.Duration // ACKs reach the sender only at multiples of this (aggregation on the return path); 0: none
}

type simFlow struct {
	name  string
	ctrl  congestion.Controller
	mss   int
	start time.Duration

	rtt  *congestion.RTTStats
	rng  *rand.Rand
	pkts []simPkt // by packet number
	// Sender.
	lowest       int64 // the first packet not yet acknowledged or lost
	largestAcked int64
	inflight     int
	wakeAt       time.Duration // the pending send wake; -1: none
	lossAt       time.Duration // the pending loss timer; -1: none
	lastSend     time.Duration
	ptoArmed     bool
	ptoBackoff   uint
	budget       float64 // the model's own pacer, for a controller that does not pace itself
	budgetAt     time.Duration
	// src, when set, is the application in front of the sender (gate_sim_test.go); nil: always data to send.
	src *simSource
	// Receiver.
	rcvLargest   int64
	rcvLargestAt time.Duration
	rcvCount     int
	pending      []int64
	ackTimer     uint64 // the armed ACK timer's generation; 0: none
	ackGen       uint64
	// Statistics.
	delivered           []int // bytes that arrived, per 100 ms
	sentBytes, lostPkts int
	sentPkts, ptos      int
}

type simPkt struct {
	sent  time.Duration
	size  int
	state uint8 // 0 outstanding, 1 acknowledged, 2 lost
}

const (
	evWake = iota
	evArrive
	evAck
	evAckTimer
	evLossTimer
	evPTO
	evSample
)

type simEvent struct {
	at   time.Duration
	seq  uint64
	kind int
	f    *simFlow
	pn   int64
	gen  uint64
	ack  *simAck
}

type simAck struct {
	pns     []int64
	largest int64
	delay   time.Duration
}

type simHeap []simEvent

func (h simHeap) Len() int { return len(h) }
func (h simHeap) Less(i, j int) bool {
	if h[i].at != h[j].at {
		return h[i].at < h[j].at
	}
	return h[i].seq < h[j].seq
}
func (h simHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *simHeap) Push(x any)   { *h = append(*h, x.(simEvent)) }
func (h *simHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}

type sim struct {
	path  simPath
	base  time.Time
	now   time.Duration
	seq   uint64
	h     simHeap
	flows []*simFlow
	// The bottleneck.
	lastDepart time.Duration
	queue      []simQueued
	tokens     float64
	tokensAt   time.Duration
	queueMs    []float64 // the FIFO's delay, sampled every 10 ms
}

type simQueued struct {
	depart time.Duration
	size   int
}

const (
	simBucket     = 100 * time.Millisecond
	simSample     = 10 * time.Millisecond
	simMaxAckWait = 25 * time.Millisecond
)

func (s *sim) at(d time.Duration) time.Time { return s.base.Add(d) }

func (s *sim) push(e simEvent) {
	s.seq++
	e.seq = s.seq
	heap.Push(&s.h, e)
}

// runSim runs flows over path for dur.
func runSim(path simPath, flows []*simFlow, dur time.Duration, seed uint64) *sim {
	congestion.SimSeed(int64(seed))
	s := &sim{path: path, base: time.Unix(1_000_000, 0), flows: flows, tokens: path.policeBurst}
	for i, f := range flows {
		if f.mss == 0 {
			f.mss = 1200
		}
		f.rtt = congestion.NewRTTStats()
		f.rtt.SetMaxAckDelay(simMaxAckWait)
		f.rng = rand.New(rand.NewPCG(seed, uint64(i)+0x51))
		f.largestAcked, f.rcvLargest, f.wakeAt, f.lossAt = -1, -1, -1, -1
		f.delivered = make([]int, int(dur/simBucket)+1)
		s.push(simEvent{at: f.start, kind: evWake, f: f})
		f.wakeAt = f.start
	}
	s.push(simEvent{at: 0, kind: evSample})
	started := map[*simFlow]bool{}
	for s.h.Len() > 0 {
		e := heap.Pop(&s.h).(simEvent)
		if e.at > dur {
			break
		}
		s.now = e.at
		f := e.f
		switch e.kind {
		case evSample:
			s.queueMs = append(s.queueMs, float64(max(s.lastDepart-s.now, 0))/float64(time.Millisecond))
			s.push(simEvent{at: s.now + simSample, kind: evSample})
		case evWake:
			if f.wakeAt != e.at {
				continue // replaced
			}
			f.wakeAt = -1
			if !started[f] {
				started[f] = true
				f.ctrl.Start(congestion.State{Now: s.at(s.now), RTT: f.rtt, MaxDatagramSize: f.mss})
				f.budget, f.budgetAt = float64(10*f.mss), s.now
			}
			s.trySend(f)
		case evArrive:
			s.receive(f, e.pn)
		case evAckTimer:
			if f.ackTimer == e.gen && len(f.pending) > 0 {
				s.sendAck(f)
			}
		case evAck:
			s.onAck(f, e.ack)
		case evLossTimer:
			if f.lossAt != e.at {
				continue
			}
			f.lossAt = -1
			s.detect(f, nil)
			s.trySend(f)
		case evPTO:
			f.ptoArmed = false
			s.onPTO(f)
		}
	}
	return s
}

func (s *sim) wake(f *simFlow, at time.Duration) {
	if at <= s.now {
		at = s.now + 100*time.Microsecond
	}
	if f.wakeAt >= 0 && f.wakeAt <= at {
		return
	}
	f.wakeAt = at
	s.push(simEvent{at: at, kind: evWake, f: f})
}

func (s *sim) trySend(f *simFlow) {
	now := s.at(s.now)
	if f.src != nil {
		f.src.observe(s, f)
	}
	for f.ctrl.CanSend(f.inflight) {
		if f.src != nil && !f.src.ready(s, f) {
			return
		}
		if sp, ok := f.ctrl.(congestion.SelfPacing); ok {
			if !sp.HasPacingBudget(now) {
				t := sp.TimeUntilSend()
				if t.IsZero() {
					s.wake(f, s.now+time.Millisecond)
				} else {
					s.wake(f, t.Sub(s.base))
				}
				return
			}
		} else {
			rate := f.ctrl.PacingRate()
			burst := max(rate*0.004, float64(10*f.mss))
			f.budget = min(f.budget+rate*(s.now-f.budgetAt).Seconds(), burst)
			f.budgetAt = s.now
			if f.budget < float64(f.mss) {
				wait := time.Duration((float64(f.mss) - f.budget) / rate * float64(time.Second))
				s.wake(f, s.now+max(wait, time.Millisecond))
				return
			}
			f.budget -= float64(f.mss)
		}
		s.send(f)
		if f.src != nil {
			f.src.took(s, f)
		}
	}
}

func (s *sim) send(f *simFlow) {
	pn := int64(len(f.pkts))
	f.ctrl.OnPacketSent(congestion.SentPacket{Time: s.at(s.now), PacketNumber: pn, Bytes: f.mss,
		PriorInFlight: f.inflight, AckEliciting: true})
	f.pkts = append(f.pkts, simPkt{sent: s.now, size: f.mss})
	f.inflight += f.mss
	f.sentBytes += f.mss
	f.sentPkts++
	f.lastSend = s.now
	s.armPTO(f)
	lost := f.rng.Float64() < s.path.loss
	if lost && !s.path.lossAfter {
		return
	}
	if s.path.policeRate > 0 {
		s.tokens = min(s.tokens+s.path.policeRate*(s.now-s.tokensAt).Seconds(), s.path.policeBurst)
		s.tokensAt = s.now
		if s.tokens < float64(f.mss) {
			return
		}
		s.tokens -= float64(f.mss)
	}
	backlog := 0
	for len(s.queue) > 0 && s.queue[0].depart <= s.now {
		s.queue = s.queue[1:]
	}
	for _, q := range s.queue {
		backlog += q.size
	}
	if backlog+f.mss > s.path.buffer {
		return
	}
	depart := max(s.lastDepart, s.now) + time.Duration(float64(f.mss)/s.path.rate*float64(time.Second))
	s.lastDepart = depart
	s.queue = append(s.queue, simQueued{depart, f.mss})
	if lost {
		return
	}
	s.push(simEvent{at: depart + s.path.owd, kind: evArrive, f: f, pn: pn})
}

func (s *sim) receive(f *simFlow, pn int64) {
	if b := int(s.now / simBucket); b < len(f.delivered) {
		f.delivered[b] += f.pkts[pn].size
	}
	missing := pn > f.rcvLargest+1
	if pn > f.rcvLargest {
		f.rcvLargest, f.rcvLargestAt = pn, s.now
	}
	f.pending = append(f.pending, pn)
	f.rcvCount++
	every, wait := 2, simMaxAckWait
	if s.path.decimate && f.rcvCount >= 100 {
		every, wait = 10, min(max(2*s.path.owd/4, time.Millisecond), simMaxAckWait)
	}
	switch {
	case missing || len(f.pending) >= every:
		s.sendAck(f)
	case f.ackTimer == 0:
		f.ackGen++
		f.ackTimer = f.ackGen
		s.push(simEvent{at: s.now + wait, kind: evAckTimer, f: f, gen: f.ackGen})
	}
}

func (s *sim) sendAck(f *simFlow) {
	a := &simAck{pns: f.pending, largest: f.rcvLargest, delay: s.now - f.rcvLargestAt}
	f.pending, f.ackTimer = nil, 0
	at := s.now + s.path.owd
	if b := s.path.ackBurst; b > 0 {
		at = (at + b - 1) / b * b
	}
	s.push(simEvent{at: at, kind: evAck, f: f, ack: a})
}

func (s *sim) onAck(f *simFlow, a *simAck) {
	now := s.at(s.now)
	if p := &f.pkts[a.largest]; p.state == 0 && a.largest > f.largestAcked {
		f.rtt.UpdateRTT(s.now-p.sent, a.delay)
		f.ctrl.OnRTTUpdated()
	}
	ev := &congestion.AckEvent{Time: now, PriorInFlight: f.inflight}
	for _, pn := range a.pns {
		p := &f.pkts[pn]
		if p.state != 0 {
			continue // declared lost before: the loss stands
		}
		p.state = 1
		f.inflight -= p.size
		ev.Acked = append(ev.Acked, congestion.AckedPacket{PacketNumber: pn, Bytes: p.size})
		f.largestAcked = max(f.largestAcked, pn)
	}
	f.ptoBackoff = 0
	s.detect(f, ev)
	s.trySend(f)
}

// detect declares losses and reports the event (ev: an ACK's; nil: the loss timer's).
func (s *sim) detect(f *simFlow, ev *congestion.AckEvent) {
	if ev == nil {
		ev = &congestion.AckEvent{Time: s.at(s.now), PriorInFlight: f.inflight}
	}
	lossDelay := max(f.rtt.LatestRTT(), f.rtt.SmoothedRTT()) * 9 / 8
	next := time.Duration(-1)
	for pn := f.lowest; pn < f.largestAcked; pn++ {
		p := &f.pkts[pn]
		if p.state != 0 {
			continue
		}
		if f.largestAcked-pn >= 3 || p.sent+lossDelay <= s.now {
			p.state = 2
			f.inflight -= p.size
			f.lostPkts++
			ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: pn, Bytes: p.size})
		} else if next < 0 {
			next = p.sent + lossDelay
		}
	}
	for f.lowest < int64(len(f.pkts)) && f.pkts[f.lowest].state != 0 {
		f.lowest++
	}
	if next >= 0 && next != f.lossAt {
		f.lossAt = next
		s.push(simEvent{at: next, kind: evLossTimer, f: f})
	}
	if len(ev.Acked) == 0 && len(ev.Lost) == 0 {
		return
	}
	for _, l := range ev.Lost {
		f.ctrl.OnCongestionEvent(l.PacketNumber, false)
	}
	for _, a := range ev.Acked {
		f.ctrl.OnPacketAcked(a.PacketNumber, ev.PriorInFlight)
	}
	f.ctrl.OnAckEvent(*ev)
}

func (s *sim) armPTO(f *simFlow) {
	if f.ptoArmed {
		return
	}
	f.ptoArmed = true
	s.push(simEvent{at: f.lastSend + f.rtt.PTO(true)<<f.ptoBackoff, kind: evPTO, f: f})
}

// onPTO sends one probe past the window and the pacer when nothing was sent or acknowledged for a PTO.
func (s *sim) onPTO(f *simFlow) {
	if f.inflight == 0 {
		return
	}
	if due := f.lastSend + f.rtt.PTO(true)<<f.ptoBackoff; due > s.now {
		f.ptoArmed = true
		s.push(simEvent{at: due, kind: evPTO, f: f})
		return
	}
	f.ptos++
	f.ptoBackoff = min(f.ptoBackoff+1, 6)
	f.ctrl.OnPTO(s.at(s.now))
	s.send(f)
}

// goodput is the flow's delivered bytes per second between from and to, as a share of rate.
func (f *simFlow) goodput(from, to time.Duration, rate float64) float64 {
	sum := 0
	for b := int(from / simBucket); b < int(to/simBucket) && b < len(f.delivered); b++ {
		sum += f.delivered[b]
	}
	return float64(sum) / (to - from).Seconds() / rate
}

// queue is the median and the 95th percentile of the FIFO's delay between from and to, in milliseconds.
func (s *sim) queueDelay(from, to time.Duration) (median, p95 float64) {
	a, b := int(from/simSample), min(int(to/simSample), len(s.queueMs))
	if a >= b {
		return 0, 0
	}
	v := append([]float64(nil), s.queueMs[a:b]...)
	sort.Float64s(v)
	return v[len(v)/2], v[len(v)*95/100]
}

// simBrutal is Hysteria 2's Brutal as a reference: a fixed rate divided by the acknowledged share of the last five
// seconds' packets (never under 0.8), a window of twice the rate times the smoothed RTT.
type simBrutal struct {
	rate   float64
	rtt    congestion.RTT
	mss    int
	slots  [5]struct{ sec, acked, lost int64 }
	epoch  time.Time
	ackPct float64
}

func newSimBrutal(rate float64) *simBrutal { return &simBrutal{rate: rate, ackPct: 1} }

func (b *simBrutal) Start(st congestion.State) {
	b.rtt, b.mss, b.epoch = st.RTT, st.MaxDatagramSize, st.Now
}
func (b *simBrutal) OnPacketSent(congestion.SentPacket) {}
func (b *simBrutal) OnRTTUpdated()                      {}
func (b *simBrutal) OnCongestionEvent(int64, bool)      {}
func (b *simBrutal) OnPacketAcked(int64, int)           {}
func (b *simBrutal) OnSpuriousLoss(int64)               {}
func (b *simBrutal) OnPTO(time.Time)                    {}
func (b *simBrutal) SetMaxDatagramSize(int)             {}
func (b *simBrutal) OnAckEvent(e congestion.AckEvent) {
	sec := int64(e.Time.Sub(b.epoch) / time.Second)
	sl := &b.slots[sec%5]
	if sl.sec != sec {
		sl.sec, sl.acked, sl.lost = sec, 0, 0
	}
	sl.acked += int64(len(e.Acked))
	sl.lost += int64(len(e.Lost))
	var acked, lost int64
	for _, s := range b.slots {
		if s.sec > sec-5 {
			acked, lost = acked+s.acked, lost+s.lost
		}
	}
	if acked+lost >= 50 {
		b.ackPct = max(float64(acked)/float64(acked+lost), 0.8)
	}
}
func (b *simBrutal) PacingRate() float64 { return b.rate / b.ackPct }
func (b *simBrutal) Window() int {
	srtt := b.rtt.SmoothedRTT()
	if srtt <= 0 {
		return 10240
	}
	return max(int(2*b.PacingRate()*srtt.Seconds()), b.mss)
}
func (b *simBrutal) CanSend(inFlight int) bool { return inFlight < b.Window() }

func sum(v []int) (n int) {
	for _, x := range v {
		n += x
	}
	return
}
