package bbr3

import (
	"math/rand/v2"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// QUIC is the controller as a quic-go patch 19 congestion.Controller (DESIGN17 E1/E3): the connection reports its
// events by packet number, and QUIC keeps each in-flight packet's PacketState in a ring indexed by packet number,
// as large as the packets in flight need (quic-go's own BBR keeps a per-packet sampler record the same way). It is
// not SelfPacing: the connection paces at PacingRate with its guarded token bucket.
//
// Every method runs on the connection's run loop (patch 19's contract), so QUIC needs no lock.
type QUIC struct {
	c   *Controller
	rtt congestion.RTT
	rng *rand.Rand

	ring       []slot // Power-of-two length; slot i holds packet numbers ≡ i.
	inflight   int    // Bytes in flight, as the connection last reported them plus sends since.
	rttSampled bool   // OnRTTUpdated since the last ACK event.
	ce         int    // ECN CE increases since the last ACK event.
	// largestAcked is the largest packet number acknowledged since Start (-1: none), and tracked the bytes of the
	// packets in the ring, for stale.
	largestAcked int64
	tracked      int
	// exactAppLimited turns markAppLimited off, so the adapter only maps events (TestQUICAdapterConformance).
	exactAppLimited bool
}

type slot struct {
	pn    int64 // -1: empty.
	state PacketState
}

// NewQUIC returns a BBRv3 controller for one QUIC connection, started by the connection (Start).
func NewQUIC() congestion.Controller {
	return &QUIC{rng: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))}
}

// initialRing is the ring's first size: 16 packets (about 1 KiB), doubled as the packets in flight need.
const initialRing = 16

// Start (re)starts the controller: on installation, and after a path migration, which forgets the old path's model.
// Packets sent before it are no longer tracked; their acknowledgements and losses are ignored.
func (q *QUIC) Start(s congestion.State) {
	q.rtt = s.RTT
	var srtt time.Duration
	if s.RTT != nil {
		srtt = s.RTT.SmoothedRTT()
	}
	mss := s.MaxDatagramSize
	q.c = New(Config{MSS: mss, InitialCwnd: max(10*mss, s.BytesInFlight+mss), SRTT: srtt, Rand: q.rng}, s.Now)
	q.ring = make([]slot, initialRing)
	for i := range q.ring {
		q.ring[i].pn = -1
	}
	q.inflight, q.rttSampled, q.ce, q.largestAcked, q.tracked = max(s.BytesInFlight, 0), false, 0, -1, 0
}

// store tracks a packet sent with priorInFlight bytes (the transport's count) already in flight.
func (q *QUIC) store(pn int64, state PacketState, priorInFlight int) {
	if pn < 0 {
		return
	}
	for {
		i := pn & int64(len(q.ring)-1)
		o := q.ring[i]
		if o.pn >= 0 && o.pn != pn {
			// A collision: first forget the packets the transport dropped without a report, then see again.
			q.dropUnreported(priorInFlight)
			o = q.ring[i]
		}
		if o.pn < 0 || o.pn == pn || len(q.ring) >= maxRing || q.lost(o, state.sendTime) {
			if o.pn >= 0 {
				q.tracked -= o.state.size
			}
			q.ring[i] = slot{pn: pn, state: state}
			q.tracked += state.size
			return
		}
		q.grow()
	}
}

// dropUnreported forgets the packets the transport no longer counts in flight but never reported: quic-go's
// QueueProbePacket takes the first outstanding packet out of bytes in flight when a PTO has nothing new to send,
// with no callback, and so does a lost MTU probe (and every older packet is then declared lost with it). Without
// this, growing past such a packet doubled the ring up to maxRing (R4: one such packet and 200k send/ack pairs held
// 4.5 MiB). While the ring holds more than the transport's bytes in flight, the surplus is those packets, and they
// are the oldest: the lowest packet number goes first, so a packet still in flight is never forgotten for them
// (R4's second probe: evicting the colliding packet instead lost reports under reordering). Packets sent before
// Start count in the transport's bytes but not here, which only makes this more cautious.
func (q *QUIC) dropUnreported(priorInFlight int) {
	for q.tracked > priorInFlight {
		low := -1
		for i, s := range q.ring {
			if s.pn >= 0 && (low < 0 || s.pn < q.ring[low].pn) {
				low = i
			}
		}
		if low < 0 || q.tracked-q.ring[low].state.size < priorInFlight {
			return
		}
		q.tracked -= q.ring[low].state.size
		q.ring[low].pn = -1
	}
}

// lost reports whether an occupant was declared lost by quic-go without the report reaching here: it is below the
// largest acknowledged and older than twice quic-go's loss delay ceiling (2 × max(smoothed, latest RTT); its packet
// threshold is sooner) plus 10 ms for the loss timer. A wrong call forgets one packet, as at maxRing: its
// acknowledgement gives no sample and its loss is not counted.
func (q *QUIC) lost(o slot, now int64) bool {
	if o.pn > q.largestAcked || q.rtt == nil {
		return false
	}
	rtt := max(q.rtt.SmoothedRTT(), q.rtt.LatestRTT())
	return now-o.state.sendTime > int64(4*rtt+10*time.Millisecond)
}

// grow doubles the ring, keeping every tracked packet. At maxRing it stops: a colliding packet is then overwritten
// and forgotten (its acknowledgement is ignored), which bounds memory against a transport that never reports some
// packets.
func (q *QUIC) grow() {
	old := q.ring
	q.ring = make([]slot, 2*len(old))
	for i := range q.ring {
		q.ring[i].pn = -1
	}
	for _, s := range old {
		if s.pn >= 0 {
			q.ring[s.pn&int64(len(q.ring)-1)] = s
		}
	}
}

// maxRing bounds the tracked packets (about 4 MiB of states): far more than any window this tunnel reaches.
const maxRing = 1 << 16

func (q *QUIC) take(pn int64) (PacketState, bool) {
	if pn < 0 || len(q.ring) == 0 {
		return PacketState{}, false
	}
	i := pn & int64(len(q.ring)-1)
	if q.ring[i].pn != pn {
		return PacketState{}, false
	}
	s := q.ring[i].state
	q.ring[i].pn = -1
	q.tracked -= s.size
	return s, true
}

func (q *QUIC) OnPacketSent(p congestion.SentPacket) {
	if !p.AckEliciting || q.c == nil {
		return
	}
	q.store(p.PacketNumber, q.c.OnPacketSent(p.Time, p.Bytes, p.PriorInFlight), p.PriorInFlight)
	q.inflight = p.PriorInFlight + p.Bytes
}

func (q *QUIC) OnRTTUpdated() { q.rttSampled = true }

func (q *QUIC) OnCongestionEvent(_ int64, ecn bool) {
	if ecn {
		q.ce++
	}
}

func (q *QUIC) OnPacketAcked(int64, int) {}

// OnAckEvent hands one ACK frame's (or loss timer's) outcome to the controller.
func (q *QUIC) OnAckEvent(e congestion.AckEvent) {
	if q.c == nil {
		return
	}
	ev := AckEvent{Now: e.Time, ECNCE: q.ce}
	inflight := e.PriorInFlight
	for _, a := range e.Acked {
		inflight -= a.Bytes
		q.largestAcked = max(q.largestAcked, a.PacketNumber)
		if s, ok := q.take(a.PacketNumber); ok {
			ev.Acked = append(ev.Acked, s)
		}
	}
	for _, l := range e.Lost {
		inflight -= l.Bytes
		if s, ok := q.take(l.PacketNumber); ok {
			ev.Lost = append(ev.Lost, s)
		}
	}
	if q.rttSampled && q.rtt != nil {
		ev.RTT = q.rtt.LatestRTT()
	}
	ev.InFlight = max(inflight, 0)
	q.inflight = ev.InFlight
	q.rttSampled, q.ce = false, 0
	q.c.OnAck(&ev)
	q.markAppLimited()
}

// markAppLimited stands in for the transport's app-limited signal (§4.1.2.4), which patch 19 does not carry: the
// connection is app-limited when it keeps less in flight than both its window and its pacing allow, by more than a
// pacing quantum, so the inner flows, not the path, set the delivery rate. Without it, samples a slow inner flow
// sets count as the path's, the two-cycle max_bw filter falls to them, and pacing at that estimate keeps the inner
// flow from ever showing more: E6's clean 80 ms cell ran at 2.2 Mbit/s against NewReno's 33.6 (35.0 with it). A
// transport signal from patch 19 would replace it.
func (q *QUIC) markAppLimited() {
	if q.exactAppLimited {
		return
	}
	c := q.c
	allowed := fmin(c.cwnd, c.bdpMultiple(fmax(c.pacingGain, 1)))
	if float64(q.inflight)+c.sendQuantum+2*c.mss < allowed {
		c.SetAppLimited(q.inflight)
	}
}

func (q *QUIC) OnSpuriousLoss(int64) {
	if q.c != nil {
		q.c.OnSpuriousLoss()
	}
}

func (q *QUIC) OnPTO(now time.Time) {
	if q.c != nil {
		q.c.OnPTO(now, q.inflight)
	}
}

func (q *QUIC) SetMaxDatagramSize(size int) {
	if q.c != nil {
		q.c.SetMSS(size)
	}
}

// Window is the congestion window; 0 (which patch 19 answers with NewReno) when the controller's state is unusable.
func (q *QUIC) Window() int {
	if q.c == nil || q.c.Check() != nil {
		return 0
	}
	return q.c.Window()
}

func (q *QUIC) CanSend(inflight int) bool { return q.c != nil && q.c.CanSend(inflight) }

func (q *QUIC) PacingRate() float64 {
	if q.c == nil {
		return 0
	}
	return q.c.PacingRate()
}
