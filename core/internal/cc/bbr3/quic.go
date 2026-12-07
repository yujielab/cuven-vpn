package bbr3

import (
	"math/rand/v2"
	"sync/atomic"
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
	// abandoned holds the latest packets a PTO probe abandoned (LostPacket.Abandoned), as many as patch 19 may still
	// report spurious, so a late acknowledgement of one (OnSpuriousLoss) undoes nothing: no loss was counted for it.
	abandoned [congestion.MaxAbandoned]int64
	nextAban  int
	// resume is a careful-resume initial window (NewQUICResume), used by the first Start only; last is the window
	// after the latest ACK event, readable from any goroutine (LastWindow).
	resume int
	last   atomic.Int64
	// pol is LOSSY-3's policer model (policer.go): a pacing cap at a detected token bucket's rate.
	pol policer
}

type slot struct {
	pn    int64 // -1: empty.
	state PacketState
}

var _ congestion.AppLimitedAware = (*QUIC)(nil)

// NewQUIC returns a BBRv3 controller for one QUIC connection, started by the connection (Start).
func NewQUIC() congestion.Controller {
	return &QUIC{rng: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))}
}

// NewQUICResume is NewQUIC starting from window bytes instead of the default initial window (LOSSY-5 careful resume,
// Solomon push): the caller passes half a window this path held recently. Startup paces it from the start
// (initPacingRate), so it is never sent as a burst. 0 is NewQUIC.
func NewQUICResume(window int) *QUIC {
	return &QUIC{rng: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())), resume: max(window, 0)}
}

// LastWindow is the congestion window after the latest ACK event (0 before any); safe from any goroutine.
func (q *QUIC) LastWindow() int { return int(q.last.Load()) }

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
	q.c = New(Config{MSS: mss, InitialCwnd: max(10*mss, s.BytesInFlight+mss, q.resume), SRTT: srtt, Rand: q.rng}, s.Now)
	q.resume = 0 // a path migration's restart forgets the old path
	q.ring = make([]slot, initialRing)
	for i := range q.ring {
		q.ring[i].pn = -1
	}
	q.inflight, q.rttSampled, q.ce = max(s.BytesInFlight, 0), false, 0
	for i := range q.abandoned {
		q.abandoned[i] = -1
	}
	q.nextAban = 0
}

// store tracks a packet. Patch 19 reports every packet that leaves bytes in flight (acknowledged, lost, or
// abandoned: LostPacket.NoCongestion), so a slot whose packet is still tracked holds one in flight, and the ring
// grows to fit them; maxRing bounds it against a transport that would not.
func (q *QUIC) store(pn int64, state PacketState) {
	if pn < 0 {
		return
	}
	for {
		i := pn & int64(len(q.ring)-1)
		if o := q.ring[i]; o.pn < 0 || o.pn == pn || len(q.ring) >= maxRing {
			q.ring[i] = slot{pn: pn, state: state}
			return
		}
		q.grow()
	}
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
	return s, true
}

func (q *QUIC) OnPacketSent(p congestion.SentPacket) {
	if !p.AckEliciting || q.c == nil {
		return
	}
	q.store(p.PacketNumber, q.c.OnPacketSent(p.Time, p.Bytes, p.PriorInFlight))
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
	ackedBytes, lostBytes := 0, 0
	for _, l := range e.Lost {
		if !l.NoCongestion {
			lostBytes += l.Bytes
		}
	}
	for _, a := range e.Acked {
		ackedBytes += a.Bytes
		inflight -= a.Bytes
		if s, ok := q.take(a.PacketNumber); ok {
			ev.Acked = append(ev.Acked, s)
		}
	}
	for _, l := range e.Lost {
		inflight -= l.Bytes
		s, ok := q.take(l.PacketNumber)
		switch {
		case l.NoCongestion: // Off the books, no loss sample (a probe-abandoned packet, a lost MTU probe).
			if l.Abandoned {
				q.abandoned[q.nextAban] = l.PacketNumber
				q.nextAban = (q.nextAban + 1) % len(q.abandoned)
			}
		case ok:
			ev.Lost = append(ev.Lost, s)
		}
	}
	if q.rttSampled && q.rtt != nil {
		ev.RTT = q.rtt.LatestRTT()
	}
	ev.InFlight = max(inflight, 0)
	q.inflight = ev.InFlight
	q.rttSampled, q.ce = false, 0
	if q.rtt != nil {
		q.pol.observe(e.Time, ackedBytes, lostBytes, q.rtt.MinRTT())
	}
	q.c.OnAck(&ev)
	if q.c.Check() == nil {
		q.last.Store(int64(q.c.Window()))
	}
}

// OnAppLimited is patch 19's app-limited signal (§4.1.2.4): the send loop ran dry while the controller allowed
// sending, so the inner flows, not the path, set the delivery rate. Marking until the packets in flight are
// delivered is idempotent, so the calls on every dry pass while idle do no harm.
func (q *QUIC) OnAppLimited(inflight int) {
	if q.c != nil {
		q.c.SetAppLimited(inflight)
	}
}

// OnSpuriousLoss: a packet declared lost was acknowledged after all. For a packet abandoned without a congestion
// signal (NoCongestion) there is nothing to undo.
func (q *QUIC) OnSpuriousLoss(pn int64) {
	if q.c == nil {
		return
	}
	for i, a := range q.abandoned {
		if a == pn && pn >= 0 {
			q.abandoned[i] = -1
			return
		}
	}
	q.c.OnSpuriousLoss()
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
	return q.pol.cap(q.c.PacingRate())
}
