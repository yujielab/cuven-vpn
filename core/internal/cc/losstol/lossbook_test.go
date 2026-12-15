package losstol

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// bookSender is what the loss-book tests need of a controller: both BBR1 and the own-core Controller.
type bookSender interface {
	congestion.Controller
	rawFloor() float64
}

func (b *BBR1) rawFloor() float64       { return b.floor }
func (c *Controller) rawFloor() float64 { return c.floor }

func bookSenders() map[string]func() bookSender {
	return map[string]func() bookSender{
		"BBR1":       func() bookSender { return &BBR1{cfg: Config{}.withDefaults(), inner: stubCC{}} },
		"Controller": func() bookSender { return New(Config{}) },
	}
}

// bookFeed drives a controller over a queue-free 80 ms path, 100 packets a round in two acknowledgement events 40 ms
// apart. Each packet is lost with probability p (the path's random loss). late, if set, names per round the packets
// that arrive late: with refund they are reported lost in the round's first event and refunded as spurious (in the
// same round on odd rounds, after the round ended on even ones); without it they are simply acknowledged, which is
// what the refund must amount to.
type bookFeed struct {
	c   bookSender
	rtt *simRTT
	now time.Time
	pn  int64
	rng *rand.Rand
}

func newBookFeed(c bookSender) *bookFeed {
	f := &bookFeed{c: c, rtt: &simRTT{latest: 80 * time.Millisecond, min: 80 * time.Millisecond, smoothed: 80 * time.Millisecond},
		now: time.Unix(1000, 0), rng: rand.New(rand.NewPCG(7, 8))}
	c.Start(congestion.State{Now: f.now, RTT: f.rtt, MaxDatagramSize: 1200})
	return f
}

func (f *bookFeed) rounds(n int, p float64, late int, refund bool) {
	for r := range n {
		var first, second congestion.AckEvent
		var spurious []int64
		for i := range 100 {
			f.c.OnPacketSent(congestion.SentPacket{Time: f.now, PacketNumber: f.pn, Bytes: 1200, PriorInFlight: i * 1200, AckEliciting: true})
			ev := &first
			if i >= 50 {
				ev = &second
			}
			switch {
			case f.rng.Float64() < p:
				ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: f.pn, Bytes: 1200})
			case i < late && refund:
				first.Lost = append(first.Lost, congestion.LostPacket{PacketNumber: f.pn, Bytes: 1200})
				spurious = append(spurious, f.pn)
			default:
				ev.Acked = append(ev.Acked, congestion.AckedPacket{PacketNumber: f.pn, Bytes: 1200})
			}
			f.pn++
		}
		f.now = f.now.Add(40 * time.Millisecond)
		first.Time, first.PriorInFlight = f.now, 100*1200
		f.c.OnRTTUpdated()
		f.c.OnAckEvent(first)
		if r%2 == 1 {
			for _, pn := range spurious {
				f.c.OnSpuriousLoss(pn)
			}
		}
		f.now = f.now.Add(40 * time.Millisecond)
		second.Time, second.PriorInFlight = f.now, 50*1200
		f.c.OnRTTUpdated()
		f.c.OnAckEvent(second)
		if r%2 == 0 {
			for _, pn := range spurious {
				f.c.OnSpuriousLoss(pn)
			}
		}
	}
}

// blackout is an outage of d on the path: probe timeouts (doubling from 240 ms) with nothing acknowledged, then the
// first acknowledgement, which declares the window that was in flight lost.
func (f *bookFeed) blackout(d time.Duration) {
	var lost congestion.AckEvent
	for i := range 100 {
		f.c.OnPacketSent(congestion.SentPacket{Time: f.now, PacketNumber: f.pn, Bytes: 1200, PriorInFlight: i * 1200, AckEliciting: true})
		lost.Lost = append(lost.Lost, congestion.LostPacket{PacketNumber: f.pn, Bytes: 1200})
		f.pn++
	}
	end := f.now.Add(d)
	for pto := 240 * time.Millisecond; f.now.Add(pto).Before(end); pto *= 2 {
		f.now = f.now.Add(pto)
		f.c.OnPTO(f.now)
	}
	f.now = end
	for range 5 { // the probes that got through
		f.c.OnPacketSent(congestion.SentPacket{Time: f.now, PacketNumber: f.pn, Bytes: 1200, AckEliciting: true})
		lost.Acked = append(lost.Acked, congestion.AckedPacket{PacketNumber: f.pn, Bytes: 1200})
		f.pn++
	}
	f.now = f.now.Add(80 * time.Millisecond)
	lost.Time, lost.PriorInFlight = f.now, 105*1200
	f.c.OnRTTUpdated()
	f.c.OnAckEvent(lost)
}

// TestSpuriousLossRefunded (R21 latency-3): a loss that is reported and then refunded as spurious leaves the floor
// exactly where the same run leaves it when those packets are simply acknowledged, whether the refund arrives in
// the round that counted the loss or after it ended. Without the refund the reordering is learned as loss.
func TestSpuriousLossRefunded(t *testing.T) {
	for name, make_ := range bookSenders() {
		refunded, plain := newBookFeed(make_()), newBookFeed(make_())
		// The floor is learned first: while it is still under DetectFloor, whether a loss probe starts is decided
		// from the floor as it stands when a round ends, before that round's refunds can have arrived.
		refunded.rounds(40, 0.02, 0, false)
		plain.rounds(40, 0.02, 0, false)
		refunded.rounds(120, 0.02, 4, true)
		plain.rounds(120, 0.02, 4, false)
		a, b := refunded.c.rawFloor(), plain.c.rawFloor()
		t.Logf("%s: floor %.5f with 4 %% of packets lost and refunded, %.5f with them acknowledged", name, a, b)
		if a != b {
			t.Errorf("%s: floor %.6f after refunds, %.6f had the losses never been reported", name, a, b)
		}
		if b < 0.005 || b > 0.04 {
			t.Errorf("%s: floor %.4f at 2 %% random loss: the feed does not teach the floor, so the comparison shows nothing", name, b)
		}
		// Reordering alone, on a clean path: nothing to learn.
		clean := newBookFeed(make_())
		clean.rounds(120, 0, 4, true)
		if f := clean.c.rawFloor(); f != 0 {
			t.Errorf("%s: floor %.5f on a clean path with 4 %% spurious losses", name, f)
		}
	}
}

// TestOutageNotLearned (R21 latency-3): a 10 s blackout on a clean path leaves the floor at 0: the window it
// swallowed is declared lost in a round without a queue, which the queue test alone took for random loss. A round
// whose loss is over twice MaxLoss is not learned either, with no probe timeout at all; a round of plain random
// loss within the bound still is (the control).
func TestOutageNotLearned(t *testing.T) {
	for name, make_ := range bookSenders() {
		f := newBookFeed(make_())
		f.rounds(60, 0, 0, false)
		f.blackout(10 * time.Second)
		f.rounds(30, 0, 0, false)
		if got := f.c.rawFloor(); got != 0 {
			t.Errorf("%s: floor %.5f after a 10 s blackout on a clean path, want 0", name, got)
		}

		f = newBookFeed(make_())
		f.rounds(60, 0, 0, false)
		// No probe timeout: over 2 × MaxLoss is not random loss. Two feed rounds at 90 %, because the own-core
		// Controller cuts its rounds by bytes delivered: one that spans the burst and the clean packets after it is
		// still over the bound.
		f.rounds(2, 0.9, 0, false)
		f.rounds(30, 0, 0, false)
		if got := f.c.rawFloor(); got != 0 {
			t.Errorf("%s: floor %.5f after two rounds at 90 %% loss, want 0", name, got)
		}

		f = newBookFeed(make_())
		f.rounds(60, 0, 0, false)
		f.rounds(3, 0.2, 0, false)
		if got := f.c.rawFloor(); got <= 0 {
			t.Errorf("%s: floor %.5f after three rounds at 20 %% loss: random loss within the bound must be learned", name, got)
		}
	}
}

// TestLossBookRestart (the R21 review's G3-1): Start runs again after a path migration, and the loss book starts
// over with the floor. Before, an outage right after a migration "unlearned" a round of the old path: BBR1's count
// of learned rounds went below zero, the next fast-floor step divided by zero, the floor became NaN, and with it
// the pacing rate, on which quic-go swaps the controller for NewReno for the rest of the connection.
func TestLossBookRestart(t *testing.T) {
	senders := bookSenders()
	senders["BBR1 fast floor"] = func() bookSender {
		return &BBR1{cfg: Config{FastFloor: true}.withDefaults(), inner: stubCC{}}
	}
	for name, make_ := range senders {
		f := newBookFeed(make_())
		f.rounds(3, 0.02, 0, false)
		f.c.OnPTO(f.now)
		f.c.Start(congestion.State{Now: f.now, RTT: f.rtt, MaxDatagramSize: 1200}) // the path migrated
		f.c.OnPTO(f.now)
		f.c.OnPTO(f.now) // an outage on the new path
		for i := range 40 {
			f.rounds(1, 0.02, 0, false)
			floor, rate := f.c.rawFloor(), f.c.PacingRate()
			if math.IsNaN(floor) || math.IsInf(floor, 0) || floor < 0 || floor > 1 {
				t.Fatalf("%s: floor %v in round %d after a restart and an outage", name, floor, i)
			}
			if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
				t.Fatalf("%s: pacing rate %v in round %d after a restart and an outage", name, rate, i)
			}
			if b, ok := f.c.(*BBR1); ok && b.learned < 0 {
				t.Fatalf("%s: %d rounds learned in round %d", name, b.learned, i)
			}
		}
		if got := f.c.rawFloor(); got <= 0 {
			t.Errorf("%s: floor %.5f after 40 rounds at 2 %% loss on the new path: nothing learned", name, got)
		}
		// The undo itself is clamped, whatever the book holds.
		if b, ok := f.c.(*BBR1); ok && b.cfg.FastFloor {
			b.learned = 0
			b.book.prev.learned, b.book.prev.valid, b.book.prev.fast, b.book.prev.before = true, true, true, 0.01
			b.book.outage = 2
			f.rounds(6, 0.02, 0, false)
			if b.learned < 0 || math.IsNaN(b.floor) || math.IsInf(b.floor, 0) {
				t.Fatalf("%s: learned %d, floor %v after an undo with nothing learned", name, b.learned, b.floor)
			}
		}
	}
}

// TestNoLossBook (the R21 review's G3-3): Config.NoLossBook is the way back to the learning before the book. A
// refund then changes nothing (the reordering is learned as loss, as it was), an outage's window is learned, and
// the same runs with the book on (the default) are refunded and not learned.
func TestNoLossBook(t *testing.T) {
	for name, off := range map[string]func() bookSender{
		"BBR1": func() bookSender {
			return NewBBR1(Config{NoLossBook: true, Inner: func() congestion.Controller { return stubCC{} }})
		},
		"Controller": func() bookSender { return New(Config{NoLossBook: true}) },
	} {
		on := bookSenders()[name]
		// Reordering on a clean path: 4 % of the packets reported lost and then spurious.
		a, b := newBookFeed(off()), newBookFeed(on())
		a.rounds(120, 0, 4, true)
		b.rounds(120, 0, 4, true)
		if a.c.rawFloor() <= 0 {
			t.Errorf("%s: floor %.5f without the book after 4 %% spurious losses: they were refunded", name, a.c.rawFloor())
		}
		if b.c.rawFloor() != 0 {
			t.Errorf("%s: floor %.5f with the book after 4 %% spurious losses", name, b.c.rawFloor())
		}
		// A restart keeps the switch.
		a.c.Start(congestion.State{Now: a.now, RTT: a.rtt, MaxDatagramSize: 1200})
		a.rounds(120, 0, 4, true)
		if a.c.rawFloor() <= 0 {
			t.Errorf("%s: the book came back on after a restart", name)
		}
		// An outage: two rounds at 90 % loss.
		a, b = newBookFeed(off()), newBookFeed(on())
		for _, f := range []*bookFeed{a, b} {
			f.rounds(60, 0, 0, false)
			f.rounds(2, 0.9, 0, false)
		}
		if a.c.rawFloor() <= 0 {
			t.Errorf("%s: floor %.5f without the book after two rounds at 90 %% loss: not learned", name, a.c.rawFloor())
		}
		if b.c.rawFloor() != 0 {
			t.Errorf("%s: floor %.5f with the book after two rounds at 90 %% loss", name, b.c.rawFloor())
		}
	}
}
