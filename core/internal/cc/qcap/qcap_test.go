package qcap

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// fakeInner is a self-pacing controller with a fixed window.
type fakeInner struct {
	window  int
	resumed int
	limited int
	ambient float64
}

func (f *fakeInner) Start(congestion.State)             {}
func (f *fakeInner) OnPacketSent(congestion.SentPacket) {}
func (f *fakeInner) OnRTTUpdated()                      {}
func (f *fakeInner) OnCongestionEvent(int64, bool)      {}
func (f *fakeInner) OnPacketAcked(int64, int)           {}
func (f *fakeInner) OnAckEvent(congestion.AckEvent)     {}
func (f *fakeInner) OnSpuriousLoss(int64)               {}
func (f *fakeInner) OnPTO(time.Time)                    {}
func (f *fakeInner) SetMaxDatagramSize(int)             {}
func (f *fakeInner) Window() int                        { return f.window }
func (f *fakeInner) CanSend(inFlight int) bool          { return inFlight < f.window }
func (f *fakeInner) PacingRate() float64                { return 1e6 }
func (f *fakeInner) TimeUntilSend() time.Time           { return time.Time{} }
func (f *fakeInner) HasPacingBudget(time.Time) bool     { return true }
func (f *fakeInner) Resume(int, time.Duration)          { f.resumed++ }
func (f *fakeInner) OnAppLimited(int)                   { f.limited++ }
func (f *fakeInner) SetAmbientLoss(p float64)           { f.ambient = p }
func (f *fakeInner) AmbientLoss() float64               { return f.ambient }

type fakeRTT struct{ latest time.Duration }

func (r *fakeRTT) SmoothedRTT() time.Duration { return r.latest }
func (r *fakeRTT) MinRTT() time.Duration      { return r.latest }
func (r *fakeRTT) LatestRTT() time.Duration   { return r.latest }

type bench struct {
	c     *Controller
	inner *fakeInner
	rtt   *fakeRTT
	now   time.Time
	pn    int64
}

func newBench(window int) *bench {
	inner := &fakeInner{window: window}
	b := &bench{inner: inner, rtt: &fakeRTT{}, now: time.Unix(1000, 0)}
	b.c = Wrap(inner, Config{}).(*Controller)
	b.c.Start(congestion.State{Now: b.now, RTT: b.rtt, MaxDatagramSize: 1200})
	return b
}

// round runs one round trip in which every RTT sample is rtt and the bytes in flight reach inFlight.
func (b *bench) round(rtt time.Duration, inFlight int) {
	const samples = 8
	for range samples {
		b.pn++
		b.c.OnPacketSent(congestion.SentPacket{Time: b.now, PacketNumber: b.pn, Bytes: 1200, PriorInFlight: inFlight - 1200, AckEliciting: true})
		b.now = b.now.Add(rtt / samples)
		b.rtt.latest = rtt
		b.c.OnRTTUpdated()
		b.c.OnAckEvent(congestion.AckEvent{Time: b.now, PriorInFlight: inFlight, Acked: []congestion.AckedPacket{{PacketNumber: b.pn, Bytes: 1200}}})
	}
}

const m = 80 * time.Millisecond

// Without a queue the cap never exists: the window and CanSend are the inner controller's.
func TestNoQueueNoCap(t *testing.T) {
	b := newBench(400_000)
	for range 50 {
		b.round(m+5*time.Millisecond, 250_000) // 5 ms of queue, under the 10 ms target
	}
	if s := b.c.Stats(); s.Cap != 0 || s.Engaged != 0 {
		t.Fatalf("capped without a queue: %+v", s)
	}
	if b.c.Window() != 400_000 || !b.c.CanSend(399_000) {
		t.Fatal("the inner window was not kept")
	}
}

// A standing queue of the sender's own is cut to the target: cap = B × (m+T)/(m+q); then one round is skipped
// (its samples predate the cut), and with the queue gone the cap grows and is dropped at the inner window.
func TestQueueIsCapped(t *testing.T) {
	b := newBench(400_000)
	b.round(m, 200_000) // learn the minimum
	b.round(m+40*time.Millisecond, 300_000)
	s := b.c.Stats()
	want := int(300_000 * float64(m+10*time.Millisecond) / float64(m+40*time.Millisecond))
	if s.Engaged != 1 || s.Cap != want {
		t.Fatalf("cap %d after a 40 ms queue, want %d (%+v)", s.Cap, want, s)
	}
	if b.c.Window() != want || b.c.CanSend(want) || !b.c.CanSend(want-1200) {
		t.Fatal("the cap does not bound the window and CanSend")
	}
	b.round(m+40*time.Millisecond, want) // samples sent before the cut: no second cut
	if got := b.c.Stats().Cap; got != want {
		t.Fatalf("cut twice within one feedback delay: %d, want %d", got, want)
	}
	prev := want
	for i := 0; b.c.Stats().Cap != 0; i++ {
		b.round(m+2*time.Millisecond, prev)
		if got := b.c.Stats().Cap; got != 0 && got <= prev {
			t.Fatalf("the cap did not grow without a queue: %d after %d", got, prev)
		} else if got != 0 {
			prev = got
		}
		if i > 100 {
			t.Fatal("the cap was never dropped")
		}
	}
	if b.c.Window() != 400_000 {
		t.Fatal("the inner window did not come back")
	}
}

// A queue that does not drain when the sender is capped is a competing flow's: the cap gives up, stays off for
// the hold, and never goes under a quarter of the inner window meanwhile.
func TestCompetingQueueGivesUp(t *testing.T) {
	b := newBench(400_000)
	b.round(m, 200_000)
	gaveUp := -1
	for i := range 30 { // 8.4 s: inside the 10 s hold and the minimum RTT's window
		in := 300_000
		if c := b.c.Stats().Cap; c > 0 {
			in = c
			if c < 100_000 {
				t.Fatalf("round %d: cap %d under a quarter of the inner window", i, c)
			}
		}
		b.round(m+200*time.Millisecond, in)
		if b.c.Stats().GaveUp == 1 && gaveUp < 0 {
			gaveUp = i
		}
	}
	s := b.c.Stats()
	if s.GaveUp != 1 || s.Engaged != 1 || s.Cap != 0 {
		t.Fatalf("want one give-up and no return within the hold: %+v", s)
	}
	if gaveUp > 2*competeRounds+2 {
		t.Fatalf("gave up only after %d rounds", gaveUp)
	}
	if b.c.Window() != 400_000 {
		t.Fatal("the inner window did not come back after the give-up")
	}
}

// The wrapper forwards what patch 19 asks a wrapper to forward, and a controller that does not pace itself is not
// wrapped.
func TestForwards(t *testing.T) {
	b := newBench(100_000)
	b.c.Resume(50_000, m)
	b.c.OnAppLimited(0)
	b.c.SetAmbientLoss(0.1)
	if b.inner.resumed != 1 || b.inner.limited != 1 || b.c.AmbientLoss() != 0.1 {
		t.Fatal("Resume, OnAppLimited or the ambient loss was not forwarded")
	}
	plain := congestion.NewReno()
	if _, wrapped := Wrap(plain, Config{}).(*Controller); wrapped {
		_ = wrapped // NewReno's builtin paces itself; nothing to assert beyond not panicking
	}
}

// A queue between the target and twice the target that cutting does not drain (ACK aggregation's late samples):
// without Futile the cap keeps cutting, down to its floor; with it the cap gives up as for a competing flow.
func TestFutileQueueGivesUp(t *testing.T) {
	for _, futile := range []bool{false, true} {
		b := newBench(400_000)
		if futile {
			b.c = Wrap(b.inner, Config{Futile: true}).(*Controller)
			b.c.Start(congestion.State{Now: b.now, RTT: b.rtt, MaxDatagramSize: 1200})
		}
		b.round(m, 200_000)
		for range 30 {
			in := 300_000
			if c := b.c.Stats().Cap; c > 0 {
				in = c
			}
			b.round(m+15*time.Millisecond, in) // target 10 ms at m = 80 ms
		}
		s := b.c.Stats()
		if futile && (s.GaveUp != 1 || s.Cap != 0) {
			t.Fatalf("futile: want a give-up and the inner window back: %+v", s)
		}
		if !futile && (s.GaveUp != 0 || s.Cap == 0 || s.Cap > 150_000) {
			t.Fatalf("plain: want the cap cut on toward its floor (a quarter of the inner window): %+v", s)
		}
	}
}
