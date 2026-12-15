package losstol

import (
	"sync/atomic"
	"time"
)

// FloorSample is what a loss-tolerant sender has learned about its path's random loss, for a reader outside the
// connection's run loop (R21 loss-2a: Rome's udpfec gate; loss-4: tail repair).
//
// Floor is the raw floor: AmbientLoss is 0 under DetectFloor (0.5 %), where the sender does not compensate, but a
// path losing 0.3 % still wants loss repair. Rounds counts the rounds the sender has finished, so a reader can tell
// one round's floor from the next.
//
// The policer hold: under a hold, and for a while after, the floor is not the path's random loss but what a token
// bucket drops of the sender's own excess. HasHold says the sender has held at least once; HoldAge is how long
// before the sample's round ended the latest hold ended (negative: it still runs), measured in the sender's own
// clock. That clock is the connection's (quic-go's monotonic time), which on Darwin stops while the device
// sleeps, so its instants must not be compared with time.Now(): only the difference leaves the sender (the R21
// review's G3-1: the hold's end was published as a wall instant, and after enough sleep a hold never held).
// At is time.Now() when the sample was published, with its monotonic reading, for the time since.
//
// Learned counts the rounds the floor was learned from. A sender that cannot learn has a floor of 0 whatever the
// path loses: one that is app-limited in STARTUP (a low-rate real-time flow never leaves it), or whose every round
// has a standing queue. A reader must not take that 0 for a clean path.
type FloorSample struct {
	Floor   float64
	Rounds  uint64
	Learned uint64
	HasHold bool
	HoldAge time.Duration
	At      time.Time
}

// HeldWithin reports whether a policer hold is running at now or ended less than clear before it. now and At
// must both come from time.Now(); a zero At (a sample made by hand) counts as published at now.
func (s FloorSample) HeldWithin(clear time.Duration, now time.Time) bool {
	if !s.HasHold {
		return false
	}
	age := s.HoldAge
	if !s.At.IsZero() {
		age += now.Sub(s.At)
	}
	return age < clear
}

// FloorSource is a sender that publishes its FloorSample; safe for concurrent use.
type FloorSource interface{ RawFloor() FloorSample }

var (
	_ FloorSource = (*BBR1)(nil)
	_ FloorSource = (*Controller)(nil)
)

// floorPub is the published sample: written at each round's end on the run loop, read from anywhere.
type floorPub struct {
	snap            atomic.Pointer[FloorSample]
	rounds, learned uint64 // the run loop's
	notify          atomic.Pointer[func(FloorSample)]
}

// FloorNotifier is a sender that calls fn with its FloorSample at the end of each of its rounds, on the
// connection's run loop (fn must not block or call back into the connection's congestion control); nil stops it.
// It costs no timer: a sender with no traffic has no rounds. Rome's tail repair sets its rate from it.
type FloorNotifier interface{ NotifyFloor(fn func(FloorSample)) }

var (
	_ FloorNotifier = (*BBR1)(nil)
	_ FloorNotifier = (*Controller)(nil)
)

// NotifyFloor implements FloorNotifier.
func (b *BBR1) NotifyFloor(fn func(FloorSample)) { b.pub.setNotify(fn) }

// NotifyFloor implements FloorNotifier.
func (c *Controller) NotifyFloor(fn func(FloorSample)) { c.pub.setNotify(fn) }

func (p *floorPub) setNotify(fn func(FloorSample)) {
	if fn == nil {
		p.notify.Store(nil)
		return
	}
	p.notify.Store(&fn)
}

// publish is called at a round's end: now is the sender's clock at that moment and holdEnd, in the same clock,
// when its latest hold ends or ended (zero: never held).
func (p *floorPub) publish(floor float64, learned bool, holdEnd, now time.Time) {
	if learned {
		p.learned++
	}
	p.rounds++
	s := &FloorSample{Floor: floor, Rounds: p.rounds, Learned: p.learned, At: time.Now()}
	if !holdEnd.IsZero() {
		s.HasHold, s.HoldAge = true, now.Sub(holdEnd)
	}
	p.snap.Store(s)
	if fn := p.notify.Load(); fn != nil {
		(*fn)(*s)
	}
}

func (p *floorPub) sample() FloorSample {
	if s := p.snap.Load(); s != nil {
		return *s
	}
	return FloorSample{}
}

// RawFloor is b's learned floor, its round count and its latest policer hold.
func (b *BBR1) RawFloor() FloorSample { return b.pub.sample() }

// RawFloor is c's learned floor and its round count; the own-core controller has no policer hold.
func (c *Controller) RawFloor() FloorSample { return c.pub.sample() }
