package losstol

import (
	"math"
	"sync/atomic"
	"time"
)

// FloorSample is what a loss-tolerant sender has learned about its path's random loss, for a reader outside the
// connection's run loop (R21 loss-2a: Rome's udpfec gate).
//
// Floor is the raw floor: AmbientLoss is 0 under DetectFloor (0.5 %), where the sender does not compensate, but a
// path losing 0.3 % still wants loss repair. Rounds counts the rounds the sender has finished, so a reader can tell
// one round's floor from the next. HoldEnd is when the latest policer hold ends or ended (zero: never held): under
// a hold the floor is not the path's random loss but what a token bucket drops of the sender's own excess.
//
// Learned counts the rounds the floor was learned from. A sender that cannot learn has a floor of 0 whatever the
// path loses: one that is app-limited in STARTUP (a low-rate real-time flow never leaves it), or whose every round
// has a standing queue. A reader must not take that 0 for a clean path.
type FloorSample struct {
	Floor   float64
	Rounds  uint64
	Learned uint64
	HoldEnd time.Time
}

// FloorSource is a sender that publishes its FloorSample; safe for concurrent use.
type FloorSource interface{ RawFloor() FloorSample }

var (
	_ FloorSource = (*BBR1)(nil)
	_ FloorSource = (*Controller)(nil)
)

// floorPub is the published sample: written at each round's end on the run loop, read from anywhere.
type floorPub struct {
	floor, rounds, learned atomic.Uint64
	holdEnd                atomic.Int64 // Unix nanoseconds; 0: never held
	notify                 atomic.Pointer[func(FloorSample)]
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

func (p *floorPub) publish(floor float64, learned bool, holdEnd time.Time) {
	if learned {
		p.learned.Add(1)
	}
	p.floor.Store(math.Float64bits(floor))
	if !holdEnd.IsZero() {
		p.holdEnd.Store(holdEnd.UnixNano())
	}
	p.rounds.Add(1)
	if fn := p.notify.Load(); fn != nil {
		(*fn)(p.sample())
	}
}

func (p *floorPub) sample() FloorSample {
	s := FloorSample{Floor: math.Float64frombits(p.floor.Load()), Rounds: p.rounds.Load(), Learned: p.learned.Load()}
	if ns := p.holdEnd.Load(); ns != 0 {
		s.HoldEnd = time.Unix(0, ns)
	}
	return s
}

// RawFloor is b's learned floor, its round count and its latest policer hold.
func (b *BBR1) RawFloor() FloorSample { return b.pub.sample() }

// RawFloor is c's learned floor and its round count; the own-core controller has no policer hold.
func (c *Controller) RawFloor() FloorSample { return c.pub.sample() }
