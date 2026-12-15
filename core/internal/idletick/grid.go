package idletick

import (
	"sync/atomic"
	"time"
)

// Grid is a ticker that can skip ticks without losing its phase (R21 efficiency-5). A time.Ticker of period p
// started at t0 fires at t0+p, t0+2p, ...; a loop that has nothing to do on most of those still wakes for each. A
// Grid fires only at the points its owner arms, and every point it fires at is one of the ticker's, so whatever the
// loop sends at a tick leaves at the time the ticker would have sent it.
//
// One goroutine owns a Grid. After each receive from C it arms the next point it needs: Next for the following
// tick, After for the first tick later than some time (a deadline the loop would have noticed at that tick), or
// nothing at all (Park) when only an event can give it work, and Next again when the event comes.
type Grid struct {
	start  time.Time
	period time.Duration
	timer  *time.Timer
	index  int64 // the armed point (or the last one armed): start + index*period
	fires  *atomic.Uint64
}

// NewGrid returns a grid of period from now, with its first tick armed. fires, when set, also counts its timer's
// fires.
func NewGrid(period time.Duration, fires *atomic.Uint64) *Grid {
	now := time.Now()
	return &Grid{start: now, period: period, timer: time.NewTimer(period), index: 1, fires: fires}
}

// C delivers the armed tick.
func (g *Grid) C() <-chan time.Time { return g.timer.C }

// Fired is called after a receive from C: it counts the fire and returns the tick's index (1 for the first), the
// number of ticks a ticker would have delivered by now.
func (g *Grid) Fired() int64 {
	Count(g.fires)
	return g.index
}

// Next arms the first tick after now.
func (g *Grid) Next() { g.After(time.Now()) }

// After arms the first tick later than t (and later than now).
func (g *Grid) After(t time.Time) {
	now := time.Now()
	if t.Before(now) {
		t = now
	}
	g.index = int64(t.Sub(g.start)/g.period) + 1
	g.timer.Reset(g.start.Add(time.Duration(g.index) * g.period).Sub(now))
}

// Park disarms the grid: nothing fires until Next or After.
func (g *Grid) Park() { g.timer.Stop() }

// Stop releases the timer.
func (g *Grid) Stop() { g.timer.Stop() }

// Count adds one timer fire to the process's count (Fires) and to own, when set.
func Count(own *atomic.Uint64) {
	fires.Add(1)
	if own != nil {
		own.Add(1)
	}
}
