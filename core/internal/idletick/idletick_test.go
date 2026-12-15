package idletick

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// While Idle holds, no timer fires at all; activity resumes the period; done ends a parked Run.
func TestRunParksWhileIdle(t *testing.T) {
	var idle atomic.Bool
	wake := make(chan struct{}, 1)
	done := make(chan struct{})
	var calls atomic.Int64
	o := Options{
		Idle: idle.Load,
		Wait: func(done <-chan struct{}) bool {
			select {
			case <-wake:
				return true
			case <-done:
				return false
			}
		},
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		Run(done, 2*time.Millisecond, o, func(time.Time) bool { calls.Add(1); return true })
	}()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 5 {
		if time.Now().After(deadline) {
			t.Fatal("the sampler does not tick while active")
		}
		time.Sleep(time.Millisecond)
	}
	idle.Store(true)
	time.Sleep(20 * time.Millisecond) // a tick under way ends; Run parks
	before, firesBefore := calls.Load(), Fires()
	time.Sleep(100 * time.Millisecond) // 50 periods
	if got := calls.Load() - before; got != 0 {
		t.Fatalf("%d samples while idle", got)
	}
	if got := Fires() - firesBefore; got != 0 {
		t.Fatalf("%d timer fires while idle: an idle sampler must add none to the keepers' count", got)
	}
	idle.Store(false)
	wake <- struct{}{}
	for calls.Load() < before+5 {
		if time.Now().After(deadline) {
			t.Fatal("the sampler did not resume after activity")
		}
		time.Sleep(time.Millisecond)
	}
	idle.Store(true)
	time.Sleep(20 * time.Millisecond)
	close(done)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("a parked Run did not end with done")
	}
}

// With Backoff, samples without activity space out to the bound and one with activity restores the period.
func TestRunBacksOff(t *testing.T) {
	done := make(chan struct{})
	var active atomic.Bool
	var times []time.Time
	stamp := make(chan time.Time, 64)
	go Run(done, 2*time.Millisecond, Options{Backoff: 32 * time.Millisecond}, func(now time.Time) bool {
		stamp <- now
		return active.Load()
	})
	defer close(done)
	collect := func(n int) {
		t.Helper()
		times = times[:0]
		for range n {
			select {
			case at := <-stamp:
				times = append(times, at)
			case <-time.After(5 * time.Second):
				t.Fatal("no tick")
			}
		}
	}
	collect(8) // 2, 4, 8, 16, 32, 32, 32 ms apart
	if last := times[7].Sub(times[6]); last < 24*time.Millisecond {
		t.Fatalf("after seven quiet samples the wait is %v, want the 32 ms bound", last)
	}
	active.Store(true)
	collect(1) // this sample sees activity and restores the period
	collect(6)
	if span := times[5].Sub(times[0]); span > 60*time.Millisecond {
		t.Fatalf("five periods after activity took %v, want about 10 ms", span)
	}
}

// A Grid's ticks are a ticker's: armed one after another they fall on the same instants, and after a park the next
// tick is the ticker's next, not a period after the wake.
func TestGridKeepsThePhase(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const period = 250 * time.Millisecond
		start := time.Now()
		var own atomic.Uint64
		g := NewGrid(period, &own)
		defer g.Stop()
		for want := int64(1); want <= 8; want++ {
			at := <-g.C()
			if got := g.Fired(); got != want || at.Sub(start) != time.Duration(want)*period {
				t.Fatalf("tick %d (index %d) at %v", want, got, at.Sub(start))
			}
			g.Next()
		}
		// Parked for 10.1 s from tick 8: no fire; resumed, the next tick is the grid's (index 49 at 12.25 s).
		g.Park()
		time.Sleep(10*time.Second + 100*time.Millisecond)
		synctest.Wait()
		if own.Load() != 8 {
			t.Fatalf("%d fires, want 8: a parked grid fired", own.Load())
		}
		g.Next()
		at := <-g.C()
		if got := g.Fired(); got != 49 || at.Sub(start) != 49*period {
			t.Fatalf("after the park: index %d at %v, want 49 at %v", got, at.Sub(start), 49*period)
		}
		// After: the first tick later than a deadline, never the deadline's own instant.
		g.After(start.Add(15 * time.Second)) // exactly tick 60
		at = <-g.C()
		if got := g.Fired(); got != 61 || at.Sub(start) != 61*period {
			t.Fatalf("After a tick's own instant: index %d at %v, want 61", got, at.Sub(start))
		}
		g.After(start.Add(20*time.Second + time.Millisecond))
		at = <-g.C()
		if got := g.Fired(); got != 81 || at.Sub(start) != 81*period {
			t.Fatalf("After 20.001 s: index %d at %v, want 81", got, at.Sub(start))
		}
	})
}
