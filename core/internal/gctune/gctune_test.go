package gctune

import (
	"math"
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

// TestLimitGuard: the arm raises GOGC only while a soft memory limit is set, holds the default (and counts it)
// otherwise, and counts only collections as checks.
func TestLimitGuard(t *testing.T) {
	limit := int64(math.MaxInt64)
	var set []int
	a := &arm{hooks: hooks{
		setPercent:  func(p int) int { set = append(set, p); return 0 },
		liveHeap:    func() uint64 { return 7 << 20 },
		memoryLimit: func() int64 { return limit },
	}, percent: 300, applied: DefaultPercent}
	a.apply(false) // Start's look: no limit yet
	if a.applied != DefaultPercent || len(set) != 0 || a.stats.Checks != 0 || a.stats.Held != 0 {
		t.Fatalf("without a limit at start: applied %d, sets %v, stats %+v", a.applied, set, a.stats)
	}
	a.apply(true)
	if a.applied != DefaultPercent || a.stats.Checks != 1 || a.stats.Held != 1 || a.stats.LiveHeap != 7<<20 {
		t.Fatalf("a collection without a limit: applied %d, stats %+v", a.applied, a.stats)
	}
	limit = 32 << 20
	a.apply(true)
	if a.applied != 300 || a.stats.Checks != 2 || a.stats.Held != 1 || len(set) != 1 || set[0] != 300 {
		t.Fatalf("with a limit: applied %d, sets %v, stats %+v", a.applied, set, a.stats)
	}
	limit = math.MaxInt64
	a.apply(true)
	if a.applied != DefaultPercent || a.stats.Held != 2 {
		t.Fatalf("limit removed: applied %d, stats %+v", a.applied, a.stats)
	}
	a.stop()
	a.apply(true)
	if a.applied != DefaultPercent || a.stats.Checks != 3 {
		t.Fatalf("after stop: applied %d, stats %+v", a.applied, a.stats)
	}
}

// withLimit sets a soft memory limit for the test and restores the previous one.
func withLimit(t *testing.T, limit int64) {
	previous := debug.SetMemoryLimit(limit)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
}

func TestOffByDefault(t *testing.T) {
	if Current() != (Stats{}) {
		t.Fatalf("stats before any Start: %+v", Current())
	}
	if p := debug.SetGCPercent(DefaultPercent); p != DefaultPercent {
		t.Fatalf("GOGC %d before any Start", p)
	}
}

func TestClampAndOff(t *testing.T) {
	withLimit(t, 32<<20)
	defer Stop()
	for _, c := range []struct{ in, want int }{{50, 200}, {300, 300}, {1000, 400}} {
		Start(c.in)
		if got := Current(); got.Percent != c.want || got.Applied != c.want {
			t.Fatalf("Start(%d): %+v, want %d", c.in, got, c.want)
		}
		if p := debug.SetGCPercent(c.want); p != c.want {
			t.Fatalf("Start(%d): GOGC %d", c.in, p)
		}
	}
	Stop()
	if Current() != (Stats{}) {
		t.Fatal("stats after Stop")
	}
	if p := debug.SetGCPercent(DefaultPercent); p != DefaultPercent {
		t.Fatalf("GOGC after Stop is %d, want 100", p)
	}
}

// TestNoLimitHoldsDefault: with the real runtime and no soft memory limit, the arm keeps GOGC 100.
func TestNoLimitHoldsDefault(t *testing.T) {
	withLimit(t, math.MaxInt64)
	defer Stop()
	Start(300)
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	if p := debug.SetGCPercent(DefaultPercent); p != DefaultPercent {
		t.Fatalf("GOGC %d without a memory limit", p)
	}
	if s := Current(); s.Applied != DefaultPercent || s.Held == 0 {
		t.Fatalf("stats %+v", s)
	}
}

// TestRunsOnCollections: with the real runtime, the arm sets GOGC and looks again after each collection, reads a
// non-zero live heap, and nothing runs while no collection happens.
func TestRunsOnCollections(t *testing.T) {
	withLimit(t, 32<<20)
	defer Stop()
	Start(300)
	if p := debug.SetGCPercent(300); p != 300 {
		t.Fatalf("GOGC %d after Start, want 300", p)
	}
	if Current().Checks != 0 {
		t.Fatal("Start's own look counted as a collection")
	}
	for range 5 {
		runtime.GC()
		time.Sleep(10 * time.Millisecond) // finalizers run on their own goroutine
	}
	s := Current()
	if s.Checks < 3 || s.LiveHeap == 0 || s.Held != 0 {
		t.Fatalf("after 5 collections: %+v", s)
	}
	idle := Current().Checks
	time.Sleep(200 * time.Millisecond)
	if Current().Checks != idle {
		t.Fatal("the arm ran without a collection")
	}
}

// TestStopThenCollect: a collection after Stop never brings the arm's GOGC back.
func TestStopThenCollect(t *testing.T) {
	withLimit(t, 32<<20)
	Start(400)
	currentMu.Lock()
	a := current
	currentMu.Unlock()
	a.mu.Lock()
	before := a.fired
	a.mu.Unlock()
	Stop()
	for range 5 {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	if p := debug.SetGCPercent(DefaultPercent); p != DefaultPercent {
		t.Fatalf("GOGC %d after Stop and collections", p)
	}
	if Current() != (Stats{}) {
		t.Fatalf("stats after Stop: %+v", Current())
	}
	// The pending sentinel's finalizer runs once and does not re-arm: at most one run after Stop.
	a.mu.Lock()
	after := a.fired
	a.mu.Unlock()
	if after-before > 1 {
		t.Fatalf("a stopped arm's finalizer ran %d times over 5 collections", after-before)
	}
}
