package gctune

import (
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

// TestGate: the arm raises GOGC under the ceiling, backs off to the default above it, and returns only under the
// resume level (hysteresis).
func TestGate(t *testing.T) {
	var live uint64
	var set []int
	a := &arm{hooks: hooks{setPercent: func(p int) int { set = append(set, p); return 0 }, liveHeap: func() uint64 { return live }},
		percent: 300}
	for _, step := range []struct {
		live uint64
		want int
	}{
		{10 << 20, 300}, {23 << 20, 300}, {25 << 20, 100}, {20 << 20, 100}, {17 << 20, 300}, {30 << 20, 100},
	} {
		live = step.live
		a.check()
		if a.applied != step.want {
			t.Fatalf("live %d MiB: GOGC %d, want %d", step.live>>20, a.applied, step.want)
		}
	}
	if a.stats.Backoffs != 2 || len(set) != 4 {
		t.Fatalf("backoffs %d, sets %v", a.stats.Backoffs, set)
	}
	a.stop()
	if a.applied != defaultPercent || set[len(set)-1] != defaultPercent {
		t.Fatalf("after stop: applied %d, sets %v", a.applied, set)
	}
}

func TestClampAndOff(t *testing.T) {
	defer Stop()
	for _, c := range []struct{ in, want int }{{50, MinPercent}, {300, 300}, {1000, MaxPercent}} {
		Start(c.in)
		if got := Current().Percent; got != c.want {
			t.Fatalf("Start(%d): percent %d, want %d", c.in, got, c.want)
		}
	}
	Stop()
	if Current() != (Stats{}) {
		t.Fatal("stats after Stop")
	}
	if p := debug.SetGCPercent(100); p != 100 {
		t.Fatalf("GOGC after Stop is %d, want 100", p)
	}
}

// TestRunsOnCollections: with the real runtime, the arm sets GOGC and looks again after each collection, and
// nothing runs while no collection happens.
func TestRunsOnCollections(t *testing.T) {
	defer Stop()
	Start(300)
	if p := debug.SetGCPercent(300); p != 300 {
		t.Fatalf("GOGC %d after Start, want 300", p)
	}
	before := Current().Checks
	for range 5 {
		runtime.GC()
		time.Sleep(10 * time.Millisecond) // finalizers run on their own goroutine
	}
	if got := Current().Checks; got < before+3 {
		t.Fatalf("checks %d -> %d after 5 collections", before, got)
	}
	idle := Current().Checks
	time.Sleep(200 * time.Millisecond)
	if Current().Checks != idle {
		t.Fatal("the arm ran without a collection")
	}
}
