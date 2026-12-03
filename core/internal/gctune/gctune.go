// Package gctune is DESIGN19 COST-B, the GC arm of the network extension (实验性, off by default): GOGC above the
// default while the live heap is small, so the collector runs less often, with the 32 MiB soft memory limit the
// engine sets as the backstop. The live heap is the gate: above Ceiling (24 MiB) the arm returns GOGC to 100 until
// the heap is back under Resume (18 MiB), so a large heap never meets a high GOGC near the jetsam limit.
//
// The arm looks at the heap only after a garbage collection (a finalizer on a sentinel object re-armed every cycle),
// never on a timer: an idle tunnel that allocates nothing wakes nothing. It keeps counters in memory for the
// device read-out (COST-A) and stores nothing.
package gctune

import (
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
)

const (
	// MinPercent and MaxPercent bound the arm's GOGC (DESIGN19 §2.2).
	MinPercent = 200
	MaxPercent = 400
	// Ceiling is the live heap above which the arm backs off to the default GOGC; Resume is where it raises GOGC
	// again.
	Ceiling = 24 << 20
	Resume  = 18 << 20
	// defaultPercent is Go's GOGC default, what the arm restores.
	defaultPercent = 100
)

// Stats are the arm's counters since Start.
type Stats struct {
	Percent  int    // the arm's GOGC; 0 when off
	Applied  int    // the GOGC in effect now
	Checks   uint64 // collections the arm looked at
	Backoffs uint64 // times the live heap passed Ceiling
	LiveHeap uint64 // the live heap at the last check, in bytes
}

// hooks are the runtime calls, replaced in tests.
type hooks struct {
	setPercent func(int) int
	liveHeap   func() uint64
}

var runtimeHooks = hooks{setPercent: debug.SetGCPercent, liveHeap: readLiveHeap}

func readLiveHeap() uint64 {
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// arm is the running arm; at most one per process.
type arm struct {
	mu      sync.Mutex
	hooks   hooks
	percent int
	applied int
	stopped bool
	stats   Stats
}

var (
	current   *arm
	currentMu sync.Mutex
)

// Start turns the arm on with GOGC percent, clamped to [MinPercent, MaxPercent]; percent 0 turns it off and
// restores the default. Calling it again replaces the running arm.
func Start(percent int) {
	currentMu.Lock()
	defer currentMu.Unlock()
	if current != nil {
		current.stop()
		current = nil
	}
	if percent <= 0 {
		return
	}
	a := &arm{hooks: runtimeHooks, percent: min(max(percent, MinPercent), MaxPercent)}
	a.stats.Percent = a.percent
	a.check()
	a.watch()
	current = a
}

// Stop turns the arm off and restores the default GOGC.
func Stop() { Start(0) }

// Current returns the running arm's counters, or zero Stats when it is off.
func Current() Stats {
	currentMu.Lock()
	a := current
	currentMu.Unlock()
	if a == nil {
		return Stats{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}

// check applies the gate to the live heap now.
func (a *arm) check() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	live := a.hooks.liveHeap()
	a.stats.Checks++
	a.stats.LiveHeap = live
	want := a.applied
	switch {
	case live > Ceiling:
		if a.applied != defaultPercent {
			a.stats.Backoffs++
		}
		want = defaultPercent
	case live < Resume || a.applied == 0:
		want = a.percent
	}
	if want != a.applied {
		a.hooks.setPercent(want)
		a.applied = want
	}
	a.stats.Applied = a.applied
}

// watch re-arms a finalizer on a fresh sentinel every collection until the arm stops.
func (a *arm) watch() {
	sentinel := new([16]byte)
	runtime.SetFinalizer(sentinel, func(*[16]byte) {
		a.mu.Lock()
		stopped := a.stopped
		a.mu.Unlock()
		if stopped {
			return
		}
		a.check()
		a.watch()
	})
}

// stop restores the default GOGC; the pending finalizer finds the arm stopped and ends.
func (a *arm) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = true
	if a.applied != defaultPercent {
		a.hooks.setPercent(defaultPercent)
	}
	a.applied = defaultPercent
}
