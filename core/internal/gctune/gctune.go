// Package gctune is DESIGN19 COST-B, the GC arm of the network extension (实验性, off by default): GOGC above the
// default, so the collector runs less often, with a soft memory limit as the guard. Go's heap goal is the smaller of
// the GOGC goal and the memory limit's, so near the limit (the engine sets 32 MiB) the limit, not GOGC, decides when
// the collector runs: a high GOGC only saves collections while the live heap is well below the limit (about 10 to
// 13 MiB live at 32 MiB), and costs nothing above that. The arm therefore has no heap gate of its own; it raises
// GOGC only while a soft memory limit is set, and holds GOGC at 100 otherwise. The 24 MiB live heap of DESIGN19 §5 is
// the listing criterion for the device reading, not a threshold here. The arm owns GOGC while it runs: Stop restores
// 100, Go's default (nothing else in the process sets GOGC).
//
// The arm looks only after a garbage collection (a finalizer on a sentinel object re-armed every cycle), never on a
// timer: an idle tunnel that allocates nothing wakes nothing. It keeps counters in memory for the device read-out
// (COST-A) and stores nothing.
package gctune

import (
	"math"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
)

const (
	// MinPercent and MaxPercent bound the arm's GOGC (DESIGN19 §2.2).
	MinPercent = 200
	MaxPercent = 400
	// DefaultPercent is Go's GOGC default, what the arm restores and holds without a memory limit.
	DefaultPercent = 100
)

// Stats are the arm's counters since Start.
type Stats struct {
	Percent  int    // the arm's GOGC; 0 when off
	Applied  int    // the GOGC in effect now (DefaultPercent when off)
	Checks   uint64 // collections the arm looked at (Start's own look is not one)
	Held     uint64 // of those, the ones at which no soft memory limit was set, so GOGC stayed at DefaultPercent
	LiveHeap uint64 // the live heap after the last collection looked at, in bytes; 0 before the first
}

// hooks are the runtime calls, replaced in tests.
type hooks struct {
	setPercent  func(int) int
	liveHeap    func() uint64
	memoryLimit func() int64
}

var runtimeHooks = hooks{setPercent: debug.SetGCPercent, liveHeap: readLiveHeap,
	memoryLimit: func() int64 { return debug.SetMemoryLimit(-1) }}

// readLiveHeap reads the live heap after the last collection; it is only reported.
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
	fired   int // finalizer runs, for tests: a stopped arm runs at most one more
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
	a := &arm{hooks: runtimeHooks, percent: min(max(percent, MinPercent), MaxPercent), applied: DefaultPercent}
	a.stats.Percent = a.percent
	a.apply(false)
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

// apply sets the arm's GOGC when a soft memory limit is set, else DefaultPercent. collected says it runs after a
// collection (counted in Checks).
func (a *arm) apply(collected bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	want := a.percent
	limited := a.hooks.memoryLimit() != math.MaxInt64
	if !limited {
		want = DefaultPercent
	}
	if collected {
		a.stats.Checks++
		a.stats.LiveHeap = a.hooks.liveHeap()
		if !limited {
			a.stats.Held++
		}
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
		a.fired++
		stopped := a.stopped
		a.mu.Unlock()
		if stopped {
			return
		}
		a.apply(true)
		a.watch()
	})
}

// stop restores the default GOGC; the pending finalizer finds the arm stopped and ends.
func (a *arm) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = true
	if a.applied != DefaultPercent {
		a.hooks.setPercent(DefaultPercent)
	}
	a.applied = DefaultPercent
}
