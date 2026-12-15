package wg

import (
	"context"
	"sync/atomic"
	"time"
)

// A stall yields to a network change (R18 robustness's handover prototype, ported in R21 mobile-3b; built in,
// CUVEN_LAB_OFF name "stall-yield").
//
// When Wi-Fi goes away the client learns it twice: a write on the carrier's socket fails (the watchdog is kicked: a
// stall report), and the OS reports the new path (NetworkChanged). Both reach the supervisor within milliseconds of
// each other, in either order. When the stall is taken first, the supervisor confirms it (a probe and a wait of
// max(250 ms, 2·SRTT), on a path that is gone) and then migrates on the path it knew when it started; the network
// change waits behind all of that.
//
// With the switch on, a pending network change is handled before a stall, and one that arrives while the stall is
// being confirmed or migrated cuts that short (the same cancel a reconnect race already takes from NetworkChanged):
// the stall was about the path the OS just left.
//
// The bound: a yield trusts the OS's report over the carrier's own evidence, so a run of reports must not keep a
// real stall from ever being handled (a flapping interface, or path updates that change nothing the carrier needs).
// After stallYieldBurst yields in a row within stallYieldWindow the next stall is confirmed and handled to its end
// whatever arrives meanwhile; a stall handled to its end, or the window passing, starts the count over.
var stallYield atomic.Bool

const (
	stallYieldBurst  = 3
	stallYieldWindow = 10 * time.Second
)

// EnableStallYield turns the yield on or off. Read at each stall.
func EnableStallYield(on bool) { stallYield.Store(on) }

// StallYieldStats counts the yields, process-wide: First is network changes handled before a stall that was
// reported at the same time, Cut stall handlings a network change ended, Bounded stalls handled to their end
// because the bound was reached.
// Resumed counts the stalls taken up again because the network change they yielded to ended on the carrier's own
// path.
type StallYieldStats struct{ First, Cut, Bounded, Resumed uint64 }

var stallYieldCounters struct{ first, cut, bounded, resumed atomic.Uint64 }

// ReadStallYieldStats returns the counters.
func ReadStallYieldStats() StallYieldStats {
	return StallYieldStats{First: stallYieldCounters.first.Load(), Cut: stallYieldCounters.cut.Load(),
		Bounded: stallYieldCounters.bounded.Load(), Resumed: stallYieldCounters.resumed.Load()}
}

// yieldRun is the supervisor's count of yields in a row (only its goroutine touches it).
type yieldRun struct {
	n     int
	since time.Time
}

// allowed reports whether one more yield is within the bound at now.
func (y *yieldRun) allowed(now time.Time) bool {
	if y.n > 0 && now.Sub(y.since) > stallYieldWindow {
		y.n = 0
	}
	return y.n < stallYieldBurst
}

// yielded counts a yield.
func (y *yieldRun) yielded(now time.Time) {
	if y.n == 0 {
		y.since = now
	}
	y.n++
}

// yieldOK reports whether this stall may yield: the switch is on and the bound is not reached. A stall the bound
// keeps from yielding is counted once.
func (m *carrierManager) yieldOK(s *supervisor) bool {
	if !stallYield.Load() {
		return false
	}
	if !s.yields.allowed(time.Now()) {
		stallYieldCounters.bounded.Add(1)
		return false
	}
	return true
}

// stallYields handles a pending network change instead of the stall, and reports whether it did.
func (m *carrierManager) stallYields(ctx context.Context, s *supervisor, ok bool) bool {
	if !ok {
		return false
	}
	select {
	case <-m.netCh:
		stallYieldCounters.first.Add(1)
		s.yields.yielded(time.Now())
		s.stallOwed = true
		m.handleNetwork(ctx, s)
		return true
	default:
		return false
	}
}

// stallScope returns the context a stall is confirmed and migrated under: when it may yield (ok), the next
// NetworkChanged cancels it. end releases it and reports whether a network change cut the stall short; it is
// called exactly once. A stall that was not cut ends the run of yields.
func (m *carrierManager) stallScope(ctx context.Context, s *supervisor, ok bool) (scope context.Context, end func() bool) {
	if !ok {
		return ctx, func() bool { s.yields.n, s.stallOwed = 0, false; return false }
	}
	scope, cancel := context.WithCancel(ctx)
	m.raceCancel.Store(&cancel)
	return scope, func() bool {
		m.raceCancel.Store(nil)
		cut := scope.Err() != nil && ctx.Err() == nil
		cancel()
		if cut {
			stallYieldCounters.cut.Add(1)
			s.yields.yielded(time.Now())
			s.stallOwed = true // the network change is handled next; see stallResume
		} else {
			s.yields.n = 0
			s.stallOwed = false
		}
		return cut
	}
}

// stallResume is called when a network change is found to need nothing of the carrier (handleNetwork's debounce:
// the updates ended on the path the carrier already uses, such as Wi-Fi gone and the same Wi-Fi back, or a flap
// through cellular). A stall that yielded to that change was about this very path and is still unhandled: it is
// posted again, so the carrier is probed and replaced now instead of when the watchdog next fires (the R21
// review's G0-1: 0.8 to 1.5 s to the first packet with the yield against 0.44 s without). The stall that comes
// back is under the same bound as any other.
func (m *carrierManager) stallResume(s *supervisor) {
	if !s.stallOwed {
		return
	}
	s.stallOwed = false
	stallYieldCounters.resumed.Add(1)
	post(m.stallCh)
}
