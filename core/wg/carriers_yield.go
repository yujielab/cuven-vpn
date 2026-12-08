package wg

import (
	"context"
	"sync/atomic"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// Stall yields to a network change (R18 robustness, handover; prototype, DEFAULT OFF).
//
// When Wi-Fi goes away the client learns it twice: a write on the carrier's socket fails (the watchdog is kicked:
// a stall report), and the OS reports the new path (NetworkChanged). Both reach the supervisor within milliseconds
// of each other, in either order. When the stall is taken first, the supervisor confirms it (a probe and a wait of
// max(250 ms, 2·SRTT), on a path that is gone) and then migrates on the path it knew when it started; the network
// change waits behind all of that. Measured in the handover cell (break-before-make, n in handover.md): the
// resume time is then two-peaked, about 250–330 ms apart.
//
// With the switch on, a pending network change is handled before a stall, and one that arrives while the stall is
// being confirmed or migrated cuts that short (the same cancel a reconnect race already takes from
// NetworkChanged): the stall was about the path the OS just left.

var stallYield atomic.Bool

// EnableStallYield turns the yield on or off (default off). Read at each stall.
func EnableStallYield(on bool) { stallYield.Store(on) }

// StallYieldStats counts the yields, process-wide: First is network changes handled before a stall that was
// reported at the same time, Cut stall handlings a network change ended.
type StallYieldStats struct{ First, Cut uint64 }

var stallYieldCounters struct{ first, cut atomic.Uint64 }

// ReadStallYieldStats returns the counters.
func ReadStallYieldStats() StallYieldStats {
	return StallYieldStats{First: stallYieldCounters.first.Load(), Cut: stallYieldCounters.cut.Load()}
}

// stallYields handles a pending network change instead of the stall, and reports whether it did.
func (m *carrierManager) stallYields(ctx context.Context, s *supervisor) bool {
	if !stallYield.Load() {
		return false
	}
	select {
	case <-m.netCh:
		stallYieldCounters.first.Add(1)
		m.handleNetwork(ctx, s)
		return true
	default:
		return false
	}
}

// stallScope returns the context a stall is confirmed and migrated under: with the switch on, the next
// NetworkChanged cancels it. end releases it and reports whether a network change cut the stall short; it is
// called exactly once.
func (m *carrierManager) stallScope(ctx context.Context) (scope context.Context, end func() bool) {
	if !stallYield.Load() {
		return ctx, func() bool { return false }
	}
	scope, cancel := context.WithCancel(ctx)
	m.raceCancel.Store(&cancel)
	return scope, func() bool {
		m.raceCancel.Store(nil)
		cut := scope.Err() != nil && ctx.Err() == nil
		cancel()
		if cut {
			stallYieldCounters.cut.Add(1)
		}
		return cut
	}
}

// EnableOrderedRetransmit makes this process's QUIC connections retransmit a stream's lost data lowest offset first
// (quic-go's R18 handover patch, cuven_retransmit.go; default off): the client's side of the relay's
// -ordered-retransmit, for a TCP-TERM upload across a path migration.
func EnableOrderedRetransmit(on bool) { quic.SetOrderedStreamRetransmission(on) }

// EnableEagerMigration lets the HTTPS/3 carrier move to a new path with the path's first probe when the old path
// is already gone (netpath eager.go; default off). A relay with -eager-migration then answers one round trip sooner.
func EnableEagerMigration(on bool) { netpath.SetEagerMigration(on) }
