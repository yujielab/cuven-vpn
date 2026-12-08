package wg

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// Standby-path hedge (R18 efficiency research; prototype, DEFAULT OFF, no gomobile entry yet).
//
// Every single-path client (WireGuard, Hysteria 2, and Solomon today) acts on a dying Wi-Fi path only once the OS
// moves the default route: until then a replacement dialed on the same interface dies with it, so the stall lasts
// as long as the OS takes to give up on Wi-Fi. The hedge uses a second physical path the OS already reports as
// available (cellular while Wi-Fi is primary, Tunnel.SetStandbyPath): on the watchdog's early suspicion (about
// 1–1.5 RTT of ACK silence) phase 1 of a replacement carrier is pre-dialed on the standby interface, never sending
// the request. Then
//
//   - on a confirmed stall the pre-dialed standby leg is installed make-before-break, instead of migrating or
//     redialing on the interface that went silent ("standby-hedge");
//   - with "standby-eager" the swap does not wait for the stall threshold (1 s floor): when the standby leg finishes
//     its handshake and nothing at all has arrived on the primary path since the suspicion, the tunnel moves at
//     once. The evidence is a whole handshake completing on one path during the other's silence.
//
// A hedged tunnel returns to the primary path once a carrier can be connected there again, tried hedgeReturnAfter
// after the swap and then with doubling backoff, and never while the primary is the path the OS itself moved away
// from (NetworkChanged onto the standby interface simply makes the hedge the normal state).
//
// Bounds: one suspicion pre-dial per suspectPredialEvery (5 s) as before; the standby path is never used in Low
// Data Mode (Hint.Constrained); the swap and the return each respect the relay's takeover budget through the
// return backoff (first return ≥ 20 s after the swap). Wire: each leg is an ordinary carrier dial; the relay sees
// the session taken over from another address, as on any network change.

var (
	standbyHedge atomic.Bool
	standbyEager atomic.Bool
)

// EnableStandbyHedge turns the standby-path hedge on or off (default off). Read at each suspicion and stall.
func EnableStandbyHedge(on bool) { standbyHedge.Store(on) }

// EnableStandbyEager lets a ready standby leg take over on suspicion plus continued silence, before the stall
// threshold (default off; needs the hedge).
func EnableStandbyEager(on bool) { standbyEager.Store(on) }

const (
	// hedgeReturnAfter is the first try to return to the primary path after a hedge swap (the carrier switch's
	// minimum gap, carrier_switch.go).
	hedgeReturnAfter = 20 * time.Second
	// hedgeReturnMax bounds the return backoff.
	hedgeReturnMax = 5 * time.Minute
	// hedgeReturnDial bounds one return attempt (both phases on the primary path).
	hedgeReturnDial = 3 * time.Second
)

// StandbyStats counts the hedge's outcomes, process-wide.
type StandbyStats struct {
	Predials uint64 // suspicion or stall pre-dials started on the standby path
	Swaps    uint64 // tunnels moved to the standby path on a confirmed stall
	Eager    uint64 // tunnels moved on suspicion plus silence (standby-eager)
	Returns  uint64 // returns to the primary path
	Spared   uint64 // eager checks that found the primary alive and kept it
}

var standbyCounters struct{ predials, swaps, eager, returns, spared atomic.Uint64 }

// ReadStandbyStats returns the counters.
func ReadStandbyStats() StandbyStats {
	return StandbyStats{
		Predials: standbyCounters.predials.Load(),
		Swaps:    standbyCounters.swaps.Load(),
		Eager:    standbyCounters.eager.Load(),
		Returns:  standbyCounters.returns.Load(),
		Spared:   standbyCounters.spared.Load(),
	}
}

// standbyPath is the manager's standby state.
type standbyPath struct {
	hint atomic.Pointer[netpath.Hint]
	// ch wakes the supervisor when a standby pre-dial finished (standby-eager).
	ch chan struct{}
}

// hedgeState is the supervisor's side.
type hedgeState struct {
	// base is received() when the standby pre-dial started on suspicion; the eager swap needs it unchanged.
	base uint64
	// on: the current carrier runs on the standby path while the OS still reports another primary.
	on           bool
	returnTimer  *time.Timer
	returnBackof time.Duration
}

// SetStandbyPath tells the tunnel which other physical path the OS reports as available right now (cellular while
// Wi-Fi is primary), or with an unavailable hint that there is none. It never blocks.
func (t *Tunnel) SetStandbyPath(h netpath.Hint) {
	if t.mgr == nil {
		return
	}
	if !h.Available {
		t.mgr.standby.hint.Store(nil)
		return
	}
	t.mgr.standby.hint.Store(&h)
}

// standbyFor returns the standby path to hedge the carrier on path cur with, if any.
func (m *carrierManager) standbyFor(cur netpath.Hint) (netpath.Hint, bool) {
	if !standbyHedge.Load() {
		return netpath.Hint{}, false
	}
	h := m.standby.hint.Load()
	if h == nil || !h.Available || h.Constrained() || h.SameInterface(cur) {
		return netpath.Hint{}, false
	}
	if !m.endpointSupported(m.currentEndpoint(), *h) {
		return netpath.Hint{}, false
	}
	return *h, true
}

// startStandbyPredial pre-dials phase 1 on the standby path, and with standby-eager wakes the supervisor when it
// finishes.
func (m *carrierManager) startStandbyPredial(ctx context.Context, s *supervisor, standby netpath.Hint) *predial {
	p := m.startPredial(ctx, standby, false, true)
	if p == nil {
		return nil
	}
	standbyCounters.predials.Add(1)
	s.hedge.base = m.received()
	if standbyEager.Load() {
		crash.Go("wg/carriers_standby eager", func() {
			select {
			case <-p.done:
				post(m.standby.ch)
			case <-ctx.Done():
			}
		})
	}
	return p
}

// handleStandbyReady is the eager swap: the standby leg finished phase 1; if the primary has stayed silent since
// the suspicion, move now.
func (m *carrierManager) handleStandbyReady(ctx context.Context, s *supervisor) {
	p := s.pre
	ac := m.current.Load()
	if p == nil || ac == nil || !standbyEager.Load() || !p.ready() {
		return
	}
	if standby, ok := m.standbyFor(ac.path); !ok || !p.hint.SameInterface(standby) {
		return
	}
	if m.received() != s.hedge.base {
		// Something arrived on the primary: it lives. The pre-dial stays for a stall that may still follow.
		standbyCounters.spared.Add(1)
		return
	}
	if m.swapToStandby(ctx, s, p) {
		standbyCounters.eager.Add(1)
	}
}

// swapToStandby finishes p (phase 2) and installs it while the old carrier still lives.
func (m *carrierManager) swapToStandby(ctx context.Context, s *supervisor, p *predial) bool {
	if s.pre == p {
		s.pre = nil
	}
	stopTimer(&s.preTimer)
	ac, err := m.connectPredialed(ctx, p, p.hint, false)
	if err != nil {
		return false
	}
	m.install(ac, swapReconnect)
	s.arbiter.record(time.Now(), remedyReturn, causeForced, p.hint.Key())
	m.pathChanged(s)
	drain(m.stallCh)
	drain(m.checkCh)
	s.hedge.on = true
	s.hedge.returnBackof = hedgeReturnAfter
	stopTimer(&s.hedge.returnTimer)
	s.hedge.returnTimer = time.NewTimer(jitter(s.hedge.returnBackof))
	return true
}

// stallOnStandby handles a confirmed stall with a standby leg: true when the tunnel moved.
func (m *carrierManager) stallOnStandby(ctx context.Context, s *supervisor, ac *activeCarrier, pre *predial) bool {
	standby, ok := m.standbyFor(ac.path)
	if !ok || pre == nil || !pre.hint.SameInterface(standby) {
		return false
	}
	if m.swapToStandby(ctx, s, pre) {
		standbyCounters.swaps.Add(1)
		return true
	}
	return false
}

// hedgeReturn tries to bring a hedged tunnel back to the primary path.
func (m *carrierManager) hedgeReturn(ctx context.Context, s *supervisor) {
	s.hedge.returnTimer = nil
	if !s.hedge.on {
		return
	}
	ac := m.current.Load()
	primary := m.currentHint()
	if ac == nil || ac.path.SameInterface(primary) {
		// The OS moved to the standby interface itself, or a recovery already replaced the carrier.
		s.hedge.on = false
		return
	}
	rearm := func() {
		s.hedge.returnBackof = min(2*s.hedge.returnBackof, hedgeReturnMax)
		s.hedge.returnTimer = time.NewTimer(jitter(s.hedge.returnBackof))
	}
	if !primary.Available || s.throttle.trial != nil {
		rearm()
		return
	}
	dctx, cancel := context.WithTimeout(ctx, hedgeReturnDial)
	next, err := m.tryCarrier(dctx, ac.conn.kind(), m.currentEndpoint(), primary)
	cancel()
	if err != nil {
		rearm()
		return
	}
	next.path = primary
	m.install(next, swapUpgrade)
	s.arbiter.record(time.Now(), remedyReturn, causeForced, primary.Key())
	m.pathChanged(s)
	s.hedge.on = false
	standbyCounters.returns.Add(1)
}
