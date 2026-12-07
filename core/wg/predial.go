package wg

import (
	"context"
	"sync/atomic"
	"time"
)

// Pre-dial on suspicion (DESIGN19 REL-2 reduced, PROBE-4; the Solomon push). The stall path used to run the probe,
// then a QUIC migration, then a fresh race with its head start, one after another: onto a path that drops UDP that
// cost probe + migration timeout + head start + TCP dial before traffic flowed again. Now:
//   - while the stall probe is out, a speculative TCP phase 1 (TCP and TLS, no request) dials beside it;
//   - once the stall is confirmed, the QUIC migration gets max(300 ms, 3 × SRTT); if it has not succeeded by then,
//     the pre-dialed TCP is authorized at once (one round trip: the request and its early probe), so the swap follows
//     detection by about one RTT;
//   - exactly one leg ever sends a request, so a speculative dial never creates or takes over a relay session; an
//     unused one is closed (abandon);
//   - at most one speculative TCP dial per network per preDialSpacing.
//
// EnablePreDial(false) restores the sequential path.

var preDialOff atomic.Bool

// EnablePreDial turns pre-dial on suspicion on (the default) or off.
func EnablePreDial(on bool) { preDialOff.Store(!on) }

const (
	preDialSpacing    = 60 * time.Second
	minMigrateBudget  = 300 * time.Millisecond
	preDialMaxPending = 10 * time.Second
)

// preDialState is the supervisor's: when each network last had a speculative dial.
type preDialState struct {
	last map[string]time.Time
}

// preDialResult is a speculative TCP phase 1's outcome.
type preDialResult struct {
	pending pendingCarrier
	err     error
}

// startPreDial starts a speculative TCP phase 1 for ac's stall when allowed, and returns its result channel, or nil.
func (m *carrierManager) startPreDial(ctx context.Context, s *supervisor, ac *activeCarrier) <-chan preDialResult {
	now := time.Now()
	if preDialOff.Load() || ac.conn.kind() != CarrierHTTPS3 || !m.allowed[CarrierTCP] || m.caches.memory.tcpUnsupported(now) {
		return nil
	}
	network := m.currentHint().Key()
	if s.preDial.last == nil {
		s.preDial.last = map[string]time.Time{}
	}
	if at, ok := s.preDial.last[network]; ok && now.Sub(at) < preDialSpacing {
		return nil
	}
	s.preDial.last[network] = now
	out := make(chan preDialResult, 1)
	endpoint, hint := m.currentEndpoint(), m.currentHint()
	go func() {
		dctx, cancel := context.WithTimeout(ctx, phaseOneTimeout)
		defer cancel()
		p, err := m.dialPhaseOne(dctx, CarrierTCP, endpoint, hint)
		out <- preDialResult{p, err}
	}()
	return out
}

// dropPreDial closes a speculative dial that was not used, whenever it finishes.
func dropPreDial(ch <-chan preDialResult) {
	if ch == nil {
		return
	}
	go func() {
		select {
		case r := <-ch:
			if r.pending != nil {
				r.pending.abandon()
			}
		case <-time.After(preDialMaxPending):
		}
	}()
}

// usePreDial authorizes the speculative TCP leg once the stall is confirmed and installs it. It reports whether the
// tunnel now runs on it; on false the caller recovers as usual.
func (m *carrierManager) usePreDial(ctx context.Context, s *supervisor, ch <-chan preDialResult) bool {
	var r preDialResult
	select {
	case r = <-ch:
	case <-ctx.Done():
		dropPreDial(ch)
		return false
	}
	if r.err != nil || r.pending == nil {
		return false
	}
	ac, err := m.finish(ctx, r.pending, m.currentEndpoint())
	if err != nil {
		return false
	}
	// As recover does after its race: the storm guard counts it, the arbiter records the forced change, and stalls
	// reported meanwhile were about the old carrier.
	s.storm = stormState{attempt: s.storm.attempt + 1, at: time.Now().UnixNano()}
	m.install(ac, swapReconnect)
	s.arbiter.record(time.Now(), remedyReturn, causeForced, m.currentHint().Key())
	drain(m.stallCh)
	drain(m.checkCh)
	return true
}
