package wg

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// Fast recovery (DESIGN19 REL-2 + PROBE-4): pre-dial on suspicion, make-before-break swap.
//
// When the stall watchdog suspects the path, the supervisor starts a speculative carrier (QUIC handshake and
// SETTINGS, or TCP and TLS: phase 1 only) beside the confirming probe. A speculative leg never sends the request:
// nothing reaches the relay's session table until the supervisor hands the winner to phase 2, so exactly one leg
// ever sends CONNECT and a losing leg never creates or takes over a relay session. If the probe answers, the leg is
// closed. If the probe fails, the pre-dialed leg goes straight to phase 2 and is installed while the old carrier
// still lives (install retires it after the overlap): recovery about one round trip after the probe's verdict,
// instead of a full race.
//
// On a path change the TCP leg is pre-dialed beside the QUIC migration, so a migration that fails on a network that
// blocks UDP continues on TCP at once. A network the carrier memory already knows as UDP-impaired skips the
// migration and goes TCP-first.
//
// Bounds (DESIGN19 §3 row 5): at most one speculative TCP connection per 60 s per network, actively closed when
// unused; the TCP leg races only when the interface changed or the current carrier is not a QUIC carrier that worked
// on this network. Nothing is persisted.

var (
	// predialOn: pre-dial on suspicion and on a path change (switch "predial").
	predialOn atomic.Bool
	// predialSkipMigrate: a confirmed QUIC stall with a ready pre-dialed leg swaps to it instead of first trying a
	// QUIC migration on the stalled connection (switch "predial-swap-first").
	predialSkipMigrate atomic.Bool
	// tcpFirstOnBlockedUDP: a path change onto a network known to block or impair UDP goes to TCP without trying the
	// QUIC migration first (switch "tcp-first-blocked-udp").
	tcpFirstOnBlockedUDP atomic.Bool
	// suspectPredial: the watchdog's early suspicion (about 1–1.5 RTT of ACK silence) or an OS path-risk hint starts
	// the pre-dial before the stall threshold (switch "suspect-predial").
	suspectPredial atomic.Bool
	// fastStall: the stall threshold's floor is 500 ms instead of 1 s; the confirming probe guards the verdict
	// (switch "fast-stall").
	fastStall atomic.Bool
	// boundedMigration: with a pre-dialed leg waiting, a QUIC migration gets max(300 ms, 3·SRTT) before the swap
	// (switch "bounded-migration").
	boundedMigration atomic.Bool
)

func init() {
	predialOn.Store(true)
	predialSkipMigrate.Store(true)
	tcpFirstOnBlockedUDP.Store(true)
	suspectPredial.Store(true)
	// Off: a 500 ms floor may raise false stalls on jittery cellular paths; the measurement decides.
	fastStall.Store(false)
	boundedMigration.Store(true)
}

// EnableSuspectPredial starts the pre-dial on early suspicion and on path-risk hints (default on). Read when a
// tunnel starts.
func EnableSuspectPredial(on bool) { suspectPredial.Store(on) }

// EnableFastStall lowers the stall floor from 1 s to 500 ms (default off). Read when a tunnel starts.
func EnableFastStall(on bool) { fastStall.Store(on) }

// EnableBoundedMigration bounds a QUIC migration to max(300 ms, 3·SRTT) while a pre-dialed leg waits (default on).
func EnableBoundedMigration(on bool) { boundedMigration.Store(on) }

// EnablePredial turns pre-dial on suspicion and on path changes on or off (default on).
func EnablePredial(on bool) { predialOn.Store(on) }

// EnablePredialSwapFirst makes a confirmed QUIC stall swap to a ready pre-dialed carrier before trying a migration
// (default on).
func EnablePredialSwapFirst(on bool) { predialSkipMigrate.Store(on) }

// EnableTCPFirstOnBlockedUDP makes a path change onto a network known to impair UDP go to TCP at once (default on).
func EnableTCPFirstOnBlockedUDP(on bool) { tcpFirstOnBlockedUDP.Store(on) }

const (
	// speculativeTCPEvery is the per-network floor between speculative TCP connections.
	speculativeTCPEvery = 60 * time.Second
	// suspectPredialEvery is the floor between pre-dials started on suspicion (a stall always may start one).
	suspectPredialEvery = 5 * time.Second
	// minMigrationBudget is the floor of a stalled migration's bound while a pre-dialed leg waits.
	minMigrationBudget = 300 * time.Millisecond
	// minPathMigrationBudget is the floor on a path change: the new network's RTT is unknown (SRTT is the old
	// one's) and the waiting leg is TCP, so a tighter bound would move healthy QUIC to TCP. Still well under QUIC's
	// own ~3 s path validation timeout on a network that drops UDP.
	minPathMigrationBudget = time.Second
	// maxSpeculativeNetworks bounds the limiter's memory.
	maxSpeculativeNetworks = 32
)

// PredialStats counts the mechanism's outcomes, process-wide.
type PredialStats struct {
	Started   uint64 // pre-dials started
	Swapped   uint64 // pre-dialed legs that went to phase 2 and were installed
	Discarded uint64 // pre-dialed legs closed unused (the probe answered, a migration worked, the path moved)
	TCPFirst  uint64 // path changes sent TCP-first because the network is known to impair UDP
	Suspected uint64 // pre-dials started on early suspicion or a path-risk hint
}

var predialCounters struct{ started, swapped, discarded, tcpFirst, suspected atomic.Uint64 }

// ReadPredialStats returns the counters.
func ReadPredialStats() PredialStats {
	return PredialStats{
		Started:   predialCounters.started.Load(),
		Swapped:   predialCounters.swapped.Load(),
		Discarded: predialCounters.discarded.Load(),
		TCPFirst:  predialCounters.tcpFirst.Load(),
		Suspected: predialCounters.suspected.Load(),
	}
}

// speculativeLimiter holds one speculative TCP connection per network per speculativeTCPEvery.
type speculativeLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

var specTCP speculativeLimiter

func (l *speculativeLimiter) allow(network string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if at, ok := l.last[network]; ok && now.Sub(at) < speculativeTCPEvery && now.Sub(at) >= 0 {
		return false
	}
	if l.last == nil {
		l.last = map[string]time.Time{}
	}
	if len(l.last) >= maxSpeculativeNetworks {
		for k, at := range l.last {
			if now.Sub(at) >= speculativeTCPEvery {
				delete(l.last, k)
			}
		}
		if len(l.last) >= maxSpeculativeNetworks {
			return false
		}
	}
	l.last[network] = now
	return true
}

// predial is one speculative phase 1 in flight. The supervisor owns it.
type predial struct {
	endpoint netip.AddrPort
	hint     netpath.Hint
	cancel   context.CancelFunc
	done     chan struct{}
	// w and err are set before done closes.
	w     *phaseOneWinner
	err   error
	taken atomic.Bool
}

var errNoPredial = errors.New("no pre-dialed carrier")

// startPredial starts a speculative phase 1 on hint, or returns nil when the switch is off, the tunnel uses the
// plain UDP carrier, or no leg is allowed. onlyTCP pre-dials the TCP leg alone (beside a QUIC migration).
// interfaceChanged lifts the "QUIC worked here" rule that otherwise keeps the TCP leg out.
func (m *carrierManager) startPredial(ctx context.Context, hint netpath.Hint, onlyTCP, interfaceChanged bool) *predial {
	if !predialOn.Load() || m.allowed[CarrierUDP] || m.isClosed() {
		return nil
	}
	endpoint, ok := m.predialEndpoint(hint)
	if !ok {
		return nil
	}
	now := time.Now()
	network := hint.Key()
	memory := &m.caches.memory
	quicAllowed := m.allowed[CarrierHTTPS3]
	tcpAllowed := m.allowed[CarrierTCP] && !memory.tcpUnsupported(now)
	impaired := quicAllowed && memory.impaired(network)
	tcpPreferred := m.preferredCarrier(now) == CarrierTCP

	quicLeg := quicAllowed && !onlyTCP && !impaired && !tcpPreferred
	tcpWanted := tcpAllowed && (onlyTCP || impaired || tcpPreferred || !quicLeg || interfaceChanged)
	if !tcpWanted && tcpAllowed && quicLeg {
		// The TCP leg races QUIC only when no QUIC success is remembered here: the current carrier is not a QUIC
		// carrier on this network.
		cur := m.current.Load()
		tcpWanted = cur == nil || cur.conn.kind() != CarrierHTTPS3 || cur.path.Key() != network
	}
	tcpLeg := tcpWanted && specTCP.allow(network, now)
	if !quicLeg && !tcpLeg {
		return nil
	}
	pctx, cancel := context.WithCancel(ctx)
	p := &predial{endpoint: endpoint, hint: hint, cancel: cancel, done: make(chan struct{})}
	predialCounters.started.Add(1)
	crash.Go("wg/carriers_predial m.runPredial", func() {
		defer close(p.done)
		p.w, p.err = m.runPredial(pctx, endpoint, hint, quicLeg, tcpLeg, quicAllowed, tcpAllowed)
		if p.err == nil && pctx.Err() != nil {
			// Cancelled after it won: nobody will take it.
			p.w.pending.abandon()
			p.w, p.err = nil, pctx.Err()
		}
	})
	return p
}

// predialEndpoint is the address the race would try first on hint.
func (m *carrierManager) predialEndpoint(hint netpath.Hint) (netip.AddrPort, bool) {
	m.endpointsMu.Lock()
	candidates := make([]netip.AddrPort, 0, len(m.endpoints)+1)
	if m.endpointSupported(m.endpoint, hint) {
		candidates = append(candidates, m.endpoint)
	}
	for _, endpoint := range m.endpoints {
		if endpoint != m.endpoint && m.endpointSupported(endpoint, hint) {
			candidates = append(candidates, endpoint)
		}
	}
	m.endpointsMu.Unlock()
	if len(candidates) == 0 {
		return netip.AddrPort{}, false
	}
	return m.freezeOrder(hint.Key(), candidates)[0], true
}

// runPredial dials the chosen legs at once (no head start: the pre-dial already runs beside the probe), keeps the
// first that finishes phase 1 (QUIC within quicPreference of TCP wins) and closes the rest.
func (m *carrierManager) runPredial(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint, quicLeg, tcpLeg, quicAllowed, tcpAllowed bool) (*phaseOneWinner, error) {
	legs := make(chan legResult, 2)
	outstanding := 0
	start := func(kind Carrier) {
		outstanding++
		crash.Go("wg/carriers_predial leg", func() {
			dialCtx, cancel := context.WithTimeout(ctx, phaseOneTimeout)
			defer cancel()
			pending, err := m.dialPhaseOne(dialCtx, kind, endpoint, hint)
			legs <- legResult{kind: kind, pending: pending, err: err}
		})
	}
	if quicLeg {
		start(CarrierHTTPS3)
	}
	if tcpLeg {
		start(CarrierTCP)
	}
	defer func() {
		if outstanding == 0 {
			return
		}
		crash.Go("wg/carriers_predial drain", func() {
			for range outstanding {
				if leg := <-legs; leg.pending != nil {
					leg.pending.abandon()
				}
			}
		})
	}()
	var failures raceErrors
	var winner *legResult
	for winner == nil && outstanding > 0 {
		leg := <-legs
		outstanding--
		if leg.err != nil {
			failures.set(leg.kind, leg.err)
			continue
		}
		winner = &leg
	}
	if winner != nil && winner.kind == CarrierTCP && quicLeg && failures.quic == nil && outstanding > 0 {
		wait := time.NewTimer(quicPreference)
		select {
		case leg := <-legs:
			outstanding--
			if leg.err == nil {
				winner.pending.abandon()
				winner = &leg
			} else {
				failures.set(leg.kind, leg.err)
			}
		case <-wait.C:
		}
		wait.Stop()
	}
	if winner == nil {
		return nil, failures.result()
	}
	return &phaseOneWinner{
		pending:     winner.pending,
		kind:        winner.kind,
		network:     hint.Key(),
		failures:    failures,
		quicLost:    winner.kind == CarrierTCP && quicLeg && failures.quic == nil,
		quicAllowed: quicAllowed,
		tcpAllowed:  tcpAllowed,
	}, nil
}

// ready reports whether the pre-dial finished with a winner.
func (p *predial) ready() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return p.err == nil && p.w != nil && !p.taken.Load()
	default:
		return false
	}
}

// discard cancels the pre-dial and closes a winner nobody took.
func (p *predial) discard() {
	if p == nil {
		return
	}
	p.cancel()
	crash.Go("wg/carriers_predial discard", func() {
		<-p.done
		if p.err == nil && p.w != nil && p.taken.CompareAndSwap(false, true) {
			p.w.pending.abandon()
			predialCounters.discarded.Add(1)
		}
	})
}

// take waits up to wait for the pre-dial and hands its winner over, or returns errNoPredial.
func (p *predial) take(ctx context.Context, wait time.Duration) (*phaseOneWinner, error) {
	if p == nil {
		return nil, errNoPredial
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-p.done:
	case <-ctx.Done():
		p.discard()
		return nil, ctx.Err()
	case <-timer.C:
		p.discard()
		return nil, errNoPredial
	}
	if p.err != nil || p.w == nil || !p.taken.CompareAndSwap(false, true) {
		p.discard()
		return nil, errNoPredial
	}
	return p.w, nil
}

// connectPredialed finishes a pre-dialed leg (phase 2: the only request any leg sends) on hint. It falls back with
// errNoPredial when the pre-dial is not for this network or produced nothing in time; the caller then races as
// usual. migrationFailed marks a TCP winner as having beaten QUIC on this network, so learn records the network as
// UDP-impaired and the next path change onto it goes TCP-first.
func (m *carrierManager) connectPredialed(ctx context.Context, p *predial, hint netpath.Hint, migrationFailed bool) (*activeCarrier, error) {
	if p == nil {
		return nil, errNoPredial
	}
	if p.hint.Key() != hint.Key() || !p.hint.SameInterface(hint) {
		p.discard()
		return nil, errNoPredial
	}
	w, err := p.take(ctx, m.headStart())
	if err != nil {
		return nil, err
	}
	if migrationFailed && w.kind == CarrierTCP {
		w.quicLost = true
	}
	started, err := m.attempts.wait(ctx)
	if err != nil {
		w.pending.abandon()
		return nil, err
	}
	ac, err := m.connectPhaseTwo(ctx, p.endpoint, hint, w)
	if err != nil {
		return nil, err
	}
	m.attempts.refund(started)
	ac.path = hint
	m.endpointsMu.Lock()
	m.endpoint = p.endpoint
	m.endpointsMu.Unlock()
	predialCounters.swapped.Add(1)
	return ac, nil
}

// connectRecover is recover's race: a pre-dialed leg first when there is one, then the usual race.
func (m *carrierManager) connectRecover(ctx context.Context, s *supervisor, hint netpath.Hint) (*activeCarrier, error) {
	if p := s.pre; p != nil {
		s.pre = nil
		stopTimer(&s.preTimer)
		migrationFailed := s.preMigrationFailed
		s.preMigrationFailed = false
		ac, err := m.connectPredialed(ctx, p, hint, migrationFailed)
		if err == nil || errors.Is(err, ErrRelayRejected) || ctx.Err() != nil {
			return ac, err
		}
	}
	return m.connectAny(ctx, hint, m.resolveOnReconnect)
}

// dropPredial discards the supervisor's pre-dial, if any.
func (s *supervisor) dropPredial() {
	stopTimer(&s.preTimer)
	if s.pre != nil {
		s.pre.discard()
		s.pre = nil
	}
	s.preMigrationFailed = false
}

// armWatchdogSuspicion wires the watchdog's early suspicion and the fast stall floor, per the switches at start.
func (m *carrierManager) armWatchdogSuspicion() {
	m.watchdog.SetFastStall(fastStall.Load())
	if suspectPredial.Load() && predialOn.Load() {
		m.watchdog.SetSuspect(func() { post(m.suspectCh) })
	}
}

// handleSuspect starts a pre-dial on suspicion: no probe, no swap. The stall that may follow takes it over
// (predialForStall); if none follows, preTimer closes it.
func (m *carrierManager) handleSuspect(ctx context.Context, s *supervisor) {
	if !suspectPredial.Load() || s.pre != nil {
		return
	}
	if s.throttle.trial != nil {
		// The throttle controller's TCP A/B owns the carrier: a speculative dial would add a carrier the A/B does
		// not budget (one TCP dial per A/B) and measure against it. A real stall still pre-dials (handleStall).
		return
	}
	now := time.Now()
	if !s.suspectAt.IsZero() && now.Sub(s.suspectAt) < suspectPredialEvery && now.Sub(s.suspectAt) >= 0 {
		return
	}
	if m.current.Load() == nil || !m.pathUsable() {
		return
	}
	var p *predial
	if standby, ok := m.standbyFor(m.current.Load().path); ok {
		p = m.startStandbyPredial(ctx, s, standby) // R18 standby hedge (carriers_standby.go)
	} else {
		p = m.startPredial(ctx, m.currentHint(), false, false)
	}
	if p == nil {
		return
	}
	s.suspectAt = now
	predialCounters.suspected.Add(1)
	s.pre = p
	stopTimer(&s.preTimer)
	// Kept until the stall verdict could have come, plus the leg's own dial time.
	s.preTimer = time.NewTimer(phaseOneTimeout + 2*m.watchdog.Threshold())
}

// predialForStall returns the pre-dial for a stall being confirmed: the one suspicion started on this path, or a
// new one.
func (m *carrierManager) predialForStall(ctx context.Context, s *supervisor) *predial {
	hint := m.currentHint()
	if ac := m.current.Load(); ac != nil {
		if standby, ok := m.standbyFor(ac.path); ok { // R18 standby hedge (carriers_standby.go)
			if p := s.pre; p != nil && p.hint.SameInterface(standby) {
				s.pre = nil
				stopTimer(&s.preTimer)
				return p
			}
			s.dropPredial()
			if p := m.startStandbyPredial(ctx, s, standby); p != nil {
				return p
			}
		}
	}
	if p := s.pre; p != nil && p.hint.Key() == hint.Key() && p.hint.SameInterface(hint) {
		s.pre = nil
		stopTimer(&s.preTimer)
		return p
	}
	s.dropPredial()
	return m.startPredial(ctx, hint, false, false)
}

// migrationBudget bounds a QUIC migration to max(300 ms, 3·SRTT) while a pre-dialed leg waits, so a path that
// drops UDP moves to the leg about one round trip after detection instead of after QUIC's own timeout.
func (m *carrierManager) migrationBudget(ctx context.Context, p *predial, pathChange bool) (context.Context, context.CancelFunc) {
	if p == nil || !boundedMigration.Load() {
		return ctx, func() {}
	}
	srtt := time.Duration(m.lastSRTT.Load())
	if pathChange {
		return context.WithTimeout(ctx, max(minPathMigrationBudget, 4*srtt))
	}
	return context.WithTimeout(ctx, max(minMigrationBudget, 3*srtt))
}

// PathAtRisk tells the tunnel the OS sees its path degrading before traffic stalls (iOS NWPathMonitor: the current
// interface left availableInterfaces, the path became requires-connection, or another interface became preferred but
// is not primary yet). The tunnel pre-dials a replacement (QUIC phase 1, and TCP when the network calls for it) and
// keeps it ready for the stall or path change that may follow; nothing is swapped on the hint alone. It never blocks
// and returns false once the tunnel has closed.
func (t *Tunnel) PathAtRisk() bool {
	select {
	case <-t.tun.done:
		return false
	default:
	}
	post(t.mgr.suspectCh)
	return true
}
