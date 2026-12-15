package wg

import (
	"context"
	"errors"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"net/netip"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

const (
	// phaseOneTimeout bounds TCP and TLS, or the QUIC handshake and SETTINGS.
	phaseOneTimeout = relayTimeout + time.Second
	// quicPreference is how much later than TCP QUIC may finish phase 1 and
	// still win.
	quicPreference = 50 * time.Millisecond
	minHeadStart   = 300 * time.Millisecond
)

// swapReason says why a carrier is installed.
type swapReason uint8

const (
	swapFirst      swapReason = iota // the tunnel's first carrier
	swapReconnect                    // replaces a failed carrier
	swapTrial                        // TCP replaces a throttled QUIC carrier (carriers_throttle.go)
	swapUpgrade                      // the preferred carrier replaces the other one
	swapPreference                   // SetCarrierPreference's carrier replaces the current one (carrier_switch.go)
)

type legResult struct {
	kind    Carrier
	pending pendingCarrier
	err     error
}

// raceErrors collects why each carrier failed.
type raceErrors struct {
	quic, tcp error
}

func (e *raceErrors) set(kind Carrier, err error) {
	if kind == CarrierHTTPS3 {
		e.quic = err
	} else {
		e.tcp = err
	}
}

// result returns the error to report: a rejection when a carrier was
// rejected, else the QUIC error, else the TCP error.
func (e *raceErrors) result() error {
	for _, err := range []error{e.quic, e.tcp} {
		if errors.Is(err, ErrRelayRejected) {
			return err
		}
	}
	if e.quic != nil {
		return e.quic
	}
	if e.tcp != nil {
		return e.tcp
	}
	return errRelayClosed
}

func rejectedOrSilent(err error) bool {
	return errors.Is(err, ErrRelayRejected) || errors.Is(err, errTCPCarrierNoResponse)
}

// headStart is how long TCP waits for QUIC: max(300 ms, 3·SRTT) × U[0.75, 1.25].
func (m *carrierManager) headStart() time.Duration {
	return jitter(max(minHeadStart, 3*time.Duration(m.lastSRTT.Load())))
}

// connectAny runs the race against each relay address the path can reach,
// starting with the one last used, until a carrier is authorized. A
// rejection ends it at once. Host names are resolved again on reconnects. At most maxAttemptsPerMinute races start
// in any minute that fail (attemptLimiter): a race past the cap waits; one that connects gives its slot back.
func (m *carrierManager) connectAny(ctx context.Context, hint netpath.Hint, resolve bool) (*activeCarrier, error) {
	started, err := m.attempts.wait(ctx)
	if err != nil {
		return nil, err
	}
	ac, err := m.connectAnyOn(ctx, hint, resolve)
	if err == nil {
		m.attempts.refund(started)
		ac.path = hint
	}
	return ac, err
}

// endpointResolveTimeout bounds a reconnect's re-resolution of the primary endpoint so a hanging DNS answer cannot
// stall failover; the last-known-good primary addresses and the alternates (m.alt) remain usable meanwhile.
const endpointResolveTimeout = 5 * time.Second

// maxPrimaryEndpoints caps the primary resolved set after a merge (resolveEndpoints itself returns at most 3).
const maxPrimaryEndpoints = 4

// resolveAndMerge re-resolves the primary endpoint on a reconnect and MERGES the result with the last-known-good
// set instead of replacing it, so a poisoned, empty or hanging lookup cannot drop a working primary address (the
// alternates in m.alt are kept separately and are unaffected). The lookup is time-bounded.
func (m *carrierManager) resolveAndMerge(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, endpointResolveTimeout)
	resolved, err := resolveEndpoints(rctx, m.endpointSpec)
	cancel()
	if err != nil || len(resolved) == 0 {
		return // keep the last-known-good set; an empty/hanging lookup must not wipe it
	}
	m.endpointsMu.Lock()
	defer m.endpointsMu.Unlock()
	m.endpoints = mergeEndpoints(resolved, m.endpoints)
}

// mergeEndpoints returns resolved followed by the entries of prior not already present, capped at
// maxPrimaryEndpoints. Freshly resolved addresses come first, so the race keeps trying them before the carried-over
// last-known-good ones; a poisoned answer merely adds a candidate the freeze rule and the race route around.
func mergeEndpoints(resolved, prior []netip.AddrPort) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, maxPrimaryEndpoints)
	seen := map[netip.AddrPort]bool{}
	for _, list := range [][]netip.AddrPort{resolved, prior} {
		for _, ap := range list {
			if len(out) == maxPrimaryEndpoints {
				return out
			}
			if !seen[ap] {
				seen[ap] = true
				out = append(out, ap)
			}
		}
	}
	return out
}

func (m *carrierManager) connectAnyOn(ctx context.Context, hint netpath.Hint, resolve bool) (*activeCarrier, error) {
	if resolve {
		m.resolveAndMerge(ctx)
	}
	m.endpointsMu.Lock()
	candidates := make([]netip.AddrPort, 0, len(m.endpoints))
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
		return nil, errFamilyUnsupported
	}
	// Addresses that froze recently on this network go last (the IP-freeze rule).
	candidates = m.freezeOrder(hint.Key(), candidates)
	if alts := m.alternateCandidates(hint, candidates); len(alts) > 0 {
		return m.connectAlternateRace(ctx, candidates, alts, hint)
	}
	if m.addressRace && len(candidates) > 1 {
		return m.connectRace(ctx, candidates, hint)
	}
	var lastErr error
	for _, endpoint := range candidates {
		ac, err := m.connect(ctx, endpoint, hint)
		if err == nil {
			m.endpointsMu.Lock()
			m.endpoint = endpoint
			m.endpointsMu.Unlock()
			return ac, nil
		}
		lastErr = err
		if errors.Is(err, ErrRelayRejected) || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

var errFamilyUnsupported = errors.New("the network cannot reach the Cuven relay's address family")

func (m *carrierManager) endpointSupported(endpoint netip.AddrPort, hint netpath.Hint) bool {
	return !m.hintKnown.Load() || hint.Supports(endpoint.Addr())
}

// connect runs the carrier race against one relay address: phase 1 of QUIC
// at once and of TCP after its head start, phase 2 (authorization and one
// probe) on the winner, then on the other carrier if the winner fails. With
// 优先 TCP (TCP listed first), or on a network where QUIC is impaired, TCP
// starts alone and QUIC is dialed only if TCP fails.
func (m *carrierManager) connect(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (*activeCarrier, error) {
	w, err := m.connectPhaseOne(ctx, endpoint, hint)
	if err != nil {
		return nil, err
	}
	return m.connectPhaseTwo(ctx, endpoint, hint, w)
}

// phaseOneWinner is the carrier that won phase 1 of connect against one
// address, with what phase 2 needs to learn from it or fall back.
type phaseOneWinner struct {
	pending                 pendingCarrier
	kind                    Carrier
	udp                     bool
	network                 string
	failures                raceErrors
	quicLost                bool
	quicAllowed, tcpAllowed bool
}

// connectPhaseOne runs phase 1 of connect: the carriers' race to a pending
// carrier, nothing authorized yet.
func (m *carrierManager) connectPhaseOne(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (*phaseOneWinner, error) {
	if m.allowed[CarrierUDP] {
		pending, err := m.dial.udp(ctx, endpoint, hint)
		if err != nil {
			return nil, err
		}
		return &phaseOneWinner{pending: pending, kind: CarrierUDP, udp: true}, nil
	}
	now := time.Now()
	network := hint.Key()
	memory := &m.caches.memory
	quicAllowed := m.allowed[CarrierHTTPS3]
	tcpAllowed := m.allowed[CarrierTCP] && !memory.tcpUnsupported(now)
	tcpFirst := tcpAllowed && (m.preferredCarrier(now) == CarrierTCP || quicAllowed && memory.impaired(network))

	legs := make(chan legResult, 2)
	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()
	started := map[Carrier]bool{}
	outstanding := 0
	start := func(kind Carrier) {
		started[kind] = true
		outstanding++
		go func() {
			defer crash.Guard("wg/carriers_race:194")
			dialCtx, cancel := context.WithTimeout(raceCtx, phaseOneTimeout)
			defer cancel()
			pending, err := m.dialPhaseOne(dialCtx, kind, endpoint, hint)
			legs <- legResult{kind: kind, pending: pending, err: err}
		}()
	}
	// Whatever is still dialing when the race ends is abandoned.
	defer func() {
		if outstanding == 0 {
			return
		}
		go func(n int) {
			defer crash.Guard("wg/carriers_race:206")
			for range n {
				if leg := <-legs; leg.pending != nil {
					leg.pending.abandon()
				}
			}
		}(outstanding)
	}()

	var tcpTimer *time.Timer
	var tcpStart <-chan time.Time
	switch {
	case quicAllowed && !tcpFirst:
		start(CarrierHTTPS3)
		// Sequential carriers: TCP starts only when QUIC has failed, never beside it.
		if tcpAllowed && !m.sequentialCarriers {
			tcpTimer = time.NewTimer(m.headStart())
			defer tcpTimer.Stop()
			tcpStart = tcpTimer.C
		}
	case tcpAllowed:
		start(CarrierTCP)
	case quicAllowed:
		start(CarrierHTTPS3)
	default:
		return nil, errors.New("no Cuven carrier is allowed")
	}

	var failures raceErrors
	var winner *legResult
	for winner == nil && (outstanding > 0 || tcpStart != nil) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tcpStart:
			tcpStart = nil
			if !started[CarrierTCP] {
				start(CarrierTCP)
			}
		case leg := <-legs:
			outstanding--
			if leg.err != nil {
				failures.set(leg.kind, leg.err)
				if leg.kind == CarrierHTTPS3 && tcpAllowed && !started[CarrierTCP] {
					tcpStart = nil
					start(CarrierTCP)
				}
				if leg.kind == CarrierTCP && quicAllowed && !started[CarrierHTTPS3] {
					start(CarrierHTTPS3)
				}
				continue
			}
			winner = &leg
		}
	}
	if winner != nil && winner.kind == CarrierTCP && started[CarrierHTTPS3] && failures.quic == nil && outstanding > 0 {
		// Within 50 ms of each other QUIC wins.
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
	cancelRace()
	if winner == nil {
		return nil, failures.result()
	}
	return &phaseOneWinner{
		pending:  winner.pending,
		kind:     winner.kind,
		network:  network,
		failures: failures,
		// QUIC still handshaking after TCP's head start, TCP and TLS counts
		// as failed on this network.
		quicLost:    winner.kind == CarrierTCP && started[CarrierHTTPS3] && failures.quic == nil,
		quicAllowed: quicAllowed,
		tcpAllowed:  tcpAllowed,
	}, nil
}

// connectPhaseTwo authorizes the phase 1 winner w, and on failure runs both
// phases of the other carrier against the same address.
func (m *carrierManager) connectPhaseTwo(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint, w *phaseOneWinner) (*activeCarrier, error) {
	if w.udp {
		return m.finish(ctx, w.pending, endpoint)
	}
	failures := w.failures
	ac, err := m.finish(ctx, w.pending, endpoint)
	if err == nil {
		m.learn(w.network, w.kind, ac, &failures, w.quicLost)
		return ac, nil
	}
	if errors.Is(err, errEarlyLate) && ctx.Err() == nil {
		// 快速恢复连接 missed its liveness bound (https3_early.go): its memory is forgotten, so this race runs cold,
		// and nothing is learned from the early attempt.
		return m.connect(withoutEarly(ctx), endpoint, hint)
	}
	failures.set(w.kind, err)
	other := CarrierTCP
	otherAllowed := w.tcpAllowed
	if w.kind == CarrierTCP {
		other, otherAllowed = CarrierHTTPS3, w.quicAllowed
	}
	if otherAllowed && ctx.Err() == nil && (other == CarrierHTTPS3 && failures.quic == nil || other == CarrierTCP && failures.tcp == nil) {
		if ac, err := m.tryCarrier(ctx, other, endpoint, hint); err == nil {
			m.learn(w.network, other, ac, &failures, false)
			return ac, nil
		} else {
			failures.set(other, err)
		}
	}
	return nil, failures.result()
}

// tryCarrier runs both phases of one carrier.
func (m *carrierManager) tryCarrier(ctx context.Context, kind Carrier, endpoint netip.AddrPort, hint netpath.Hint) (*activeCarrier, error) {
	dialCtx, cancel := context.WithTimeout(ctx, phaseOneTimeout)
	pending, err := m.dialPhaseOne(dialCtx, kind, endpoint, hint)
	cancel()
	if err != nil {
		return nil, err
	}
	ac, err := m.finish(ctx, pending, endpoint)
	if err == nil {
		ac.path = hint
	}
	return ac, err
}

func (m *carrierManager) dialPhaseOne(ctx context.Context, kind Carrier, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error) {
	if kind == CarrierHTTPS3 {
		return m.dial.quic(ctx, endpoint, hint)
	}
	return m.dial.tcp(ctx, endpoint, hint)
}

// finish runs phase 2: authorization, then one relay probe. A carrier that
// can sends the probe in its request body (earlyProber).
func (m *carrierManager) finish(ctx context.Context, pending pendingCarrier, endpoint netip.AddrPort) (*activeCarrier, error) {
	token, ack, done := m.newProbeWaiter()
	defer done()
	authorizeCtx, cancel := context.WithTimeout(ctx, phaseOneTimeout)
	var conn carrierConn
	var codec *cuventransport.Codec
	var err error
	early, sent := pending.(earlyProber)
	var plan openingPlan
	coalesce, coalesces := pending.(coalescer)
	// The grant memory knows a relay by its key and its address: another relay behind the same name is new.
	relay := m.relayID + "|" + endpoint.String()
	if coalesces {
		plan = m.opening.planFor(coalesce.carrierKind(), relay, coalesce.zeroRTT())
	}
	// A flight that carried the initiation and failed gives it back, at its original age, for the carrier that
	// tries next (another carrier or address): WireGuard would retransmit only after 5 s, past the relay's
	// wait for the first WireGuard packet. This helps when the relay refused the request without reading its body
	// (busy, a stopped stream). When it had already forwarded the initiation, WireGuard refuses the copy (same
	// timestamp) and the handshake waits for WireGuard's retransmission, as a first handshake lost after
	// authorization does today.
	giveBack := func() {
		if plan.Initiation != nil {
			m.opening.restore(plan)
		}
	}
	switch {
	case plan.Initiation != nil:
		// DESIGN15 I2b: the held WireGuard initiation rides in the request flight, behind the early probe where
		// the carrier sends one.
		var probe []byte
		if sent {
			probe = token[:]
		}
		coalescedFlights.Add(1)
		if coalesceTestFail != nil && coalesceTestFail(coalesce.carrierKind()) {
			// As a relay that refuses the request without reading its body (busy, stopped stream).
			pending.abandon()
			conn, codec, err = nil, nil, errors.New("test: coalesced flight refused")
		} else {
			conn, codec, err = coalesce.authorizeCoalesced(authorizeCtx, probe, plan.Initiation)
		}
	case sent:
		conn, codec, err = early.authorizeWithProbe(authorizeCtx, token[:])
	default:
		conn, codec, err = pending.authorize(authorizeCtx)
	}
	cancel()
	if err != nil {
		giveBack()
		if _, tcp := pending.(tcpPending); tcp && askedEV4(pending) {
			// A TCP request with the r-form bearer failed: whatever the cause (a relay rolled back to a build
			// without ENVELOPE-V4 answers the decoy's 404), the next one goes v3 (R3).
			forgetEV4(relay)
		}
		return nil, err
	}
	if coalesces && m.opening.coalescing() {
		// Only a tunnel that asked for cw learns the answer (review: one with 握手合并 off, or with the PQ rotation,
		// asks for nothing and would record every relay as refusing). Granted, or left out by the operator's
		// -coalesced-handshake off; a relay without the negotiation header (an
		// older build) records nothing and keeps first-contact coalescing.
		m.opening.noteFeatures(relay, conn.relayFeatures())
	}
	noteEV4(relay, conn.relayFeatures(), askedEV4(pending)) // ENVELOPE-V4 awareness, for the TCP carrier (envelope_v4.go)
	ac := &activeCarrier{conn: conn, codec: codec}
	newCarrierSplit(ac) // DESIGN19 option C (split.go)
	m.newCarrierFEC(ac) // DESIGN19 LOSSY-1 (fec.go)
	crash.Go("wg/carriers_race:413 m.pump", func() { m.pump(ac) })
	probeCtx, cancel := context.WithTimeout(ctx, relayTimeout)
	err = m.awaitProbe(probeCtx, ac, token, ack, sent)
	cancel()
	if err != nil {
		_ = conn.Close()
		giveBack()
		return nil, err
	}
	if plan.Initiation == nil {
		// An initiation held for a flight that did not carry it goes now, so WireGuard does not wait out its
		// 5 s retransmission.
		if held := m.opening.take(); held != nil {
			_, _ = m.send(ac, cuventransport.Data, held)
		}
	}
	return ac, nil
}

// learn updates the carrier memory after kind was authorized.
func (m *carrierManager) learn(network string, kind Carrier, ac *activeCarrier, failures *raceErrors, quicLost bool) {
	memory := &m.caches.memory
	now := time.Now()
	switch kind {
	case CarrierTCP:
		if failures.quic != nil || quicLost {
			memory.setImpaired(network, true)
		}
	case CarrierHTTPS3:
		if rejectedOrSilent(failures.tcp) {
			memory.setTCPUnsupported(now, true)
		}
	}
	if features := ac.conn.relayFeatures(); features.Present {
		switch {
		case !features.TCP:
			memory.setTCPUnsupported(now, true)
		case kind == CarrierHTTPS3:
			memory.setTCPUnsupported(now, false)
		}
	}
}
