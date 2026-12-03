package wg

import (
	"context"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// The throttle controller measures the QUIC carrier in windows of traffic and,
// when it looks throttled, tries remedies cheapest first, each measured
// against the windows before it (RESEARCH7-throttle §3.3):
//
//  1. a new source port (QUIC migration to a fresh socket), only when a
//     suspect window lost packets, tried at most once per carrier per
//     health.verdictBase, and never into the last of the connection's
//     netpath.MaxPaths sockets, which stays for a network change;
//  2. in 自动 only, a TCP A/B: TCP carries the traffic for health.trialWindow
//     and stays only if it moved at least trialGain times QUIC's rate; a
//     trial below assessMinPackets packets records no verdict.
//
// A suspicion from RTT inflation alone skips remedy 1: a new 5-tuple cures a
// per-flow policer, which shows as loss, but not a standing queue (a shaper,
// or an ordinary bloated LTE or DSL link under a bulk transfer), and the
// migration itself resets the congestion controller at both ends.
//
// Its verdicts live in carrierMemory, per network (netpath.Hint.Key), in
// memory only; nothing is persisted or logged.
//
// assessMinPackets, suspectLoss, shapedDelay and trialGain are the built-in
// values of the healthConfig fields minPackets, suspectLoss, shapedDelay and
// trialGain, which the throttle module (ThrottleParams) may replace within
// its fixed ranges, as it may the windows, dwell, trial and verdict lives.
const (
	// assessMinPackets is how many packets a window needs in a direction
	// before its loss ratio counts, and how many packets, sent and received,
	// a TCP A/B needs before it records a verdict.
	assessMinPackets = 300
	// suspectLoss is the loss ratio, in either direction, of a suspect
	// window: a policer shows 1–3 %, random loss of a few percent already
	// collapses goodput.
	suspectLoss = 0.02
	// shapedDelay: a window is shaped when SRTT ≥ max(2·MinRTT,
	// MinRTT + shapedDelay).
	shapedDelay = 100 * time.Millisecond
	// assessWindows windows are kept, and suspectWindows of them suspect
	// make a suspicion.
	assessWindows  = 3
	suspectWindows = 2
	// trialGain is how much faster TCP must be to stay after an A/B.
	trialGain = 1.5
	// controllerMigrations bounds the controller's migrate calls on one
	// carrier, counted with the supervisor's other ones: each may leave a
	// socket open, and the last of netpath.MaxPaths stays for a network
	// change or a stall.
	controllerMigrations = netpath.MaxPaths - 2
)

// assessment is one closed window.
type assessment struct {
	suspect bool
	// loss is set when the window is suspect for its loss, in either
	// direction, and not only for its RTT.
	loss bool
	// rate is the bytes per second on the wire, both directions.
	rate float64
}

// throttleState is the controller's part of the supervisor.
type throttleState struct {
	// windowTimer ends the window that started at windowAt with the counters
	// in base, on carrier.
	windowTimer *time.Timer
	carrier     *activeCarrier
	base        carrierStats
	windowAt    time.Time
	// windows are the latest windows, newest first; count are valid.
	windows [assessWindows]assessment
	count   int
	// remedyAt is when the controller last acted.
	remedyAt time.Time
	// migrated is the carrier the controller last tried to move to a new
	// source port, at migratedAt; a failed try counts, so a carrier that
	// cannot migrate is not asked again every window.
	migrated   *activeCarrier
	migratedAt time.Time
	// trial is the TCP A/B in progress, which trialTimer ends.
	trialTimer *time.Timer
	trial      *tcpTrial
}

// tcpTrial is a TCP A/B in progress.
type tcpTrial struct {
	carrier  *activeCarrier
	network  string
	base     carrierStats
	start    time.Time
	baseline float64 // QUIC's mean rate in the suspect windows
}

// suspicion reports at least suspectWindows suspect windows among the kept
// ones.
func (t *throttleState) suspicion() bool {
	suspect := 0
	for _, w := range t.windows[:t.count] {
		if w.suspect {
			suspect++
		}
	}
	return suspect >= suspectWindows
}

// lossy reports whether a kept window is suspect for its loss.
func (t *throttleState) lossy() bool {
	for _, w := range t.windows[:t.count] {
		if w.loss {
			return true
		}
	}
	return false
}

// suspectRate is the mean rate of the suspect windows.
func (t *throttleState) suspectRate() float64 {
	var sum float64
	n := 0
	for _, w := range t.windows[:t.count] {
		if w.suspect {
			sum += w.rate
			n++
		}
	}
	if n == 0 {
		return 0
	}
	return sum / float64(n)
}

func delta(after, before uint64) uint64 {
	if after < before {
		// quic-go's lost-packet count can go back.
		return 0
	}
	return after - before
}

// assess closes one window of a carrier of kind from the counters at its
// start and end. Only QUIC windows can be suspect: lost upload packets or
// missing download packets of at least h.suspectLoss over at least
// h.minPackets (a policer or a lossy path), or an SRTT at the end of at
// least max(2·MinRTT, MinRTT + h.shapedDelay) with h.minPackets packets in
// either direction (a shaper). The defaults are suspectLoss,
// assessMinPackets and shapedDelay.
func (h healthConfig) assess(kind Carrier, before, after carrierStats, elapsed time.Duration) assessment {
	var a assessment
	if elapsed > 0 {
		bytes := delta(after.bytesSent, before.bytesSent) + delta(after.bytesReceived, before.bytesReceived)
		a.rate = float64(bytes) / elapsed.Seconds()
	}
	if kind != CarrierHTTPS3 {
		return a
	}
	sent, lost := delta(after.packetsSent, before.packetsSent), delta(after.packetsLost, before.packetsLost)
	received, missing := delta(after.packetsReceived, before.packetsReceived), delta(after.packetsMissing, before.packetsMissing)
	upLoss := sent >= h.minPackets && lost >= h.minLost && float64(lost) >= h.suspectLoss*float64(sent)
	downLoss := received >= h.minPackets && missing >= h.minLost && float64(missing) >= h.suspectLoss*float64(received+missing)
	shaped := sent+received >= h.minPackets && after.minRTT > 0 &&
		after.srtt >= max(2*after.minRTT, after.minRTT+h.shapedDelay)
	a.loss = upLoss || downLoss
	a.suspect = a.loss || shaped
	return a
}

// armWindow starts a window on the first send after the previous window
// ended, on QUIC only.
func (m *carrierManager) armWindow(s *supervisor) {
	t := &s.throttle
	ac := m.current.Load()
	if ac == nil || ac.conn.kind() != CarrierHTTPS3 || t.windowTimer != nil {
		return
	}
	if t.carrier != ac {
		t.carrier, t.count = ac, 0
		m.shadow.forget()
	}
	t.base, t.windowAt = ac.conn.stats(), time.Now()
	t.windowTimer = time.NewTimer(m.health.throttleWindow)
}

// resetWindows forgets the windows: what follows is new evidence.
func (m *carrierManager) resetWindows(s *supervisor) {
	stopTimer(&s.throttle.windowTimer)
	s.throttle.carrier, s.throttle.count = nil, 0
	m.shadow.forget()
	m.sendSeen.Store(false)
}

// pathChanged records that the carrier moved to a new path for a network
// change or a stall: the windows measured the old one, and the controller
// waits switchDwell on the new one.
func (m *carrierManager) pathChanged(s *supervisor) {
	m.noteChange()
	m.resetWindows(s)
}

// closeWindow assesses the window that ended and acts on a suspicion.
func (m *carrierManager) closeWindow(ctx context.Context, s *supervisor) {
	t := &s.throttle
	t.windowTimer = nil
	m.sendSeen.Store(false)
	ac := m.current.Load()
	if ac == nil || ac != t.carrier {
		t.count = 0
		m.shadow.forget()
		return
	}
	now := time.Now()
	copy(t.windows[1:], t.windows[:assessWindows-1])
	t.windows[0] = m.health.assess(ac.conn.kind(), t.base, ac.conn.stats(), now.Sub(t.windowAt))
	t.count = min(t.count+1, assessWindows)
	m.shadow.observe(t.base, ac.conn.stats(), now.Sub(t.windowAt), t.suspicion())
	if t.suspicion() {
		m.remedy(ctx, s, ac, now)
	}
}

// tcpRemedy reports whether the controller may move to TCP: 自动, with TCP
// allowed and offered by the relay.
func (m *carrierManager) tcpRemedy(now time.Time) bool {
	return m.preferred == CarrierHTTPS3 && m.allowed[CarrierTCP] && !m.caches.memory.tcpUnsupported(now)
}

// mayMigrate reports whether remedy 1 may move ac to a new source port: not
// tried on ac within verdictBase, and a socket left for a network change.
func (m *carrierManager) mayMigrate(t *throttleState, ac *activeCarrier, now time.Time) bool {
	return (t.migrated != ac || now.Sub(t.migratedAt) >= m.health.verdictBase) &&
		ac.migrateCalls < controllerMigrations
}

// remedy acts on a suspicion on the QUIC carrier ac, unless a carrier change
// or a remedy happened within switchDwell.
func (m *carrierManager) remedy(ctx context.Context, s *supervisor, ac *activeCarrier, now time.Time) {
	t := &s.throttle
	if t.trial != nil || m.sinceChange(now) < m.health.switchDwell || now.Sub(t.remedyAt) < m.health.switchDwell {
		return
	}
	hint := m.currentHint()
	network := hint.Key()
	memory := &m.caches.memory
	// A probation belongs to the network it began on (upgradedOn).
	probation := !s.upgradedAt.IsZero() && s.upgradedTo == CarrierHTTPS3 && s.upgradedOn == network
	tcp := m.tcpRemedy(now)
	if kind, _ := memory.lastVerdict(s.upgradedOn); probation && tcp && kind == verdictTCPBetter {
		// QUIC looks throttled again soon after the upgrade that followed a
		// TCP better verdict: a relapse, back to TCP without a new A/B, and
		// the next verdict lives twice as long.
		m.relapse(s)
		if m.switchToTCP(ctx, s, hint) != nil {
			memory.recordVerdict(network, verdictTCPBetter, time.Now(), m.health.verdictBase, m.health.verdictMax)
		}
		return
	}
	if tcp && memory.activeVerdict(network, now) == verdictTCPBetter {
		// The network's TCP better verdict is in force, yet the tunnel is on
		// QUIC (it reached the network by a migration, for example): back
		// to TCP without a new source port or an A/B, and nothing new is
		// recorded.
		m.switchToTCP(ctx, s, hint)
		return
	}
	// The healthy reset waits healthyAfter from this suspicion; a move to
	// TCP below ends the probation instead (switchToTCP).
	m.restartProbation(s)
	// A new source port only for loss: RTT inflation alone is a queue, which
	// a new 5-tuple does not drain.
	if t.lossy() && m.mayMigrate(t, ac, now) {
		t.migrated, t.migratedAt = ac, now
		if err := m.migrate(ctx, ac, hint); err == nil {
			m.migrations.Add(1)
			t.remedyAt = time.Now()
			m.resetWindows(s)
			return
		}
	}
	// No new source port (no loss, tried within verdictBase, no socket to
	// spare, or migration failed or unsupported): TCP at once.
	if !tcp || memory.activeVerdict(network, now) == verdictTCPNoBetter ||
		!memory.startTrial(network, now, m.health.verdictBase) {
		return
	}
	baseline := t.suspectRate()
	tcpCarrier := m.switchToTCP(ctx, s, hint)
	if tcpCarrier == nil {
		return
	}
	t.trial = &tcpTrial{carrier: tcpCarrier, network: network, base: tcpCarrier.conn.stats(), start: time.Now(), baseline: baseline}
	t.trialTimer = time.NewTimer(m.health.trialWindow)
}

// switchToTCP brings TCP up beside QUIC and installs it as a trial, which
// ends a probation on QUIC as a relapse. It returns the TCP carrier, or nil
// when TCP could not be reached.
func (m *carrierManager) switchToTCP(ctx context.Context, s *supervisor, hint netpath.Hint) *activeCarrier {
	s.throttle.remedyAt = time.Now()
	tcp, err := m.tryCarrier(ctx, CarrierTCP, m.currentEndpoint(), hint)
	if err != nil {
		if rejectedOrSilent(err) {
			m.caches.memory.setTCPUnsupported(time.Now(), true)
		}
		return nil
	}
	m.install(tcp, swapTrial)
	m.relapse(s)
	m.resetWindows(s)
	return tcp
}

// endTrial compares TCP's rate over the trial with QUIC's in the suspect
// windows: TCP stays if it is at least health.trialGain times faster, and the
// network gets a TCP better verdict, which marks it impaired until it
// expires. Otherwise the tunnel returns to QUIC and the network gets a TCP
// no better verdict; if QUIC cannot be reached, TCP stays without a verdict.
// A trial below health.minPackets packets, sent and received, measured the
// demand of the apps rather than TCP's capacity: the tunnel returns to QUIC
// and nothing is recorded. A trial whose TCP carrier was replaced meanwhile
// records nothing.
func (m *carrierManager) endTrial(ctx context.Context, s *supervisor) {
	t := &s.throttle
	t.trialTimer = nil
	trial := t.trial
	t.trial = nil
	ac := m.current.Load()
	if trial == nil || ac != trial.carrier {
		return
	}
	now := time.Now()
	stats := ac.conn.stats()
	rate := m.health.assess(CarrierTCP, trial.base, stats, now.Sub(trial.start)).rate
	measured := delta(stats.packetsSent, trial.base.packetsSent)+delta(stats.packetsReceived, trial.base.packetsReceived) >= m.health.minPackets
	memory := &m.caches.memory
	if measured && rate >= m.health.trialGain*trial.baseline {
		memory.recordVerdict(trial.network, verdictTCPBetter, now, m.health.verdictBase, m.health.verdictMax)
		m.shadow.outcome(true)
		return
	}
	if measured {
		m.shadow.outcome(false)
	}
	hint := m.currentHint()
	quic, err := m.tryCarrier(ctx, CarrierHTTPS3, m.currentEndpoint(), hint)
	if err != nil {
		return
	}
	m.install(quic, swapUpgrade)
	if measured {
		memory.recordVerdict(trial.network, verdictTCPNoBetter, time.Now(), m.health.verdictBase, m.health.verdictMax)
	}
	t.remedyAt = time.Now()
	m.upgraded(s, CarrierHTTPS3, hint.Key())
}
