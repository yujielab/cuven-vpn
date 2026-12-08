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
//     netpath.MaxPaths sockets, which stays for a network change (once the
//     connection hopped, D15-I8 实验性, retired sockets are released);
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
	// change or a stall (retired sockets are released only once the
	// connection hopped, D15-I8 实验性).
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
	// The window's measurements, for ThrottleView (QUIC only; zero
	// otherwise): loss ratios and counts per direction and the SRTT at its
	// end.
	upLoss, downLoss float64
	upLost, downLost uint64
	srtt             time.Duration
	minRTT           time.Duration // the connection's minimum RTT at the window's end (the path's base delay)
	// network is the salted gateway digest of the path the window was measured on (netpath.Hint.Network at arm).
	network string
}

// throttleState is the controller's part of the supervisor.
type throttleState struct {
	// windowTimer ends the window that started at windowAt with the counters
	// in base, on carrier.
	windowTimer *time.Timer
	carrier     *activeCarrier
	base        carrierStats
	windowAt    time.Time
	// windowNetwork is the path's network when the window was armed.
	windowNetwork string
	// windows are the latest windows, newest first; count are valid.
	windows [assessWindows]assessment
	count   int
	// closed counts the windows closed on QUIC carriers over the tunnel's life (ThrottleView.Closed); recent are the
	// latest of them, newest first, kept across the resets that drop windows (ThrottleView.Recent).
	closed uint64
	recent []assessment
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
	a.upLost, a.downLost, a.srtt, a.minRTT = lost, missing, after.srtt, after.minRTT
	if sent > 0 {
		a.upLoss = min(float64(lost)/float64(sent), 1) // quic-go's lost count can include earlier windows' packets.
	}
	if received+missing > 0 {
		a.downLoss = float64(missing) / float64(received+missing)
	}
	return a
}

// WindowView is one closed throttle window as ThrottleView shows it.
type WindowView struct {
	// UpLoss and DownLoss are the loss ratios per direction (0–1); UpLost
	// and DownLost the packets lost (upload) and missing (download).
	UpLoss, DownLoss float64
	UpLost, DownLost uint64
	SRTT             time.Duration
	// MinRTT is the connection's minimum RTT at the window's end: the path's base delay, which a standing queue does
	// not inflate as it does SRTT (0 when unknown).
	MinRTT time.Duration
	// Suspect: the window was suspect; Loss: for its loss.
	Suspect, Loss bool
	// Network is the salted gateway digest (netpath.Hint.Network) of the path the window was measured on, stamped
	// when it was armed, so a reader keys it to that network even when the path changed before it looked.
	Network string
}

// ThrottleView is a read-only copy of the throttle controller's latest
// windows on the current QUIC carrier (DESIGN17 E5: the input of 自动).
// Windows are newest first; Suspicion is the controller's own suspicion
// over them. Trial and TCPBetter concern the current network: a TCP A/B is
// running on it, a TCP better verdict is in force on it (decide reads either
// as "policed"). Memory only, counters only.
type ThrottleView struct {
	Windows   []WindowView
	Suspicion bool
	Trial     bool
	TCPBetter bool
	// Closed counts the windows closed so far on the tunnel's QUIC carriers; it only grows. Recent are the latest
	// of them, newest first, which no carrier change, migration or move to TCP clears, so a reader polling the view
	// knows which windows are new since its last look (the newest Closed minus its last count of Recent). Recent
	// holds at most assessWindows (3): a reader that misses more windows than that between looks (about 30 s
	// without a look) loses the oldest of them.
	Closed uint64
	Recent []WindowView

	trialNetwork string // The network of the A/B running when published.
}

// publishView makes the controller's current windows the ThrottleView. The
// supervisor goroutine calls it; readers load it without a lock.
func (m *carrierManager) publishView(t *throttleState) {
	v := &ThrottleView{Suspicion: t.suspicion(), Windows: make([]WindowView, t.count), Closed: t.closed}
	if t.trial != nil {
		v.trialNetwork = t.trial.network
	}
	view := func(w assessment) WindowView {
		return WindowView{UpLoss: w.upLoss, DownLoss: w.downLoss, UpLost: w.upLost, DownLost: w.downLost,
			SRTT: w.srtt, MinRTT: w.minRTT, Suspect: w.suspect, Loss: w.loss, Network: w.network}
	}
	for i, w := range t.windows[:t.count] {
		v.Windows[i] = view(w)
	}
	for _, w := range t.recent {
		v.Recent = append(v.Recent, view(w))
	}
	m.throttleView.Store(v)
}

// armWindow starts a window on the first send after the previous window
// ended, on QUIC only.
func (m *carrierManager) armWindow(s *supervisor) {
	m.fastArm(s)
	t := &s.throttle
	ac := m.current.Load()
	if ac == nil || ac.conn.kind() != CarrierHTTPS3 || t.windowTimer != nil {
		return
	}
	if t.carrier != ac {
		t.carrier, t.count = ac, 0
		m.publishView(t)
		m.shadow.forget()
	}
	t.base, t.windowAt, t.windowNetwork = ac.conn.stats(), time.Now(), m.currentHint().Network
	t.windowTimer = time.NewTimer(m.health.throttleWindow)
}

// resetWindows forgets the windows: what follows is new evidence.
func (m *carrierManager) resetWindows(s *supervisor) {
	stopTimer(&s.throttle.windowTimer)
	s.fastReset()
	s.throttle.carrier, s.throttle.count = nil, 0
	m.publishView(&s.throttle)
	m.shadow.forget()
	m.sendSeen.Store(false)
}

// pathChanged records that the carrier moved to a new path for a network
// change or a stall: the windows measured the old one, and the controller
// waits switchDwell on the new one.
func (m *carrierManager) pathChanged(s *supervisor) {
	m.noteChange()
	m.resetWindows(s)
	m.shadow.drop() // the kept marks measured the old path
}

// networkSwitched handles another network on the same interface: the carrier and its socket stay, but the
// throttle windows measured the old network (they would carry its stamp while measuring the new one), a probation
// begun there ends, and the controller waits switchDwell on the new network, as after a path change.
func (m *carrierManager) networkSwitched(s *supervisor) {
	if s.upgradedOn != m.currentHint().Key() {
		m.endProbation(s)
	}
	m.pathChanged(s)
}

// closeWindow assesses the window that ended and acts on a suspicion.
func (m *carrierManager) closeWindow(ctx context.Context, s *supervisor) {
	t := &s.throttle
	t.windowTimer = nil
	m.sendSeen.Store(false)
	ac := m.current.Load()
	if ac == nil || ac != t.carrier {
		t.count = 0
		m.publishView(t)
		m.shadow.forget()
		return
	}
	now := time.Now()
	copy(t.windows[1:], t.windows[:assessWindows-1])
	t.windows[0] = m.health.assess(ac.conn.kind(), t.base, ac.conn.stats(), now.Sub(t.windowAt))
	t.windows[0].network = t.windowNetwork
	t.count = min(t.count+1, assessWindows)
	t.closed++
	t.recent = append([]assessment{t.windows[0]}, t.recent[:min(len(t.recent), assessWindows-1)]...)
	m.publishView(t)
	m.shadow.observe(t.base, ac.conn.stats(), now.Sub(t.windowAt), t.suspicion(), t.windows[0].suspect)
	s.arbiter.judged(t.windows[0].suspect)
	if t.suspicion() {
		m.remedy(ctx, s, ac, now)
	}
}

// tcpRemedy reports whether the controller may move to TCP: 自动, with TCP
// allowed and offered by the relay.
func (m *carrierManager) tcpRemedy(now time.Time) bool {
	return m.preferredCarrier(now) == CarrierHTTPS3 && m.allowed[CarrierTCP] && !m.caches.memory.tcpUnsupported(now)
}

// mayMigrate reports whether remedy 1 may move ac to a new source port: not
// tried on ac within verdictBase, and a socket left for a network change.
func (m *carrierManager) mayMigrate(t *throttleState, ac *activeCarrier, now time.Time) bool {
	return (t.migrated != ac || now.Sub(t.migratedAt) >= m.health.verdictBase) &&
		ac.migrateCalls < controllerMigrations
}

// The carrier-change arbiter (ROADMAP16 decision 14, WP-HOP). Every
// discretionary change of the carrier (a new source port, a hop, a move to
// TCP, a rotation) is chosen here and nowhere else: plan orders the remedies
// that apply by the remedy table (DESIGN12-U8; the built-in table is the
// order of stages 7–11), and admit holds every change to the hard budgets:
//
//   - the relay's takeover damper: at most arbiterTakeovers new carriers a
//     minute (cuventransport/relay_hub.go suspends takeover beyond it), for
//     every change a model, a rotation or a hop asks for. Changes the throttle
//     windows ask for (causeMeasured) keep stage 11's own spacing (switchDwell,
//     at least 30 s by the throttle module's range) and are recorded but not
//     refused, so with hopping off every decision is today's;
//   - a hop and a rotation never share a minute;
//   - changes a model caused (DESIGN12-U3) at most arbiterModelPerHour per
//     network per hour.
//
// Changes the arbiter does not choose (a reconnect after a carrier died, a
// network change, the return to the preferred carrier) are recorded against
// the same budgets but never refused: they keep the tunnel up. The history is
// a small ring in memory only.

// remedyKind is one carrier change.
type remedyKind uint8

const (
	remedyNone remedyKind = iota
	// remedyRelapseTCP: QUIC looks throttled again soon after the upgrade
	// that followed a TCP better verdict; back to TCP without an A/B, and
	// the verdict is renewed for twice as long.
	remedyRelapseTCP
	// remedyVerdictTCP: the network's TCP better verdict is in force while
	// the tunnel is on QUIC; back to TCP, nothing recorded.
	remedyVerdictTCP
	// remedySourcePort: QUIC migrates to a fresh socket (a new 5-tuple).
	remedySourcePort
	// remedyHopPort and remedyHopAddress: QUIC migrates to another port, or
	// another address, of the relay (D15-I8; offered only when the relay
	// advertised hops and 端点跳跃 is on).
	remedyHopPort
	remedyHopAddress
	// remedyTrialTCP: a TCP A/B.
	remedyTrialTCP
	// remedyRotate: a fresh carrier connection (D14-X7).
	remedyRotate
	// remedyReturn: a new carrier the arbiter did not choose: a reconnect,
	// the return to the preferred carrier or the end of a TCP A/B. Always
	// recorded with causeForced.
	remedyReturn
	remedyLimit
)

// takeover reports whether a change brings up a new carrier connection,
// which the relay counts as a takeover.
func (k remedyKind) takeover() bool {
	switch k {
	case remedyRelapseTCP, remedyVerdictTCP, remedyTrialTCP, remedyRotate, remedyReturn:
		return true
	}
	return false
}

// hop reports a hop.
func (k remedyKind) hop() bool { return k == remedyHopPort || k == remedyHopAddress }

// final reports whether the plan ends after a remedy whatever its outcome.
func (k remedyKind) final() bool { return k == remedyRelapseTCP || k == remedyVerdictTCP }

// remedyCause is why a change was asked for.
type remedyCause uint8

const (
	causeMeasured remedyCause = iota // The throttle windows.
	causeModel                       // A model's suspicion (DESIGN12-U3).
	causeRotation                    // A rotation request (D14-X7).
	causeForced                      // A reconnect, network change or upgrade: recorded, never refused.
)

const (
	// arbiterTakeovers is the relay's takeover damper limit
	// (cuventransport/relay_hub.go takeoverLimit per takeoverWindow).
	arbiterTakeovers = 3
	// arbiterModelPerHour bounds the changes models cause on one network.
	arbiterModelPerHour = 2
	// arbiterHistory is how many changes the arbiter remembers. The model
	// budget has its own ring (modelHistory), so no flood of other changes
	// can evict a model-caused one within its hour.
	arbiterHistory = 32
	modelHistory   = 16
)

// remedyTable is the order in which applicable remedies are tried. The
// built-in table is today's order; a throttle module may reorder or omit
// remedies (DESIGN12-U8) but never adds one the arbiter does not know.
type remedyTable []remedyKind

// builtinRemedyTable is the order of stages 7–11: a relapse or a verdict in
// force first, then a new source port, then a hop, then the TCP A/B.
var builtinRemedyTable = remedyTable{remedyRelapseTCP, remedyVerdictTCP, remedySourcePort, remedyHopPort, remedyHopAddress, remedyTrialTCP}

// arbiterInput is what the arbiter knows when a suspicion arrives.
type arbiterInput struct {
	// blocked: a TCP A/B runs, or a carrier change or a remedy happened
	// within switchDwell.
	blocked bool
	// relapse: a probation on QUIC on the network whose last verdict was
	// TCP better.
	relapse bool
	// tcp: the TCP remedy is allowed (自动, TCP allowed and offered).
	tcp     bool
	verdict verdictKind // The network's verdict in force.
	// lossy: a kept window is suspect for its loss; mayMigrate: a new source
	// port may be tried on this carrier; hop: a hop is available.
	lossy, mayMigrate bool
	// hopPort and hopAddress: a port or an address hop is available.
	hopPort, hopAddress bool
}

// plan returns the remedies to try, in order, or nil. A final remedy is
// alone in its plan.
func (table remedyTable) plan(in arbiterInput) []remedyKind {
	if in.blocked {
		return nil
	}
	var steps []remedyKind
	for _, k := range table {
		switch k {
		case remedyRelapseTCP:
			if in.relapse && in.tcp {
				return []remedyKind{k}
			}
		case remedyVerdictTCP:
			if in.tcp && in.verdict == verdictTCPBetter {
				return []remedyKind{k}
			}
		case remedySourcePort:
			// A new source port only for loss: RTT inflation alone is a
			// queue, which a new 5-tuple does not drain.
			if in.lossy && in.mayMigrate {
				steps = append(steps, k)
			}
		case remedyHopPort:
			if in.lossy && in.hopPort {
				steps = append(steps, k)
			}
		case remedyHopAddress:
			if in.lossy && in.hopAddress {
				steps = append(steps, k)
			}
		case remedyTrialTCP:
			if in.tcp && in.verdict != verdictTCPNoBetter {
				steps = append(steps, k)
			}
		}
	}
	return steps
}

// arbiterEvent is one change in the arbiter's history.
type arbiterEvent struct {
	at      time.Time
	kind    remedyKind
	cause   remedyCause
	network string
}

// arbiter holds the budgets. Only the supervisor goroutine touches it.
type arbiter struct {
	table remedyTable
	// hopping: 端点跳跃 (实验性) is on and the relay advertised hops; only
	// then does the mechanism estimate reorder the table.
	hopping  bool
	estimate mechanismEstimate
	// cure is the remedy whose effect the next windows judge (hopping only).
	cure     remedyKind
	cureNet  string
	cureSeen int
	history  [arbiterHistory]arbiterEvent
	next     int
	// models are the model-caused changes, a ring of their own.
	models    [modelHistory]arbiterEvent
	nextModel int
}

func newArbiter() arbiter { return arbiter{table: builtinRemedyTable} }

// count returns the changes within window before now that match.
func (a *arbiter) count(now time.Time, window time.Duration, match func(arbiterEvent) bool) int {
	n := 0
	for _, e := range a.history {
		if !e.at.IsZero() && now.Sub(e.at) < window && match(e) {
			n++
		}
	}
	return n
}

// admit reports whether a change of kind for cause on network fits the
// budgets at now. Forced changes always fit.
func (a *arbiter) admit(now time.Time, kind remedyKind, cause remedyCause, network string) bool {
	if cause == causeForced {
		return true
	}
	if cause != causeMeasured && kind.takeover() && a.count(now, time.Minute, func(e arbiterEvent) bool { return e.kind.takeover() }) >= arbiterTakeovers {
		return false
	}
	if kind.hop() || kind == remedyRotate {
		if a.count(now, time.Minute, func(e arbiterEvent) bool {
			return (kind == remedyRotate && e.kind.hop()) || (kind.hop() && e.kind == remedyRotate)
		}) > 0 {
			return false
		}
	}
	if cause == causeModel {
		n := 0
		for _, e := range a.models {
			if !e.at.IsZero() && now.Sub(e.at) < time.Hour && e.network == network {
				n++
			}
		}
		if n >= arbiterModelPerHour {
			return false
		}
	}
	return true
}

// cureWindows clean windows after a remedy count as a cure; one suspect
// window counts as none.
const cureWindows = 2

// judge starts judging remedy k on network by the windows that follow.
func (a *arbiter) judge(k remedyKind, network string) {
	if !a.hopping {
		return
	}
	a.cure, a.cureNet, a.cureSeen = k, network, 0
}

// judged feeds one closed window to the remedy being judged.
func (a *arbiter) judged(suspect bool) {
	if a.cure == remedyNone {
		return
	}
	a.cureSeen++
	if suspect || a.cureSeen >= cureWindows {
		a.estimate.observe(a.cureNet, a.cure, !suspect)
		a.cure = remedyNone
	}
}

// record notes a change that happened at now.
func (a *arbiter) record(now time.Time, kind remedyKind, cause remedyCause, network string) {
	e := arbiterEvent{at: now, kind: kind, cause: cause, network: network}
	a.history[a.next] = e
	a.next = (a.next + 1) % arbiterHistory
	if cause == causeModel {
		a.models[a.nextModel] = e
		a.nextModel = (a.nextModel + 1) % modelHistory
	}
}

// remedy acts on a suspicion on the QUIC carrier ac through the arbiter.
func (m *carrierManager) remedy(ctx context.Context, s *supervisor, ac *activeCarrier, now time.Time) {
	t := &s.throttle
	hint := m.currentHint()
	network := hint.Key()
	memory := &m.caches.memory
	// A probation belongs to the network it began on (upgradedOn).
	probation := !s.upgradedAt.IsZero() && s.upgradedTo == CarrierHTTPS3 && s.upgradedOn == network
	last, _ := memory.lastVerdict(s.upgradedOn)
	in := arbiterInput{
		blocked:    t.trial != nil || m.sinceChange(now) < m.health.switchDwell || now.Sub(t.remedyAt) < m.health.switchDwell,
		relapse:    probation && last == verdictTCPBetter,
		tcp:        m.tcpRemedy(now),
		verdict:    memory.activeVerdict(network, now),
		lossy:      t.lossy(),
		mayMigrate: m.mayMigrate(t, ac, now),
	}
	if in.blocked {
		return
	}
	table := s.arbiter.table
	if s.arbiter.hopping {
		table = s.arbiter.estimate.table(network, table)
	}
	steps := table.plan(in)
	if len(steps) == 0 || !steps[0].final() {
		// The healthy reset waits healthyAfter from this suspicion; a move
		// to TCP below ends the probation instead (switchToTCP).
		m.restartProbation(s)
	}
	for _, k := range steps {
		if !s.arbiter.admit(time.Now(), k, causeMeasured, network) {
			if k.final() {
				return
			}
			continue
		}
		if m.applyRemedy(ctx, s, ac, hint, k, now) || k.final() {
			return
		}
	}
}

// applyRemedy carries out one remedy and reports whether the carrier
// changed (or, for a final remedy, whether it was attempted).
func (m *carrierManager) applyRemedy(ctx context.Context, s *supervisor, ac *activeCarrier, hint netpath.Hint, k remedyKind, now time.Time) bool {
	t := &s.throttle
	network := hint.Key()
	memory := &m.caches.memory
	switch k {
	case remedyRelapseTCP:
		m.relapse(s)
		if m.switchToTCP(ctx, s, hint, k) != nil {
			memory.recordVerdict(network, verdictTCPBetter, time.Now(), m.health.verdictBase, m.health.verdictMax)
			m.shadow.drop() // no A/B follows
		}
		return true
	case remedyVerdictTCP:
		if m.switchToTCP(ctx, s, hint, k) != nil {
			m.shadow.drop() // no A/B follows
		}
		return true
	case remedySourcePort:
		m.shadow.hold()
		t.migrated, t.migratedAt = ac, now
		if err := m.migrate(ctx, ac, hint); err != nil {
			return false
		}
		m.migrations.Add(1)
		t.remedyAt = time.Now()
		s.arbiter.record(t.remedyAt, k, causeMeasured, network)
		s.arbiter.judge(k, network)
		m.resetWindows(s)
		return true
	case remedyTrialTCP:
		if !memory.startTrial(network, now, m.health.verdictBase) {
			return false
		}
		baseline, window := t.suspectRate(), m.health.trialWindow
		if s.fast.pending { // a policer signature's A/B (throttle_fast.go)
			baseline, window = s.fast.baseline, m.fast.trial
		}
		m.shadow.hold()
		tcpCarrier := m.switchToTCP(ctx, s, hint, k)
		if tcpCarrier == nil {
			return false
		}
		t.trial = &tcpTrial{carrier: tcpCarrier, network: network, base: tcpCarrier.conn.stats(), start: time.Now(), baseline: baseline}
		t.trialTimer = time.NewTimer(window)
		m.publishView(t)
		return true
	case remedyHopPort, remedyHopAddress:
		// Not wired yet, on purpose: the plan offers a hop only when arbiterInput.hopPort or hopAddress is set,
		// and remedy sets neither until the relay advertises hops (flags_hop.go, after WP-NEG) and
		// netpath.QUICConn.Hop is wired here. Until then 端点跳跃 is off and today's order runs.
		return false
	}
	return false
}

// switchToTCP brings TCP up beside QUIC and installs it as a trial, which
// ends a probation on QUIC as a relapse. It returns the TCP carrier, or nil
// when TCP could not be reached.
func (m *carrierManager) switchToTCP(ctx context.Context, s *supervisor, hint netpath.Hint, why remedyKind) *activeCarrier {
	s.throttle.remedyAt = time.Now()
	tcp, err := m.tryCarrier(ctx, CarrierTCP, m.currentEndpoint(), hint)
	if err != nil {
		if rejectedOrSilent(err) {
			m.caches.memory.setTCPUnsupported(time.Now(), true)
		}
		return nil
	}
	m.install(tcp, swapTrial)
	s.arbiter.record(time.Now(), why, causeMeasured, hint.Key())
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
	m.publishView(t)
	ac := m.current.Load()
	if trial == nil || ac != trial.carrier {
		m.shadow.drop() // no outcome
		return
	}
	now := time.Now()
	stats := ac.conn.stats()
	rate := m.health.assess(CarrierTCP, trial.base, stats, now.Sub(trial.start)).rate
	measured := delta(stats.packetsSent, trial.base.packetsSent)+delta(stats.packetsReceived, trial.base.packetsReceived) >= m.health.minPackets
	memory := &m.caches.memory
	if measured && s.arbiter.hopping {
		s.arbiter.estimate.observe(trial.network, remedyTrialTCP, rate >= m.health.trialGain*trial.baseline)
	}
	if measured && rate >= m.health.trialGain*trial.baseline {
		memory.recordVerdict(trial.network, verdictTCPBetter, now, m.health.verdictBase, m.health.verdictMax)
		m.shadow.outcome(true)
		return
	}
	if measured {
		m.shadow.outcome(false)
	} else {
		m.shadow.drop() // no outcome
	}
	hint := m.currentHint()
	quic, err := m.tryCarrier(ctx, CarrierHTTPS3, m.currentEndpoint(), hint)
	if err != nil {
		return
	}
	m.install(quic, swapUpgrade)
	s.arbiter.record(time.Now(), remedyReturn, causeForced, hint.Key())
	if measured {
		memory.recordVerdict(trial.network, verdictTCPNoBetter, time.Now(), m.health.verdictBase, m.health.verdictMax)
	}
	t.remedyAt = time.Now()
	m.upgraded(s, CarrierHTTPS3, hint.Key())
}

// The throttle mechanism estimate (DESIGN15 I8e). Which remedy cured a
// suspicion tells how the network throttles: a new source port cures a
// per-flow policer, a port hop a per-port one, an address hop a
// per-destination one, TCP a QUIC-only one; nothing curing means the whole
// address or more. The estimate is kept per network in memory only, and,
// while 端点跳跃 (实验性) is on, reorders the remedy table so the next
// suspicion on that network starts with the remedy that cured it and skips
// the cheaper ones that did not. With hopping off the table stays today's.

// mechanism is the estimated throttle mechanism of a network.
type mechanism uint8

const (
	mechUnknown mechanism = iota
	mechFlow              // Per 5-tuple: a new source port cures it.
	mechPort              // Per destination port: a port hop cures it.
	mechAddress           // Per destination address: an address hop cures it.
	mechQUIC              // QUIC (UDP) only: TCP cures it.
	mechNone              // Nothing tried cured it.
)

// ladder is the remedies from the cheapest, each the cure of one mechanism.
var ladder = [...]struct {
	remedy remedyKind
	mech   mechanism
}{{remedySourcePort, mechFlow}, {remedyHopPort, mechPort}, {remedyHopAddress, mechAddress}, {remedyTrialTCP, mechQUIC}}

// mechanismLabel is the estimate as 诊断 shows it (「限速方式推断（估计）」).
func (m mechanism) label() string {
	switch m {
	case mechFlow:
		return "按连接限速"
	case mechPort:
		return "按端口限速"
	case mechAddress:
		return "按地址限速"
	case mechQUIC:
		return "只限速 QUIC"
	case mechNone:
		return "换端口、换地址和 TCP 都无效"
	}
	return "未知"
}

// maxEstimatedNetworks bounds the networks the estimate remembers.
const maxEstimatedNetworks = 32

type remedyOutcome struct{ tried, cured uint8 }

type networkEstimate struct {
	outcomes [remedyLimit]remedyOutcome
}

// mechanismEstimate is the per-network estimate. Only the supervisor
// goroutine touches it.
type mechanismEstimate struct {
	nets  map[string]*networkEstimate
	order []string // Oldest first, for eviction.
}

// observe records whether remedy k cured a suspicion on network.
func (e *mechanismEstimate) observe(network string, k remedyKind, cured bool) {
	if e.nets == nil {
		e.nets = map[string]*networkEstimate{}
	}
	n := e.nets[network]
	if n == nil {
		if len(e.order) >= maxEstimatedNetworks {
			delete(e.nets, e.order[0])
			e.order = e.order[1:]
		}
		n = &networkEstimate{}
		e.nets[network] = n
		e.order = append(e.order, network)
	}
	o := &n.outcomes[k]
	if o.tried == 255 {
		// Keep the ratio while making room.
		o.tried, o.cured = 128, o.cured/2
	}
	o.tried++
	if cured {
		o.cured++
	}
}

// infer returns the mechanism that best explains what cured on network: the
// one under which the most observed outcomes come out as seen (a mechanism
// is cured by its ladder remedy and every dearer one, by none for mechNone).
// Ties go to the cheaper mechanism; with no observation it is mechUnknown.
func (e *mechanismEstimate) infer(network string) mechanism {
	n := e.nets[network]
	if n == nil {
		return mechUnknown
	}
	best, bestScore, total := mechUnknown, -1, 0
	for _, step := range ladder {
		total += int(n.outcomes[step.remedy].tried)
	}
	if total == 0 {
		return mechUnknown
	}
	for cure := 0; cure <= len(ladder); cure++ { // cure == len(ladder): mechNone.
		score := 0
		for i, step := range ladder {
			o := n.outcomes[step.remedy]
			if i >= cure {
				score += int(o.cured)
			} else {
				score += int(o.tried - o.cured)
			}
		}
		if score > bestScore {
			best, bestScore = mechNone, score
			if cure < len(ladder) {
				best = ladder[cure].mech
			}
		}
	}
	return best
}

// table returns base for network without the ladder remedies cheaper than
// the estimated mechanism's cure that were tried there at least twice and
// cured at most a third of the time. A remedy that failed only once is tried
// again, so one misread outcome cannot lock a cheaper cure out; the TCP A/B
// is never dropped (its verdicts decide). Unknown keeps base.
func (e *mechanismEstimate) table(network string, base remedyTable) remedyTable {
	n := e.nets[network]
	m := e.infer(network)
	if n == nil || m == mechUnknown {
		return base
	}
	cure := len(ladder)
	for i, step := range ladder {
		if step.mech == m {
			cure = i
		}
	}
	out := make(remedyTable, 0, len(base))
	for _, k := range base {
		skip := false
		for i, step := range ladder {
			if step.remedy != k || i >= cure || k == remedyTrialTCP { // The A/B keeps its own verdicts.
				continue
			}
			o := n.outcomes[k]
			skip = o.tried >= 2 && 3*int(o.cured) <= int(o.tried)
		}
		if !skip {
			out = append(out, k)
		}
	}
	return out
}
