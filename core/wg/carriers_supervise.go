package wg

import (
	"context"
	"fmt"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

const maxUpgradeBackoff = 10 * time.Minute

// reconnectBackoff is the pause before each further race of a reconnect,
// jittered by ±25 %; the last value repeats.
var reconnectBackoff = []time.Duration{
	0, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second,
}

// supervisor is the state of the goroutine that replaces carriers. Only that
// goroutine touches it.
type supervisor struct {
	// upgradeTimer returns the tunnel to the preferred carrier
	// (scheduleUpgrade).
	upgradeTimer   *time.Timer
	upgradeBackoff time.Duration
	// healthyTimer ends the probation after a return to the preferred
	// carrier, which began at upgradedAt with that carrier on the network
	// upgradedOn (netpath.Hint.Key). The probation belongs to that network:
	// a move to another one ends it without the healthy reset.
	healthyTimer *time.Timer
	upgradedAt   time.Time
	upgradedTo   Carrier
	upgradedOn   string

	throttle throttleState
	// fast is the policer-signature path to the TCP A/B (throttle_fast.go; off by default).
	fast fastState
	// arbiter decides and budgets every carrier change (carriers_throttle.go).
	arbiter arbiter
	// rot is D14-P6's rotation (rotate.go), admitted by the arbiter.
	rot rotationState
	// storm carries the reconnect backoff across recoveries while carriers die young (recover).
	storm stormState
	// pre is the speculative carrier pre-dialed on suspicion or beside a migration (carriers_predial.go), handed to
	// the next recover; preMigrationFailed says a QUIC migration on the new path failed before it.
	pre                *predial
	preMigrationFailed bool
	// preTimer drops a pre-dial started on suspicion that no stall followed; suspectAt rate-limits those.
	preTimer  *time.Timer
	suspectAt time.Time
	// warm is the warm standby path's state (carriers_warm.go; R18 prototype, default off).
	warm warmSup
}

// stormState is the reconnect storm guard (R4's hostile-relay audit): a relay that grants every carrier and drops
// it at once, or an on-path attacker resetting the TCP carrier, made the client reconnect at full handshake speed
// forever, since each recovery started again at the first, immediate attempt and every race succeeded. A recovery
// after a young death continues the previous one's backoff (250 ms … 4 s), so a sustained storm is held to one
// handshake per about 4 s. A death is young when the carrier lived less than max(1 s, 4 × SRTT), or carried no inner
// data: neither an inner packet this client sent nor one wireguard-go authenticated (an envelope a relay injects
// does not count). A carrier that carried traffic for longer (a merely flaky link) restarts the backoff at the
// immediate first attempt. A relay that kills each carrier after a second while the user's traffic flows looks the
// same as a flaky link and gets about one handshake per second plus the handshake time; with no traffic, one per
// about 4 s.
// health.stormHealthy without a recovery also restarts it (carriers installed meanwhile by an upgrade, a rotation or
// the throttle controller replaced the storm's one without dying). The outage budget counts only time without a working carrier (the waits and races),
// never a carrier's life, so neither a storm nor a flaky link fails the tunnel through it (R4's second review).
type stormState struct {
	attempt int   // the next recovery's first attempt index
	at      int64 // wall-clock Unix nanoseconds of the storm's latest recovery
}

func timerC(t *time.Timer) <-chan time.Time {
	if t == nil {
		return nil
	}
	return t.C
}

func stopTimer(t **time.Timer) {
	if *t != nil {
		(*t).Stop()
		*t = nil
	}
}

// supervise handles stalls, network changes, dead carriers, throttling and
// upgrades until ctx ends.
func (m *carrierManager) supervise(ctx context.Context) {
	s := &supervisor{upgradeBackoff: m.health.upgradeAfter, arbiter: newArbiter(), rot: newRotationState()}
	if silenceProbe.Load() {
		go m.watchSilence(ctx) // blockhop.go; off by default
	}
	defer func() {
		s.dropPredial()
		stopTimer(&s.rot.timer)
		stopTimer(&s.warm.timer)
		stopTimer(&s.upgradeTimer)
		stopTimer(&s.healthyTimer)
		stopTimer(&s.throttle.windowTimer)
		stopTimer(&s.throttle.trialTimer)
		stopTimer(&s.fast.timer)
		if m.pref.gap != nil {
			m.pref.gap.Stop()
		}
	}()
	for {
		ac := m.current.Load()
		var done <-chan struct{}
		if ac != nil {
			done = ac.conn.done()
		}
		m.scheduleUpgrade(s, ac)
		m.scheduleRotation(s, ac)
		select {
		case <-ctx.Done():
			return
		case <-done:
			if m.current.CompareAndSwap(ac, nil) {
				m.retire(ac, 0)
			}
			if ac.conn.kind() == m.preferredCarrier(time.Now()) {
				m.relapse(s)
			}
			m.recover(ctx, s)
		case <-m.stallCh:
			m.handleStall(ctx, s)
		case <-m.checkCh:
			m.handleStall(ctx, s)
		case <-m.suspectCh:
			// The race at suspicion (blockhop.go; off by default) comes before the pre-dial.
			if m.blockHopSuspect(ctx) {
				m.migrations.Add(1)
				m.pathChanged(s)
				drain(m.stallCh)
				continue
			}
			m.handleSuspect(ctx, s)
		case <-timerC(s.preTimer):
			s.preTimer = nil
			s.dropPredial()
		case <-m.netCh:
			m.handleNetwork(ctx, s)
		case <-m.switchCh:
			m.networkSwitched(s)
		case <-m.pref.ch:
			m.handlePreference(ctx, s)
		case <-m.redialCh:
			m.redialAfterSleep(ctx, s)
		case <-m.throttle:
			m.armWindow(s)
		case <-timerC(s.throttle.windowTimer):
			m.closeWindow(ctx, s)
		case <-timerC(s.throttle.trialTimer):
			m.endTrial(ctx, s)
		case <-timerC(s.fast.timer):
			m.fastTick(ctx, s)
		case <-timerC(s.upgradeTimer):
			m.tryUpgrade(ctx, s)
		case <-timerC(s.healthyTimer):
			m.healthy(s)
		case <-timerC(s.rot.timer):
			m.rotationDue(ctx, s)
		case <-m.warm.ch:
			m.handleWarm(ctx, s)
		case <-timerC(s.warm.timer):
			m.handleWarm(ctx, s)
		}
	}
}

// confirmStall sends one probe and reports whether nothing at all arrived
// from the relay within max(250 ms, 2·SRTT).
func (m *carrierManager) confirmStall(ctx context.Context, ac *activeCarrier) bool {
	before := m.received()
	m.sendProbe()
	wait := max(250*time.Millisecond, 2*ac.conn.stats().srtt)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-ac.conn.done():
		return true
	case <-timer.C:
	}
	return m.received() == before
}

// handleStall confirms a stall, then migrates QUIC to a fresh socket or
// replaces the carrier (make-before-break).
func (m *carrierManager) handleStall(ctx context.Context, s *supervisor) {
	ac := m.current.Load()
	if ac == nil || !m.pathUsable() {
		return
	}
	if m.stallYields(ctx, s) { // carriers_yield.go (R18 prototype, default off): the OS already reported a new path
		return
	}
	// REL-2 / PROBE-4: pre-dial a replacement beside the probe, or keep the one suspicion started
	// (carriers_predial.go).
	pre := m.predialForStall(ctx, s)
	// scope is ctx unless the yield is on; then a network change cuts the confirmation and the migration short.
	scope, end := m.stallScope(ctx)
	if !m.confirmStall(scope, ac) {
		end()
		pre.discard()
		return
	}
	m.noteStall(ac, time.Now()) // the IP-freeze rule
	// The reactive hop (blockhop.go; off by default): race new paths, the plain migration among them.
	hopped, raced := m.blockHopStall(ctx, ac)
	if hopped {
		end()
		pre.discard()
		m.migrations.Add(1)
		m.pathChanged(s)
		return
	}
	if blockHop.Load() && m.hasOtherAddress() {
		// The pre-dial went to the address that stalled: the reconnect starts with the other ones.
		pre.discard()
		pre = nil
	}
	migrated := false
	if ac.conn.kind() == CarrierHTTPS3 && !raced && !(pre.ready() && predialSkipMigrate.Load()) {
		// With a pre-dialed carrier ready, the swap goes first: about one round trip to the relay's answer.
		mctx, cancel := m.migrationBudget(scope, pre, false)
		migrated = m.migrate(mctx, ac, m.currentHint()) == nil
		cancel()
	}
	if cut := end(); migrated {
		pre.discard()
		m.migrations.Add(1)
		// The throttle windows measured the stalled path.
		m.pathChanged(s)
		return
	} else if cut {
		// A network change arrived meanwhile: it is handled next (netCh is posted), on the path the OS reports.
		pre.discard()
		return
	}
	// With the reactive hop on and another relay address to try, the stall counts against the address, not against
	// QUIC on this network.
	if ac.conn.kind() == CarrierHTTPS3 && !(blockHop.Load() && m.hasOtherAddress()) && m.caches.memory.quicStalled(time.Now()) {
		m.caches.memory.setImpaired(m.currentHint().Key(), true)
	}
	if ac.conn.kind() == m.preferredCarrier(time.Now()) {
		m.relapse(s)
	}
	s.pre = pre
	m.recover(ctx, s)
}

// handleNetwork moves the carrier to the path NetworkChanged reported. The
// upgrade backoff was evidence about the old network, so it starts over, and
// a probation that began on another network ends without the healthy reset.
//
// QUIC migrates to the new path, except in 自动 onto a network whose TCP
// better verdict is in force: the race then starts TCP there (connect),
// keeping QUIC until TCP is installed and falling back to QUIC if TCP fails.
// In 优先 TCP on QUIC, TCP is tried on the new network right after the
// migration; a failure backs off from upgradeAfter.
func (m *carrierManager) handleNetwork(ctx context.Context, s *supervisor) {
	stopTimer(&s.upgradeTimer)
	s.upgradeBackoff = m.health.upgradeAfter
	if !m.pathUsable() {
		return
	}
	if m.idle.wakePending.Load() && !m.idle.asleep.Load() {
		// The wake redial that found no network: redial now if the carrier is still the one from before the sleep;
		// one installed or validated since is kept, and this network change is handled as usual.
		m.idle.wakePending.Store(false)
		if m.staleAfterSleep() {
			m.redialAfterSleep(ctx, s)
			return
		}
	}
	hint := m.currentHint()
	ac := m.current.Load()
	if ac != nil && ac.path.SameInterface(hint) && ac.path.Network == hint.Network {
		// Debounce (A1): the updates that posted this change ended on the path the carrier already uses (a flap
		// such as Wi-Fi → cellular → Wi-Fi within one supervisor turn, or an update that changed nothing the
		// carrier depends on). Nothing to move: no migration, no redial. A carrier the old addresses broke is still
		// found by the stall watchdog.
		m.pathDebounced.Add(1)
		return
	}
	if s.upgradedOn != hint.Key() {
		m.endProbation(s)
	}
	s.dropPredial()
	if ac == nil {
		m.recover(ctx, s)
		return
	}
	now := time.Now()
	switch kind := ac.conn.kind(); {
	case kind == CarrierHTTPS3 && m.tcpRemedy(now) &&
		m.caches.memory.activeVerdict(hint.Key(), now) == verdictTCPBetter:
		m.pathChanged(s)
	case kind == CarrierHTTPS3 && tcpFirstOnBlockedUDP.Load() && m.allowed[CarrierTCP] &&
		!m.caches.memory.tcpUnsupported(now) && m.caches.memory.impaired(hint.Key()):
		// REL-2: a network known to block or impair UDP goes to TCP at once (the race starts TCP-first there),
		// keeping QUIC until TCP is installed.
		predialCounters.tcpFirst.Add(1)
		m.pathChanged(s)
	case kind == CarrierHTTPS3 || kind == CarrierUDP:
		// REL-2: the TCP leg is pre-dialed beside the migration, so a migration that fails on a network blocking
		// UDP continues on TCP at once.
		var pre *predial
		if kind == CarrierHTTPS3 && !ac.path.SameInterface(hint) {
			pre = m.startPredial(ctx, hint, true, true)
		}
		mctx, cancel := m.migrationBudget(ctx, pre, true)
		err := m.migrate(mctx, ac, hint)
		cancel()
		if err == nil {
			pre.discard()
			m.migrations.Add(1)
			m.pathChanged(s)
			if want := m.preferredCarrier(now); s.throttle.trial == nil && m.returnable(kind, want) {
				m.upgradeTo(ctx, s, want, hint)
			}
			return
		}
		s.pre, s.preMigrationFailed = pre, pre != nil
	}
	m.recover(ctx, s)
}

// migrate moves ac to a new socket on hint's path. Every call is counted on
// ac: on QUIC it may leave a socket open until Close, and the connection opens
// at most netpath.MaxPaths (once it hopped, D15-I8 实验性, retired sockets are
// released instead).
func (m *carrierManager) migrate(ctx context.Context, ac *activeCarrier, hint netpath.Hint) error {
	ac.migrateCalls++
	prepared := netpath.WarmSwitches()
	err := ac.conn.migrate(ctx, hint)
	if err == nil {
		ac.path = hint
		m.carrierMoved() // a pending handshake initiation may have gone out on the old path
		if netpath.WarmSwitches() != prepared {
			// The move used a path validated ahead (carriers_warm.go; only with the warm standby prototype on): no
			// probe went out and none comes back, so nothing tells the relay yet. One Probe envelope does: it wakes
			// the connection, which applies the switch, and is the first packet the relay sees on the new path.
			m.sendProbe()
		}
	}
	if err == nil && ac.conn.kind() == CarrierHTTPS3 {
		// The relay validated the new path (QUIC path validation), so it still holds the session. A UDP socket
		// swap proves nothing: it is not marked fresh.
		m.freshAt.Store(time.Now().UnixNano())
	}
	return err
}

// recover races for a new carrier, keeping the current one while it lives,
// with backoff between attempts, until the outage budget is spent while a
// path is usable; the tunnel then fails.
func (m *carrierManager) recover(ctx context.Context, s *supervisor) {
	budget := m.health.outage
	now := time.Now().UnixNano()
	installed := m.installedAt.Load()
	lived := time.Duration(now - installed)
	young := lived >= 0 && (lived < max(time.Second, 4*time.Duration(m.lastSRTT.Load())) || !m.carriedInnerSince(installed))
	if since := time.Duration(now - s.storm.at); installed == 0 || !young || since >= m.health.stormHealthy || since < 0 {
		s.storm = stormState{}
	}
	var online time.Duration
	first := s.storm.attempt
	mark := time.Now()
	lastErr := errRelayClosed
	if first > 0 {
		// The storm goes on: wait the backoff step reached before racing again.
		timer := time.NewTimer(jitter(reconnectBackoff[min(first, len(reconnectBackoff)-1)]))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.netCh: // A real network change: race now, still within the storm.
		case <-timer.C:
		}
		timer.Stop()
	}
	for attempt := first; ctx.Err() == nil; attempt++ {
		now := time.Now()
		if m.pathUsable() {
			online += now.Sub(mark)
		}
		mark = now
		if online >= budget {
			m.failTunnel(fmt.Errorf("%w: %w", errRelayClosed, lastErr))
			return
		}
		if !m.pathUsable() {
			select {
			case <-ctx.Done():
				return
			case <-m.netCh:
			}
			mark, attempt = time.Now(), -1
			continue
		}
		raceCtx, cancel := context.WithTimeout(ctx, budget-online)
		m.raceCancel.Store(&cancel)
		ac, err := m.connectRecover(raceCtx, s, m.currentHint())
		m.raceCancel.Store(nil)
		interrupted := raceCtx.Err() != nil && ctx.Err() == nil && time.Since(mark) < budget-online
		cancel()
		if err == nil {
			s.storm = stormState{attempt: attempt + 1, at: time.Now().UnixNano()}
			m.install(ac, swapReconnect)
			s.arbiter.record(time.Now(), remedyReturn, causeForced, m.currentHint().Key())
			// Stalls reported meanwhile were about the old carrier.
			drain(m.stallCh)
			drain(m.checkCh)
			return
		}
		if err != context.Canceled && err != context.DeadlineExceeded {
			lastErr = err
		}
		if cur := m.current.Load(); cur != nil {
			select {
			case <-cur.conn.done():
				if m.current.CompareAndSwap(cur, nil) {
					m.retire(cur, 0)
				}
			default:
			}
		}
		if interrupted {
			// A network change cancelled the race; start over at once.
			drain(m.netCh)
			attempt = -1
			continue
		}
		timer := time.NewTimer(jitter(reconnectBackoff[min(attempt, len(reconnectBackoff)-1)]))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.netCh:
			attempt = -1
		case <-timer.C:
		}
		timer.Stop()
	}
}

// carriedInnerSince reports whether inner data crossed after at (Unix nanoseconds): an inner packet this client
// sent, or one wireguard-go authenticated and delivered. A relay can inject envelopes the receive path counts as
// inner before authentication; those do not count here.
func (m *carrierManager) carriedInnerSince(at int64) bool {
	return m.idle.lastSent.Load() > at || (m.innerReceived != nil && m.innerReceived() > at)
}

func drain(ch chan struct{}) {
	select {
	case <-ch:
	default:
	}
}

func (m *carrierManager) failTunnel(err error) {
	if m.failed.CompareAndSwap(false, true) {
		m.fail(err)
	}
}

// relapse records that the preferred carrier failed soon after a return to
// it, or that the throttle controller left QUIC for TCP: the doubled upgrade
// backoff then stays, and the network's memory is not reset.
func (m *carrierManager) relapse(s *supervisor) { m.endProbation(s) }

// endProbation ends a probation, if any, without the healthy reset.
func (m *carrierManager) endProbation(s *supervisor) {
	if !s.upgradedAt.IsZero() {
		stopTimer(&s.healthyTimer)
		s.upgradedAt = time.Time{}
	}
}

// restartProbation starts the probation of a return to QUIC over when the
// throttle controller acted on a suspicion without leaving QUIC: a period
// with a suspicion is not healthy, but QUIC that a new source port cured
// still reaches the healthy reset, healthyAfter after the last suspicion.
func (m *carrierManager) restartProbation(s *supervisor) {
	if s.upgradedAt.IsZero() || s.upgradedTo != CarrierHTTPS3 {
		return
	}
	stopTimer(&s.healthyTimer)
	s.healthyTimer = time.NewTimer(m.health.healthyAfter)
}

// scheduleUpgrade arms the return to the preferred carrier: QUIC in 自动,
// TCP in 优先 TCP. The first attempt waits upgradeAfter, each further one
// twice as long; in 自动 none comes before a TCP better verdict on the
// network expires. Nothing is scheduled during a TCP A/B.
func (m *carrierManager) scheduleUpgrade(s *supervisor, ac *activeCarrier) {
	now := time.Now()
	want := m.preferredCarrier(now)
	if ac == nil || s.throttle.trial != nil || !m.returnable(ac.conn.kind(), want) {
		stopTimer(&s.upgradeTimer)
		return
	}
	if s.upgradeTimer == nil {
		delay := jitter(s.upgradeBackoff)
		if want == CarrierHTTPS3 {
			delay = max(delay, m.caches.memory.tcpBetterUntil(m.currentHint().Key()).Sub(now))
		}
		s.upgradeTimer = time.NewTimer(delay)
	}
}

// returnable reports whether the supervisor moves a tunnel on carrier kind
// to want: between HTTPS/3 and TCP, when want is allowed.
func (m *carrierManager) returnable(kind, want Carrier) bool {
	switch {
	case kind == want || !m.allowed[want]:
		return false
	case kind == CarrierTCP && want == CarrierHTTPS3, kind == CarrierHTTPS3 && want == CarrierTCP:
		return true
	default:
		return false
	}
}

// tryUpgrade runs both phases of the preferred carrier in the background of
// the other one and swaps to it on success. The backoff doubles each time
// and resets only after the preferred carrier stayed healthy for
// healthyAfter.
func (m *carrierManager) tryUpgrade(ctx context.Context, s *supervisor) {
	s.upgradeTimer = nil
	ac := m.current.Load()
	now := time.Now()
	want := m.preferredCarrier(now)
	if ac == nil || s.throttle.trial != nil || !m.returnable(ac.conn.kind(), want) {
		return
	}
	hint := m.currentHint()
	if want == CarrierHTTPS3 {
		// The network may have changed to one with a TCP better verdict.
		if until := m.caches.memory.tcpBetterUntil(hint.Key()); now.Before(until) {
			s.upgradeTimer = time.NewTimer(until.Sub(now))
			return
		}
	}
	s.upgradeBackoff = min(2*s.upgradeBackoff, maxUpgradeBackoff)
	m.upgradeTo(ctx, s, want, hint)
}

// upgradeTo runs both phases of want beside the current carrier on hint's
// path and swaps to it on success.
func (m *carrierManager) upgradeTo(ctx context.Context, s *supervisor, want Carrier, hint netpath.Hint) {
	next, err := m.tryCarrier(ctx, want, m.currentEndpoint(), hint)
	if err != nil {
		if want == CarrierTCP && rejectedOrSilent(err) {
			m.caches.memory.setTCPUnsupported(time.Now(), true)
		}
		return
	}
	m.install(next, swapUpgrade)
	s.arbiter.record(time.Now(), remedyReturn, causeForced, hint.Key())
	m.upgraded(s, want, hint.Key())
}

// upgraded starts the probation of a carrier the supervisor returned to, on
// network, the key of the path it was dialed on. A network change during
// the dial then ends the probation in handleNetwork, rather than crediting
// the new network with it.
func (m *carrierManager) upgraded(s *supervisor, kind Carrier, network string) {
	s.upgradedAt, s.upgradedTo, s.upgradedOn = time.Now(), kind, network
	stopTimer(&s.healthyTimer)
	s.healthyTimer = time.NewTimer(m.health.healthyAfter)
}

// healthy ends a probation without a relapse, and on QUIC without a
// suspicion the throttle controller acted on in its last healthyAfter: the
// upgrade backoff resets and, after a return to QUIC, the impairment and the
// throttle controller's verdicts of the network the probation began on are
// forgotten (Chromium's reset of a broken alternative service). That is only
// done while the tunnel is still on that network: a move that bypassed
// handleNetwork (during a reconnect) must not credit one network with QUIC
// time spent partly on another.
func (m *carrierManager) healthy(s *supervisor) {
	s.healthyTimer = nil
	s.upgradedAt = time.Time{}
	s.upgradeBackoff = m.health.upgradeAfter
	if s.upgradedTo == CarrierHTTPS3 && m.currentHint().Key() == s.upgradedOn {
		m.caches.memory.setImpaired(s.upgradedOn, false)
		m.caches.memory.clearVerdicts(s.upgradedOn)
	}
}

// redialAfterSleep replaces the carrier at once after a sleep longer than the idle timeout (DESIGN19 REL-B): the
// relay has likely dropped the session by then, so the stall watchdog, its probe and the wait for it would only
// delay the redial. It checks again here: a carrier installed since the sleep began (the watchdog or a reconnect
// that came with the wake), or migrated with the relay's validation, is kept, so one wake never reconnects twice. The new
// carrier gets switchDwell before the throttle controller acts, as after any path change.
func (m *carrierManager) redialAfterSleep(ctx context.Context, s *supervisor) {
	if !m.pathUsable() {
		// No network on wake: the redial waits for one (handleNetwork), rather than leave a stale carrier to be
		// migrated (a UDP socket swap proves nothing) and found dead by the watchdog later.
		m.idle.wakePending.Store(true)
		return
	}
	m.idle.wakePending.Store(false)
	if !m.staleAfterSleep() {
		return
	}
	m.idle.wakeRedials.Add(1)
	if ac := m.current.Load(); ac != nil && m.current.CompareAndSwap(ac, nil) {
		m.retire(ac, 0)
	}
	m.pathChanged(s)
	m.recover(ctx, s)
}
