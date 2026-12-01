package wg

import (
	"context"
	"fmt"
	"time"
)

const (
	throttleMinPackets = 300
	throttleLossRatio  = 0.20
	throttleWindows    = 3
	maxUpgradeBackoff  = 10 * time.Minute
)

// reconnectBackoff is the pause before each further race of a reconnect,
// jittered by ±25 %; the last value repeats.
var reconnectBackoff = []time.Duration{
	0, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second,
}

// supervisor is the state of the goroutine that replaces carriers. Only that
// goroutine touches it.
type supervisor struct {
	upgradeTimer   *time.Timer
	upgradeBackoff time.Duration
	healthyTimer   *time.Timer
	upgradedAt     time.Time

	throttleTimer   *time.Timer
	throttleCarrier *activeCarrier
	throttleBase    carrierStats
	windows         [throttleWindows]struct{ sent, lost uint64 }
	windowCount     int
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
	s := &supervisor{upgradeBackoff: m.health.upgradeAfter}
	defer func() {
		stopTimer(&s.upgradeTimer)
		stopTimer(&s.healthyTimer)
		stopTimer(&s.throttleTimer)
	}()
	for {
		ac := m.current.Load()
		var done <-chan struct{}
		if ac != nil {
			done = ac.conn.done()
		}
		m.scheduleUpgrade(s, ac)
		select {
		case <-ctx.Done():
			return
		case <-done:
			if m.current.CompareAndSwap(ac, nil) {
				m.retire(ac, 0)
			}
			if ac.conn.kind() == CarrierHTTPS3 {
				m.relapse(s)
			}
			m.recover(ctx)
		case <-m.stallCh:
			m.handleStall(ctx, s)
		case <-m.checkCh:
			m.handleStall(ctx, s)
		case <-m.netCh:
			m.handleNetwork(ctx)
		case <-m.throttle:
			m.armThrottle(s)
		case <-timerC(s.throttleTimer):
			m.evaluateThrottle(ctx, s)
		case <-timerC(s.upgradeTimer):
			m.tryUpgrade(ctx, s)
		case <-timerC(s.healthyTimer):
			s.healthyTimer = nil
			s.upgradedAt = time.Time{}
			s.upgradeBackoff = m.health.upgradeAfter
			m.caches.memory.setImpaired(m.currentHint().Key(), false)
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
	if !m.confirmStall(ctx, ac) {
		return
	}
	if ac.conn.kind() == CarrierHTTPS3 {
		if err := ac.conn.migrate(ctx, m.currentHint()); err == nil {
			m.migrations.Add(1)
			return
		}
		if m.caches.memory.quicStalled(time.Now()) {
			m.caches.memory.setImpaired(m.currentHint().Key(), true)
		}
		m.relapse(s)
	}
	m.recover(ctx)
}

// handleNetwork moves the carrier to the path NetworkChanged reported.
func (m *carrierManager) handleNetwork(ctx context.Context) {
	if !m.pathUsable() {
		return
	}
	ac := m.current.Load()
	if ac == nil {
		m.recover(ctx)
		return
	}
	switch ac.conn.kind() {
	case CarrierHTTPS3, CarrierUDP:
		if err := ac.conn.migrate(ctx, m.currentHint()); err == nil {
			m.migrations.Add(1)
			return
		}
	}
	m.recover(ctx)
}

// recover races for a new carrier, keeping the current one while it lives,
// with backoff between attempts, until the outage budget is spent while a
// path is usable; the tunnel then fails.
func (m *carrierManager) recover(ctx context.Context) {
	budget := m.health.outage
	var online time.Duration
	mark := time.Now()
	lastErr := errRelayClosed
	for attempt := 0; ctx.Err() == nil; attempt++ {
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
		ac, err := m.connectAny(raceCtx, m.currentHint(), m.resolveOnReconnect)
		m.raceCancel.Store(nil)
		interrupted := raceCtx.Err() != nil && ctx.Err() == nil && time.Since(mark) < budget-online
		cancel()
		if err == nil {
			m.install(ac, swapReconnect)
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

// relapse records that QUIC failed soon after an upgrade: the doubled
// upgrade backoff then stays.
func (m *carrierManager) relapse(s *supervisor) {
	if !s.upgradedAt.IsZero() {
		stopTimer(&s.healthyTimer)
		s.upgradedAt = time.Time{}
	}
}

func (m *carrierManager) scheduleUpgrade(s *supervisor, ac *activeCarrier) {
	if ac == nil || ac.conn.kind() != CarrierTCP || !m.allowed[CarrierHTTPS3] {
		stopTimer(&s.upgradeTimer)
		return
	}
	if s.upgradeTimer == nil {
		s.upgradeTimer = time.NewTimer(jitter(s.upgradeBackoff))
	}
}

// tryUpgrade runs both QUIC phases in the background of a TCP carrier and
// swaps to QUIC on success. The backoff doubles each time and resets only
// after QUIC stayed healthy for healthyAfter.
func (m *carrierManager) tryUpgrade(ctx context.Context, s *supervisor) {
	s.upgradeTimer = nil
	ac := m.current.Load()
	if ac == nil || ac.conn.kind() != CarrierTCP {
		return
	}
	s.upgradeBackoff = min(2*s.upgradeBackoff, maxUpgradeBackoff)
	m.endpointsMu.Lock()
	endpoint := m.endpoint
	m.endpointsMu.Unlock()
	quic, err := m.tryCarrier(ctx, CarrierHTTPS3, endpoint, m.currentHint())
	if err != nil {
		return
	}
	m.install(quic, swapUpgrade)
	m.sendSeen.Store(false)
	s.upgradedAt = time.Now()
	stopTimer(&s.healthyTimer)
	s.healthyTimer = time.NewTimer(m.health.healthyAfter)
}

func (m *carrierManager) armThrottle(s *supervisor) {
	ac := m.current.Load()
	if ac == nil || ac.conn.kind() != CarrierHTTPS3 || s.throttleTimer != nil {
		return
	}
	if s.throttleCarrier != ac {
		s.throttleCarrier, s.windowCount = ac, 0
	}
	s.throttleBase = ac.conn.stats()
	s.throttleTimer = time.NewTimer(m.health.throttleWindow)
}

// evaluateThrottle closes one window of the loss-ratio detector. Over the
// last three windows with sends, at least 300 packets sent and more than 20 %
// lost mark QUIC impaired on this network and start a TCP trial.
func (m *carrierManager) evaluateThrottle(ctx context.Context, s *supervisor) {
	s.throttleTimer = nil
	m.sendSeen.Store(false)
	ac := m.current.Load()
	if ac == nil || ac != s.throttleCarrier {
		s.windowCount = 0
		return
	}
	stats := ac.conn.stats()
	window := struct{ sent, lost uint64 }{
		sent: stats.packetsSent - min(stats.packetsSent, s.throttleBase.packetsSent),
		lost: stats.packetsLost - min(stats.packetsLost, s.throttleBase.packetsLost),
	}
	copy(s.windows[1:], s.windows[:throttleWindows-1])
	s.windows[0] = window
	s.windowCount = min(s.windowCount+1, throttleWindows)
	if s.windowCount < throttleWindows {
		return
	}
	var sent, lost uint64
	for _, w := range s.windows {
		sent += w.sent
		lost += w.lost
	}
	if sent < throttleMinPackets || float64(lost) <= throttleLossRatio*float64(sent) {
		return
	}
	s.windowCount = 0
	hint := m.currentHint()
	m.caches.memory.setImpaired(hint.Key(), true)
	m.relapse(s)
	if !m.allowed[CarrierTCP] || m.caches.memory.tcpUnsupported(time.Now()) {
		return
	}
	m.endpointsMu.Lock()
	endpoint := m.endpoint
	m.endpointsMu.Unlock()
	tcp, err := m.tryCarrier(ctx, CarrierTCP, endpoint, hint)
	if err != nil {
		return
	}
	m.install(tcp, swapTrial)
}
