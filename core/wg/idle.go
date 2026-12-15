package wg

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Local idle (DESIGN19 COST-5a): after innerIdleAfter without an inner packet — WireGuard transport data with
// content, sent or received — or while the system sleeps (Tunnel.Sleep), the tunnel suspends the work that sends
// nothing: the throttle controller stops arming windows, and work that waits on WaitInner (meant for decide's
// feed; no caller yet) pauses.
// Nothing changes on the wire: keepalives and cover go on as configured, and IdlePacketsSent counts them. The
// engine's receive sampler keeps running: IdleSeconds counts every packet received, acknowledgements included, and
// app's 唤醒后立即重连 relies on it staying low on a healthy, quiet connection (R5). Memory only.

// innerIdleAfter is how long without an inner packet the tunnel counts as idle. A variable for tests, read once per
// tunnel (idleState.init), so a test that changes it never races with an earlier test's tunnel.
var innerIdleAfter = 30 * time.Second

// idleState is the manager's view of inner activity.
type idleState struct {
	lastInner atomic.Int64 // Unix nanoseconds of the latest inner packet (the tunnel's start before one).
	asleep    atomic.Bool  // Tunnel.Sleep until Wake or an inner packet.
	sent      atomic.Int64 // Outer envelopes sent while idle (IdlePacketsSent).
	sleptAt   atomic.Int64 // Unix nanoseconds of the latest Sleep.
	wake      atomic.Pointer[chan struct{}]
	beat      atomic.Pointer[chan struct{}] // closed at the next keepalive sent (beatChan), nil while nobody waits
	lastSent  atomic.Int64                  // Unix nanoseconds of the latest inner packet this client sent (the storm guard's).
	// wakes counts Wakes that ended a Sleep; wakeRedials the wake redials the supervisor performed (REL-B).
	wakes, wakeRedials atomic.Int64
	// wakePending: a wake redial found no usable path, and the next usable network runs it. It belongs to that wake
	// alone: Sleep and the next Wake clear it (review).
	wakePending atomic.Bool
	// sleepMu orders Sleep and Wake, so a Wake never lands between Sleep's stores and leaves the tunnel asleep
	// (R4). Inner packets only clear asleep and do not take it.
	sleepMu sync.Mutex
	after   int64 // innerIdleAfter in nanoseconds, set by init before the tunnel's goroutines start.
}

func (s *idleState) init(now time.Time) {
	s.lastInner.Store(now.UnixNano())
	s.after = int64(innerIdleAfter)
	ch := make(chan struct{})
	s.wake.Store(&ch)
}

// idle reports whether the tunnel counts as idle at now.
func (s *idleState) idle(now time.Time) bool {
	return s.asleep.Load() || now.UnixNano()-s.lastInner.Load() >= s.after
}

// noteInner records an inner packet at now and wakes the waiters when it ends an idle period.
func (s *idleState) noteInner(now time.Time) {
	was := s.idle(now)
	s.lastInner.Store(now.UnixNano())
	s.asleep.Store(false)
	if was {
		s.signal()
	}
}

// signal wakes every WaitInner: the current channel closes and a fresh one replaces it.
func (s *idleState) signal() {
	ch := make(chan struct{})
	if old := s.wake.Swap(&ch); old != nil {
		close(*old)
	}
}

// noteSend records an outer envelope sent at now, carrying payload of kind Data or not, and reports whether the
// tunnel was active (not idle) for it.
func (s *idleState) noteSend(now time.Time, innerData bool) bool {
	if innerData {
		s.lastSent.Store(now.UnixNano())
		s.noteInner(now)
		return true
	}
	if s.idle(now) {
		s.sent.Add(1)
		return false
	}
	return true
}

// Sleep marks the tunnel idle at once (the system is going to sleep: NEPacketTunnelProvider.sleep). The next inner
// packet or Wake ends it. Nothing is sent or stopped on the wire.
func (t *Tunnel) Sleep() {
	if t != nil && t.mgr != nil {
		t.mgr.idle.sleepMu.Lock()
		defer t.mgr.idle.sleepMu.Unlock()
		t.mgr.idle.sleptAt.Store(time.Now().UnixNano())
		t.mgr.idle.wakePending.Store(false)
		t.mgr.idle.asleep.Store(true)
	}
}

// Wake ends Sleep (NEPacketTunnelProvider.wake) and wakes WaitInner callers; the idle timer itself runs on.
//
// With redial (the 唤醒后立即重连 switch, DESIGN19 REL-B; off by default), a sleep longer than the current carrier's
// idle timeout replaces the carrier at once, without the stall watchdog's probe and wait: the relay has likely
// dropped the session by then. The timeout is the QUIC idle timeout on HTTPS/3, and the relay's default
// -idle-timeout (60 s) on TCP and UDP, which a relay may set longer. A carrier installed after the sleep began, or
// an HTTPS/3 carrier the relay validated on a new path since (a QUIC migration), is kept: the relay holds its
// session. A network switch or a UDP socket swap does not count: neither shows the relay still has the session. It
// reports whether it asked for that redial.
func (t *Tunnel) Wake(redial bool) bool {
	if t == nil || t.mgr == nil {
		return false
	}
	m := t.mgr
	m.idle.sleepMu.Lock()
	if !m.idle.asleep.CompareAndSwap(true, false) {
		m.idle.sleepMu.Unlock()
		return false
	}
	m.idle.wakePending.Store(false)
	m.idle.sleepMu.Unlock()
	m.idle.wakes.Add(1)
	m.idle.signal()
	if !redial || !m.staleAfterSleep() {
		return false
	}
	post(m.redialCh)
	return true
}

// staleAfterSleep reports whether the current carrier predates the latest sleep and that sleep outlasted its idle
// timeout.
func (m *carrierManager) staleAfterSleep() bool {
	ac := m.current.Load()
	if ac == nil {
		return false // Recovery is already under way.
	}
	sleptAt := m.idle.sleptAt.Load()
	if m.freshAt.Load() > sleptAt {
		return false // Installed, or migrated with the relay's validation, since the sleep began.
	}
	timeout := m.health.relayIdle
	if ac.conn.kind() == CarrierHTTPS3 {
		timeout = m.health.quicIdle
	}
	return time.Now().UnixNano()-sleptAt > int64(timeout)
}

// waitInner blocks while the tunnel is idle and reports true at the next inner packet, or false when done closes
// (the samplers' parking place: internal/idletick).
func (m *carrierManager) waitInner(done <-chan struct{}) bool {
	s := &m.idle
	for {
		ch := *s.wake.Load()
		if !s.idle(time.Now()) {
			return true
		}
		select {
		case <-ch:
		case <-done:
			return false
		}
	}
}

// waitInnerOrBeat is waitInner that also returns at the tunnel's next keepalive (inner false, ok true): work that
// must not hold a timer on an idle tunnel but has something to refresh while it stays up does it then, in the wake
// the keepalive already costs (careful resume's memory, careful_resume.go).
func (m *carrierManager) waitInnerOrBeat(done <-chan struct{}) (inner, ok bool) {
	s := &m.idle
	for {
		wake, beat := *s.wake.Load(), s.beatChan()
		if !s.idle(time.Now()) {
			return true, true
		}
		select {
		case <-wake:
		case <-beat:
			return false, true
		case <-done:
			return false, false
		}
	}
}

// beatChan returns a channel closed when the tunnel next sends a WireGuard keepalive.
func (s *idleState) beatChan() <-chan struct{} {
	for {
		if ch := s.beat.Load(); ch != nil {
			return *ch
		}
		ch := make(chan struct{})
		if s.beat.CompareAndSwap(nil, &ch) {
			return ch
		}
	}
}

// noteBeat records a keepalive sent: whoever waits on beatChan wakes. Nothing waits on an active tunnel, and then
// it costs one atomic load.
func (s *idleState) noteBeat() {
	if old := s.beat.Load(); old != nil && s.beat.CompareAndSwap(old, nil) {
		close(*old)
	}
}

// InnerIdle reports whether the tunnel is idle: asleep, or no inner packet for innerIdleAfter. since is the time
// of the latest inner packet.
func (t *Tunnel) InnerIdle() (idle bool, since time.Time) {
	if t == nil || t.mgr == nil {
		return false, time.Time{}
	}
	now := time.Now()
	return t.mgr.idle.idle(now), time.Unix(0, t.mgr.idle.lastInner.Load())
}

// WaitInner blocks while the tunnel is idle, until an inner packet, Wake or ctx ends it, and returns the time of
// the latest inner packet (zero when ctx ended). It returns at once when the tunnel is not idle.
func (t *Tunnel) WaitInner(ctx context.Context) time.Time {
	if t == nil || t.mgr == nil {
		<-ctx.Done()
		return time.Time{}
	}
	s := &t.mgr.idle
	for {
		ch := *s.wake.Load()
		if !s.idle(time.Now()) {
			return time.Unix(0, s.lastInner.Load())
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return time.Time{}
		}
	}
}

// IdlePacketsSent is the outer envelopes the carriers sent while the tunnel was idle: keepalives, cover and probes,
// what idleness costs on the wire. One envelope is one datagram on HTTPS/3 and raw UDP; on the TCP carrier envelopes
// share segments.
// WakeCounts reports the Wakes that ended a Sleep and the wake redials the supervisor performed (after its own
// re-check: a wake whose carrier was fresh, or that had no usable path, is not counted), for 对比测试's arms
// (DESIGN19 REL-B). Memory only; -1, -1 without a tunnel.
func (t *Tunnel) WakeCounts() (wakes, redials int64) {
	if t == nil || t.mgr == nil {
		return -1, -1
	}
	return t.mgr.idle.wakes.Load(), t.mgr.idle.wakeRedials.Load()
}

// IdleRamps returns how many idle-keeper ramps began (wg.EnableIdleKeepers), 0 with the switch off or no cover,
// -1 for a closed manager.
func (t *Tunnel) IdleRamps() int64 {
	if t == nil || t.mgr == nil {
		return -1
	}
	if t.mgr.obf == nil {
		return 0
	}
	return t.mgr.obf.ramps.Load()
}

func (t *Tunnel) IdlePacketsSent() int64 {
	if t == nil || t.mgr == nil {
		return -1
	}
	return t.mgr.idle.sent.Load()
}
