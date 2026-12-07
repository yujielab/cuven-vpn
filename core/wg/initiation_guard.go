package wg

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// Handshake initiation resend (reconnect speed). WireGuard retransmits an unanswered handshake initiation only after
// REKEY_TIMEOUT, 5 s. An initiation lost while the carrier changes (sent on the path a network change just cut, or
// on a carrier about to be replaced) or lost as a QUIC datagram therefore stalls all traffic for 5 s whenever the
// keys need a handshake: the lab's netchange-rekey case took 5.0 s in 10 of 10 runs.
//
// The guard keeps a copy of the latest initiation until a handshake response arrives, and sends the same bytes
// again:
//   - at once on a new carrier or a migrated path (the copy may have gone out on the old one);
//   - after max(250 ms, 3·SRTT) without a response, then once more after twice that, while the initiation is
//     younger than 4.5 s (WireGuard's own retransmission, with a fresh initiation, takes over at 5 s).
//
// The copy is byte-identical: if the original reached the WireGuard server, the server drops the copy as a replay
// (its TAI64N timestamp is not newer), so a resend never creates a second handshake. Nothing is kept beyond the one
// message in memory. EnableInitiationResend(false) restores WireGuard's 5 s.
var initiationResend atomic.Bool

func init() { initiationResend.Store(true) }

// EnableInitiationResend turns the handshake initiation resend on (the default) or off.
func EnableInitiationResend(on bool) { initiationResend.Store(on) }

const (
	wgResponseSize = 92
	// initiationResendFloor is the shortest wait for a response before a resend.
	initiationResendFloor = 250 * time.Millisecond
	// initiationResendCeiling bounds the first wait on a very slow path.
	initiationResendCeiling = 1500 * time.Millisecond
	// initiationMaxAge is when WireGuard's own retransmission is near: the guard leaves it from then on.
	initiationMaxAge = 4500 * time.Millisecond
	// initiationTimedResends is how many timer resends one initiation gets.
	initiationTimedResends = 2
)

// isWireGuardResponse reports a WireGuard handshake response.
func isWireGuardResponse(msg []byte) bool {
	return len(msg) == wgResponseSize && binary.LittleEndian.Uint32(msg) == 2
}

// initiationGuard is safe for concurrent use. The zero value is ready.
type initiationGuard struct {
	mu     sync.Mutex
	msg    []byte
	sentAt time.Time
	// sentOn and sentPath are the carrier and path the latest copy went out on: a move resends only when they are
	// no longer current. Two identical initiations reaching wireguard-go within its handshake workers' window can
	// both be accepted (the replay check and the timestamp update are not atomic), which leaves the two sides on
	// different keypairs until the next rekey (15 s in the lab); so a copy never follows the original onto the
	// same carrier and path at once.
	sentOn   *activeCarrier
	sentPath netpath.Hint
	timed  int
	timer  *time.Timer
	// Resent counts copies sent, for tests and stats.
	resent atomic.Uint64
}

// sendInitiation sends an initiation WireGuard wrote on the current carrier, records where it went and arms the
// timer.
func (m *carrierManager) sendInitiation(msg []byte, tag sendq.Tag) {
	ac := m.current.Load()
	if initiationResend.Load() {
		g := &m.initGuard
		g.mu.Lock()
		g.msg = append(g.msg[:0], msg...)
		g.sentAt = time.Now()
		g.timed = 0
		g.sentOn, g.sentPath = ac, carrierPath(ac)
		m.armInitiationLocked(m.initiationWait())
		g.mu.Unlock()
	}
	m.sendDataOn(ac, msg, tag)
}

func carrierPath(ac *activeCarrier) netpath.Hint {
	if ac == nil {
		return netpath.Hint{}
	}
	return ac.path
}

// initiationWait is the first wait for a response: max(250 ms, 3·SRTT), at most 1.5 s.
func (m *carrierManager) initiationWait() time.Duration {
	return min(max(initiationResendFloor, 3*time.Duration(m.lastSRTT.Load())), initiationResendCeiling)
}

func (m *carrierManager) armInitiationLocked(d time.Duration) {
	g := &m.initGuard
	if g.timer == nil {
		g.timer = time.AfterFunc(d, m.initiationTimeout)
	} else {
		g.timer.Reset(d)
	}
}

// noteResponse ends the guard's interest in the current initiation.
func (m *carrierManager) noteResponse() {
	g := &m.initGuard
	g.mu.Lock()
	defer g.mu.Unlock()
	g.msg = g.msg[:0]
	if g.timer != nil {
		g.timer.Stop()
	}
}

// initiationTimeout resends the pending initiation and arms the next wait, up to initiationTimedResends.
func (m *carrierManager) initiationTimeout() {
	if m.isClosed() {
		return
	}
	g := &m.initGuard
	g.mu.Lock()
	copied, ok := m.pendingInitiationLocked()
	if ok && g.timed < initiationTimedResends {
		g.timed++
		m.armInitiationLocked(m.initiationWait() << g.timed)
	}
	g.mu.Unlock()
	if ok {
		m.resendInitiation(copied)
	}
}

// pendingInitiationLocked returns a copy of the unanswered initiation while it is young enough to resend.
func (m *carrierManager) pendingInitiationLocked() ([]byte, bool) {
	g := &m.initGuard
	if len(g.msg) == 0 || time.Since(g.sentAt) >= initiationMaxAge {
		return nil, false
	}
	return append([]byte(nil), g.msg...), true
}

// carrierMoved resends the unanswered initiation on a new carrier or a migrated path: the original may have gone
// out on the old one.
func (m *carrierManager) carrierMoved() {
	if !initiationResend.Load() {
		return
	}
	g := &m.initGuard
	g.mu.Lock()
	copied, ok := m.pendingInitiationLocked()
	if ok {
		ac := m.current.Load()
		path := carrierPath(ac)
		// The latest copy already went out on this carrier and path: nothing was lost to the move.
		ok = ac != g.sentOn || !path.SameInterface(g.sentPath) || path.Network != g.sentPath.Network
		if g.sentOn == nil && m.opening.coalescing() {
			// Sent while no carrier was up: the opening scheduler held it and the new carrier's request flight (or
			// finish) sends it. A copy now would reach the server beside it; the timer's next copy waits a full
			// wait from here.
			ok = false
			g.sentOn, g.sentPath = ac, path
			m.armInitiationLocked(m.initiationWait())
		}
	}
	g.mu.Unlock()
	if ok {
		m.resendInitiation(copied)
	}
}

// resendInitiation sends a copy on the current carrier and records it as the latest copy's carrier and path.
func (m *carrierManager) resendInitiation(msg []byte) {
	ac := m.current.Load()
	if ac == nil {
		return
	}
	g := &m.initGuard
	g.mu.Lock()
	g.sentOn, g.sentPath = ac, carrierPath(ac)
	g.mu.Unlock()
	if _, err := m.sendCopy(ac, msg); err == nil {
		g.resent.Add(1)
	}
}

// stopInitiationGuard stops the timer (manager shutdown).
func (m *carrierManager) stopInitiationGuard() {
	g := &m.initGuard
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
	}
	g.msg = g.msg[:0]
}
