package wg

import (
	"context"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// Idle hibernation (R18 efficiency research; prototype, DEFAULT OFF, no gomobile entry).
//
// Today an idle tunnel keeps its carrier with keepalives: several hundred datagrams an hour leave the phone with no
// app traffic, each a radio wake-up. WireGuard's default sends nothing while idle. With hibernation the tunnel
// does the same: after hibernateAfter without an inner packet the supervisor closes the carrier (the ordinary
// close of a carrier: QUIC's CONNECTION_CLOSE or TCP's FIN, as when a browser closes a tab's connection), stops
// the WireGuard keepalives and sends nothing. The first inner packet the TUN hands over redials at once (the usual
// race: 0-RTT where a ticket allows it), and what wireguard-go emits meanwhile (the data, or a handshake initiation
// when its keys expired) is held, at most hibernateHold messages, and sent as the carrier comes up.
//
// What it gives up: while hibernated the relay cannot reach the client, so a packet for an idle inner flow from the
// far side is lost (as with WireGuard without persistent keepalive behind NAT once the binding expires), and the
// first packet after the pause waits for the redial (about one round trip with 0-RTT, the handshake otherwise).
//
// Wire: the idle rhythm changes from keepalives to silence, and a connection per activity burst appears. That is a
// new rhythm; r18 stealth owns its measurement. 高安全模式 must refuse it until that exists.

var (
	hibernation atomic.Bool
	// hibernateAfterNs is the idle time before the carrier is closed (hibernateAfter). Atomic: the lab and tests
	// change it while a closed tunnel's supervisor may still read it.
	hibernateAfterNs = func() *atomic.Int64 { var d atomic.Int64; d.Store(int64(45 * time.Second)); return &d }()
	// hibernateSettle delays the held messages after the redial (lab only, 0 by default).
	hibernateSettle time.Duration
)

// The lab's env switches (a matrix row's env:KEY=VALUE; off when unset): CUVEN_R18_HIBERNATE=1 turns hibernation
// on, =N also sets hibernateAfter to N seconds; CUVEN_R18_IDLE_KEEPERS=1 turns the idle keepers on (闲置时减少心跳).
// The app's 实验性功能 switches (idle-hibernate, idle-keepers) do the same.
func init() { applyIdleEnv(os.Getenv) }

// hibernateAfter is the idle time before the carrier is closed.
func hibernateAfter() time.Duration { return time.Duration(hibernateAfterNs.Load()) }

// setHibernateAfter changes it (the lab's CUVEN_R18_HIBERNATE=N and tests).
func setHibernateAfter(d time.Duration) { hibernateAfterNs.Store(int64(d)) }

func applyIdleEnv(getenv func(string) string) {
	if v := getenv("CUVEN_R18_HIBERNATE"); v != "" && v != "0" {
		EnableHibernation(true)
		if n, err := strconv.Atoi(v); err == nil && n > 1 {
			setHibernateAfter(time.Duration(n) * time.Second)
		}
	}
	if v := getenv("CUVEN_R18_IDLE_KEEPERS"); v != "" && v != "0" {
		EnableIdleKeepers(true)
	}
}

// EnableHibernation turns idle hibernation on or off (default off). Read by the supervisor as it goes idle.
func EnableHibernation(on bool) { hibernation.Store(on) }

// hibernateHold bounds the messages held while the carrier comes back.
const hibernateHold = 32

// HibernationStats counts hibernations and wakes, process-wide.
type HibernationStats struct{ Slept, Woken, Held, Dropped uint64 }

var hibernateCounters struct{ slept, woken, held, dropped atomic.Uint64 }

// ReadHibernationStats returns the counters.
func ReadHibernationStats() HibernationStats {
	return HibernationStats{hibernateCounters.slept.Load(), hibernateCounters.woken.Load(),
		hibernateCounters.held.Load(), hibernateCounters.dropped.Load()}
}

// hibernateState is the manager's side.
type hibernateState struct {
	on     atomic.Bool
	wakeCh chan struct{}
	mu     sync.Mutex
	held   [][]byte
	// setKeepalive sets wireguard-go's persistent keepalive (seconds; negative restores the configured one). Set by
	// the tunnel once the peer is configured.
	setKeepalive atomic.Pointer[func(seconds int)]
}

// hibernateWake is called for every inner packet the TUN hands to wireguard-go.
func (m *carrierManager) hibernateWake() {
	if m.hib.on.Load() {
		dbg("%p inner packet while hibernated", m)
		post(m.hib.wakeCh)
	}
}

// hibernateHoldMessage takes a WireGuard message sent while hibernated: keepalives are dropped, data and
// initiations are held for the carrier. It reports whether the tunnel is hibernated.
func (m *carrierManager) hibernateHoldMessage(data []byte) bool {
	if !m.hib.on.Load() {
		return false
	}
	dbg("%p hold len=%d type=%d", m, len(data), data[0])
	if isWireGuardKeepalive(data) {
		hibernateCounters.dropped.Add(1)
		return true
	}
	if isWireGuardInitiation(data) && m.opening.coalescing() {
		// The bind already gave it to the opening scheduler (bind.go: no carrier is up), and the redial sends that
		// copy, in its request flight or right after its probe (carriers_race.go). A second copy from here reached
		// the relay in the same millisecond, wireguard-go accepted both (its timestamp check is not atomic with the
		// update) and answered twice, and the client's data under the first answer's keys was dropped: the
		// first-datagram loss after a resume, 1 in 120 resumes idle and 4 in 60 under load.
		hibernateCounters.dropped.Add(1)
		post(m.hib.wakeCh)
		return true
	}
	m.hib.mu.Lock()
	if !m.hib.on.Load() {
		// The resume took the held messages and cleared on between the check above and here: a message appended
		// now would never be sent (the lost wake, 2 of 40 resume-rekey runs under load). The carrier is back.
		m.hib.mu.Unlock()
		return false
	}
	if len(m.hib.held) < hibernateHold {
		m.hib.held = append(m.hib.held, append([]byte(nil), data...))
		hibernateCounters.held.Add(1)
	} else {
		hibernateCounters.dropped.Add(1)
	}
	m.hib.mu.Unlock()
	post(m.hib.wakeCh) // a message with content: the tunnel is wanted
	return true
}

// hibernateTimer returns the supervisor's timer to the next hibernation check, or nil.
func (m *carrierManager) hibernateTimer(s *supervisor, ac *activeCarrier) <-chan time.Time {
	if !hibernation.Load() || ac == nil || m.hib.on.Load() || m.allowed[CarrierUDP] {
		stopTimer(&s.hibTimer)
		return nil
	}
	if s.hibTimer == nil {
		wait := hibernateAfter() - time.Duration(time.Now().UnixNano()-m.idle.lastInner.Load())
		s.hibTimer = time.NewTimer(max(wait, time.Second))
	}
	return s.hibTimer.C
}

// hibernate closes the carrier if the tunnel has been idle for hibernateAfter.
func (m *carrierManager) hibernate(s *supervisor) {
	s.hibTimer = nil
	ac := m.current.Load()
	if ac == nil || !hibernation.Load() || s.throttle.trial != nil {
		return
	}
	if time.Duration(time.Now().UnixNano()-m.idle.lastInner.Load()) < hibernateAfter() {
		return // the next loop turn arms the timer for the rest
	}
	if m.trm.openStreams() {
		// A terminated TCP connection is open, however quiet (a push connection between its heartbeats): its
		// CONNECT stream lives on this carrier and would die with it, where a connection inside WireGuard survives
		// a hibernation. Look again a full hibernateAfter from now, not every second.
		s.hibTimer = time.NewTimer(hibernateAfter())
		return
	}
	m.hib.on.Store(true)
	dbg("%p hibernate", m)
	if f := m.hib.setKeepalive.Load(); f != nil {
		(*f)(0)
	}
	dbg("%p hibernate: keepalive off done", m)
	m.watchdog.Pause()
	s.dropPredial()
	if m.current.CompareAndSwap(ac, nil) {
		m.retire(ac, 0)
	}
	hibernateCounters.slept.Add(1)
}

// hibernateResume redials after the first inner packet and sends what was held.
func (m *carrierManager) hibernateResume(ctx context.Context, s *supervisor) {
	if !m.hib.on.Load() {
		return
	}
	hibernateCounters.woken.Add(1)
	dbg("%p resume", m)
	if m.pathUsable() {
		m.watchdog.Resume()
	}
	m.recover(ctx, s)
	if hibernateSettle > 0 {
		time.Sleep(hibernateSettle) // lab knob: is a carrier a few milliseconds old losing its first datagrams?
	}
	// The wake is inner activity: the next hibernation is a full hibernateAfter away, so it never closes the carrier
	// while WireGuard's handshake for this burst is still retrying (lastInner moves only with transport data).
	m.idle.noteInner(time.Now())
	stopTimer(&s.hibTimer)
	// on clears under mu, with the held messages taken in the same step (hibernateHoldMessage checks on under mu).
	m.hib.mu.Lock()
	m.hib.on.Store(false)
	held := m.hib.held
	m.hib.held = nil
	m.hib.mu.Unlock()
	if f := m.hib.setKeepalive.Load(); f != nil {
		(*f)(-1)
	}
	for _, data := range held {
		if isWireGuardInitiation(data) {
			m.sendInitiation(data, sendq.Tag{})
			continue
		}
		m.sendData(data)
	}
	drain(m.hib.wakeCh)
}
