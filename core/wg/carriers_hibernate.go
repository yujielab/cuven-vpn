package wg

import (
	"context"
	"fmt"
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
	// hibernateAfter is the idle time before the carrier is closed. A variable for the lab.
	hibernateAfter = 45 * time.Second
	// hibernateSettle delays the held messages after the redial (lab only, 0 by default).
	hibernateSettle time.Duration
)

// The lab's env switches (a matrix row's env:KEY=VALUE; off when unset): CUVEN_R18_HIBERNATE=1 turns hibernation
// on, =N also sets hibernateAfter to N seconds; CUVEN_R18_IDLE_KEEPERS=1 turns the idle keepers on (闲置时减少心跳).
// The app's 实验性功能 switches (idle-hibernate, idle-keepers) do the same.
func init() { applyIdleEnv(os.Getenv) }

func applyIdleEnv(getenv func(string) string) {
	if v := getenv("CUVEN_R18_HIBERNATE"); v != "" && v != "0" {
		EnableHibernation(true)
		if n, err := strconv.Atoi(v); err == nil && n > 1 {
			hibernateAfter = time.Duration(n) * time.Second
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
type HibernationStats struct{ Slept, Woken, Held, Dropped, Echoed uint64 }

var hibernateCounters struct{ slept, woken, held, dropped, echoed atomic.Uint64 }

// ReadHibernationStats returns the counters.
func ReadHibernationStats() HibernationStats {
	return HibernationStats{hibernateCounters.slept.Load(), hibernateCounters.woken.Load(),
		hibernateCounters.held.Load(), hibernateCounters.dropped.Load(), hibernateCounters.echoed.Load()}
}

// hibernateState is the manager's side.
type hibernateState struct {
	on     atomic.Bool
	wakeCh chan struct{}
	mu     sync.Mutex
	held   [][]byte
	// echoUntil (Unix ns) and echoLeft bound the resume's repeats (hibernateEcho).
	echoUntil atomic.Int64
	echoLeft  atomic.Int32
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

// The resume's repeats (CUVEN_R18_HIBERNATE_ECHO=0 turns them off). A carrier a few milliseconds old sometimes loses
// a data datagram: in 4 of 60 resume-rekey runs under load the held initiation crossed and the first transport
// message, sent about 1 ms later, never reached WireGuard (the first-datagram bug, owned by the loss session; not
// http3's drop of datagrams for an unregistered stream, which an instrumented run ruled out). Until it is fixed, the
// first hibernateEchoCount transport messages within hibernateEchoWindow of a resume are sent once more
// hibernateEchoDelay later. WireGuard's replay filter drops the copy that is not needed.
var (
	hibernateEcho       = os.Getenv("CUVEN_R18_HIBERNATE_ECHO") != "0"
	hibernateEchoWindow = 200 * time.Millisecond
	hibernateEchoDelay  = 15 * time.Millisecond
)

const hibernateEchoCount = 4

// hibernateEchoData sends data once more after hibernateEchoDelay when it is one of the first transport messages of
// a resume (the carrier current then, or none).
func (m *carrierManager) hibernateEchoData(data []byte) {
	if m.hib.echoLeft.Load() <= 0 || !hibernateEcho || !isWireGuardTransportData(data) { // one load when idle
		return
	}
	if time.Now().UnixNano() > m.hib.echoUntil.Load() {
		m.hib.echoLeft.Store(0) // the window is over: back to the single load
		return
	}
	if m.hib.echoLeft.Add(-1) < 0 {
		return
	}
	copied := append([]byte(nil), data...)
	time.AfterFunc(hibernateEchoDelay, func() {
		if !m.isClosed() && !m.hib.on.Load() {
			hibernateCounters.echoed.Add(1)
			m.sendData(copied)
		}
	})
}

// hibernateTimer returns the supervisor's timer to the next hibernation check, or nil.
func (m *carrierManager) hibernateTimer(s *supervisor, ac *activeCarrier) <-chan time.Time {
	if !hibernation.Load() || ac == nil || m.hib.on.Load() || m.allowed[CarrierUDP] {
		stopTimer(&s.hibTimer)
		return nil
	}
	if s.hibTimer == nil {
		wait := hibernateAfter - time.Duration(time.Now().UnixNano()-m.idle.lastInner.Load())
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
	if time.Duration(time.Now().UnixNano()-m.idle.lastInner.Load()) < hibernateAfter {
		return // the next loop turn arms the timer for the rest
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
	m.hib.echoLeft.Store(hibernateEchoCount)
	m.hib.echoUntil.Store(time.Now().Add(hibernateEchoWindow).UnixNano())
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
		m.hibernateEchoData(data)
	}
	drain(m.hib.wakeCh)
}

// hibDebug traces hibernation events to stderr (CUVEN_HIB_DEBUG, lab only).
var hibDebug = os.Getenv("CUVEN_HIB_DEBUG") != ""

func dbg(format string, args ...any) {
	if hibDebug {
		fmt.Fprintf(os.Stderr, time.Now().Format("05.000 ")+format+"\n", args...)
	}
}
