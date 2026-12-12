package wg

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// Solomon loss, behind a switch (default off): the carrier-gap hold.
//
// While a carrier is being replaced (a wake redial, a reconnect after the watchdog, a network change) the manager has
// no current carrier, and sendDataOn drops every WireGuard message it is handed: only handshake initiations are held
// (opening.go, initiation_guard.go). An app's first packet after a wake is then lost and waits for its own
// retransmission (TCP's 1 s SYN timer, a DNS retry). The efficiency track saw it as "the first data datagram after a
// new HTTPS/3 carrier is lost in 2–3 of 30 runs"; in-process (internal/sim TestFirstPacketAfterRedial: Sleep, 200 s,
// Wake with the redial, one inner packet at once) it was lost in 8 of 10 trials. With the hold, a WireGuard data
// message sent in the gap is kept (copied: wireguard-go reuses its buffers) and sent when the next carrier is
// installed, in order, before anything the install itself sends. The hold is bounded (gapHoldMax messages,
// gapHoldBytes) and short-lived (gapHoldAge): an older message is dropped at the flush, as before. WireGuard accepts a
// held message: its replay window is far wider than the hold, and a keypair stays valid for 180 s.

var gapHoldOn atomic.Bool

// EnableGapHold is the process-wide switch (lab: CUVEN_R18_GAPHOLD=1). On by default (built in: builtin.go).
func EnableGapHold(on bool) { gapHoldOn.Store(on) }

const (
	gapHoldMax   = 64
	gapHoldBytes = 128 << 10
	gapHoldAge   = 3 * time.Second
)

type gapHeld struct {
	msg []byte
	tag sendq.Tag
	at  time.Time
}

// gapHold is the carrier manager's queue of data messages sent without a carrier.
type gapHold struct {
	mu    sync.Mutex
	q     []gapHeld
	bytes int
	// Held, Flushed and Expired count messages kept, sent at an install, and dropped for age or room (tests, stats).
	Held, Flushed, Expired atomic.Uint64
}

// hold keeps a copy of msg; it reports false (the caller drops msg, as without the hold) when the hold is full.
func (g *gapHold) hold(msg []byte, tag sendq.Tag, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.q) >= gapHoldMax || g.bytes+len(msg) > gapHoldBytes {
		g.Expired.Add(1)
		return false
	}
	g.q = append(g.q, gapHeld{msg: append([]byte(nil), msg...), tag: tag, at: now})
	g.bytes += len(msg)
	g.Held.Add(1)
	return true
}

// take returns the held messages younger than gapHoldAge, in order, and empties the hold.
func (g *gapHold) take(now time.Time) []gapHeld {
	g.mu.Lock()
	q := g.q
	g.q, g.bytes = nil, 0
	g.mu.Unlock()
	fresh := q[:0]
	for _, h := range q {
		if now.Sub(h.at) < gapHoldAge {
			fresh = append(fresh, h)
		} else {
			g.Expired.Add(1)
		}
	}
	return fresh
}

// flushGapHold sends what the hold kept on ac (the carrier just installed).
func (m *carrierManager) flushGapHold(ac *activeCarrier) {
	if !gapHoldOn.Load() || ac == nil {
		return
	}
	for _, h := range m.gap.take(time.Now()) {
		m.sendDataOn(ac, h.msg, h.tag)
		m.gap.Flushed.Add(1)
	}
}
