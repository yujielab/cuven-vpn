package wg

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// The opening scheduler (ROADMAP16 decision 15, DESIGN15 I2, WP-OPEN) owns the
// first seconds of every carrier: what goes into the request flight
// (DESIGN15-I2b coalescing of the WireGuard initiation), how the first records
// are sized (I2a morph, EXP), when cover starts (cover.StartupPeriod), and
// later the D14-R1 bootstrap, the I12 KEM exchange and the P5c first flights.
// They all ask it for their place, so they never stack into a new shape.
//
// Coalescing sends the WireGuard handshake initiation in the carrier's request
// flight instead of one round trip after the relay's response. It is sent
// only to relays this process saw grant `cw` (ROADMAP16 decision 10: nothing
// goes before a relay header is seen unless the compatibility matrix proves
// every old relay unaffected), it is off unless the switch is on, and what it
// remembers lives in memory only.

// wgInitiationSize is the length of a WireGuard handshake initiation
// (message type 1).
const wgInitiationSize = 148

// openingHoldMax is how long an initiation held for the next request flight
// stays usable; wireguard-go retransmits after its 5 s REKEY_TIMEOUT anyway.
const openingHoldMax = 4 * time.Second

// maxCoalescingRelays bounds the relays remembered as granting cw.
const maxCoalescingRelays = 16

// isWireGuardInitiation reports a WireGuard handshake initiation.
func isWireGuardInitiation(msg []byte) bool {
	return len(msg) == wgInitiationSize && binary.LittleEndian.Uint32(msg) == 1
}

// openingPlan is what the scheduler decides for one carrier opening.
type openingPlan struct {
	// Initiation is the WireGuard initiation to send in the request flight,
	// or nil; the carrier sends it as a Data envelope after its early probe.
	Initiation []byte
	// StartupCover is how long cover is spaced one envelope at a time after
	// the carrier comes up.
	StartupCover time.Duration
}

// openingScheduler is safe for concurrent use. A nil scheduler plans
// today's opening: nothing in the request flight.
type openingScheduler struct {
	_ [0]func()

	coalesce bool // The 「握手合并」 switch: off by default.
	clock    func() time.Time

	mu      sync.Mutex
	held    []byte
	heldAt  time.Time
	granted map[string]struct{} // Relay identities that granted cw.
	order   []string            // Oldest first, for eviction.
}

func newOpeningScheduler(coalesce bool, clock func() time.Time) *openingScheduler {
	if clock == nil {
		clock = time.Now
	}
	return &openingScheduler{coalesce: coalesce, clock: clock, granted: map[string]struct{}{}}
}

// hold keeps a copy of msg when it is a WireGuard initiation sent while no
// carrier is up, so the next request flight can carry it. It reports
// whether it kept it; the caller drops msg either way, as it always has.
func (o *openingScheduler) hold(msg []byte) bool {
	if o == nil || !o.coalesce || !isWireGuardInitiation(msg) {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.held = append(o.held[:0], msg...)
	o.heldAt = o.clock()
	return true
}

// grant records whether the relay identified by relay granted cw on a
// carrier it authorized.
func (o *openingScheduler) grant(relay string, cw bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	_, known := o.granted[relay]
	switch {
	case cw && !known:
		if len(o.order) >= maxCoalescingRelays {
			delete(o.granted, o.order[0])
			o.order = o.order[1:]
		}
		o.granted[relay] = struct{}{}
		o.order = append(o.order, relay)
	case !cw && known:
		delete(o.granted, relay)
		for i, r := range o.order {
			if r == relay {
				o.order = append(o.order[:i], o.order[i+1:]...)
				break
			}
		}
	}
}

// plan returns the opening of a carrier of kind to relay. The held
// initiation is consumed: it is sent at most once.
func (o *openingScheduler) plan(kind Carrier, relay string) openingPlan {
	return o.planFor(kind, relay, false)
}

// planFor is plan for a carrier whose request flight is 0-RTT data when
// zeroRTT (快速恢复连接, REL-1b: dialled with DialEarly and holding 0-RTT
// keys). Such a flight never carries the initiation: 0-RTT data can be
// replayed at the TLS layer, and nothing replayable may reach WireGuard (R3,
// R4). The held initiation is then left in place (wireguard-go retransmits
// it once the carrier is up; a later 1-RTT opening may still take it).
func (o *openingScheduler) planFor(kind Carrier, relay string, zeroRTT bool) openingPlan {
	p := openingPlan{StartupCover: cover.StartupPeriod}
	if o == nil || !o.coalesce || zeroRTT || (kind != CarrierHTTPS3 && kind != CarrierTCP) {
		return p
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.granted[relay]; !ok || len(o.held) == 0 {
		return p
	}
	if o.clock().Sub(o.heldAt) <= openingHoldMax {
		p.Initiation = append([]byte(nil), o.held...)
	}
	o.held = nil
	return p
}
