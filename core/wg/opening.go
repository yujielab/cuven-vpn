package wg

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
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

// coalesceFirstContact allows the initiation in the request flight to a relay not yet seen granting cw (ROADMAP16
// decision 10). The compatibility matrix (wg/oldrelay_test.go: the new client × relays built from caa0d38, c18e88d
// and the releases v0.2.0 and v0.1.1, on each carrier they have) showed those relays behave exactly as with the
// switch off, one round trip sooner, so it is on; false limits coalescing to relays remembered in memory as granting
// cw.
var coalesceFirstContact = true

// CoalescesWithoutGrant reports whether 握手合并 coalesces to a relay not yet seen granting cw (coalesceFirstContact):
// while it does, the 实验性功能 row needs nothing from the relay (core/mobile TestCoalesceNeedsNoRelayGrant).
func CoalescesWithoutGrant() bool { return coalesceFirstContact }

// coalesceTestFail, set only by tests, refuses a coalesced flight of a carrier kind as a relay that never reads the
// request body does (busy, a stopped stream).
var coalesceTestFail func(Carrier) bool

// coalescedFlights counts request flights that carried a WireGuard initiation (tests and the in-memory stats).
var coalescedFlights atomic.Int64

// coalescing is the 「握手合并」 switch (实验性, off by default): EnableCoalescing sets it, and tunnels opened while it
// is on coalesce.
var coalescing atomic.Bool

// EnableCoalescing turns 握手合并 (DESIGN15 I2b, DESIGN19 REL-1a) on or off for tunnels opened afterwards. Nothing is
// sent that a non-coalescing client would not send one round trip later, but the first flight's shape changes, so
// 高安全模式 never turns it on (core/mobile/experimental_coalesce.go, enforced by ExperimentalSet).
func EnableCoalescing(on bool) { coalescing.Store(on) }

// The Solomon push (lead 2026-12-07): coalescing is on by default (REL-1a); EnableCoalescing(false) turns it off.
func init() { coalescing.Store(true) }

// grantMemory is what relays answered about cw, in memory only, shared by the tunnels of one process: true for a
// relay that granted it, false for one whose negotiation header left it out (the operator's -coalesced-handshake
// off). A relay never seen, or one too old to send the header, is absent.
type grantMemory struct {
	mu      sync.Mutex
	granted map[string]bool
	order   []string // Oldest first, for eviction.
}

func newGrantMemory() *grantMemory { return &grantMemory{granted: map[string]bool{}} }

// processGrants is the process's grant memory: a tunnel reopened in the same process remembers its relay.
var processGrants = newGrantMemory()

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
	// heldAt is when Initiation was held (restore keeps its age).
	heldAt time.Time
}

// openingScheduler is safe for concurrent use. A nil scheduler plans
// today's opening: nothing in the request flight.
type openingScheduler struct {
	_ [0]func()

	coalesce bool // The 「握手合并」 switch: off by default.
	clock    func() time.Time
	grants   *grantMemory // Relay identities that granted cw.

	mu     sync.Mutex
	held   []byte
	heldAt time.Time
}

// newOpeningScheduler returns a scheduler with its own grant memory (tests).
func newOpeningScheduler(coalesce bool, clock func() time.Time) *openingScheduler {
	if clock == nil {
		clock = time.Now
	}
	return &openingScheduler{coalesce: coalesce, clock: clock, grants: newGrantMemory()}
}

// newTunnelOpeningScheduler returns the scheduler of a tunnel: coalescing when the switch is on and nothing else
// rules it out, with the process's grant memory.
func newTunnelOpeningScheduler(coalesce bool) *openingScheduler {
	o := newOpeningScheduler(coalesce, nil)
	o.grants = processGrants
	return o
}

// coalescing reports whether the scheduler may hold initiations for a request flight.
func (o *openingScheduler) coalescing() bool { return o != nil && o.coalesce }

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

// noteFeatures records what a relay's authorized response said about cw: granted, or explicitly left out by a relay
// that sent its negotiation header. A response without the header (a relay from before negotiation) records
// nothing, so such relays keep today's first-contact coalescing (the compatibility matrix).
func (o *openingScheduler) noteFeatures(relay string, f cuventransport.RelayFeatures) {
	if f.Present && f.X.Present {
		o.grant(relay, f.Granted(cuventransport.NegCW))
	}
}

// grant records whether the relay identified by relay granted cw on a
// carrier it authorized (false: its negotiation header left cw out).
func (o *openingScheduler) grant(relay string, cw bool) {
	if o == nil {
		return
	}
	g := o.grants
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, known := g.granted[relay]; !known {
		if len(g.order) >= maxCoalescingRelays {
			delete(g.granted, g.order[0])
			g.order = g.order[1:]
		}
		g.order = append(g.order, relay)
	}
	g.granted[relay] = cw
}

func (o *openingScheduler) granted(relay string) bool {
	o.grants.mu.Lock()
	defer o.grants.mu.Unlock()
	return o.grants.granted[relay]
}

// refused reports whether the relay's negotiation header left cw out when last seen.
func (o *openingScheduler) refused(relay string) bool {
	o.grants.mu.Lock()
	defer o.grants.mu.Unlock()
	cw, known := o.grants.granted[relay]
	return known && !cw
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
	if o == nil || !o.coalesce || (zeroRTT && !EarlyInitiation()) || (kind != CarrierHTTPS3 && kind != CarrierTCP) {
		return p
	}
	// A relay whose operator turned -coalesced-handshake off said so in its negotiation header: no coalescing to it
	// after that first contact.
	if o.refused(relay) || !coalesceFirstContact && !o.granted(relay) {
		return p
	}
	p.Initiation, p.heldAt = o.takeAt()
	return p
}

// restore puts back the initiation of a plan whose flight failed, at its original age, unless a newer one is held.
func (o *openingScheduler) restore(p openingPlan) {
	if o == nil || p.Initiation == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.held) == 0 || o.heldAt.Before(p.heldAt) {
		o.held, o.heldAt = append(o.held[:0], p.Initiation...), p.heldAt
	}
}

// take returns the held initiation while it is fresh, and forgets it either way: it is sent at most once. The
// carrier that did not coalesce it sends it right after authorization, so WireGuard does not wait out its 5 s
// retransmission.
func (o *openingScheduler) take() []byte {
	msg, _ := o.takeAt()
	return msg
}

func (o *openingScheduler) takeAt() ([]byte, time.Time) {
	if o == nil {
		return nil, time.Time{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	var msg []byte
	if len(o.held) > 0 && o.clock().Sub(o.heldAt) <= openingHoldMax {
		msg = append([]byte(nil), o.held...)
	}
	at := o.heldAt
	o.held = nil
	return msg, at
}

// relayFingerprint names a relay key in the grant memory: the first 8 bytes of its SHA-256, in memory only.
func relayFingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// coalescer is a pendingCarrier that can send a held WireGuard initiation in its request flight (HTTPS/3 and the TCP
// carrier): as a Data envelope right behind the request headers and the early probe, if probe is not nil.
type coalescer interface {
	pendingCarrier
	carrierKind() Carrier
	// zeroRTT reports whether the request flight will be 0-RTT data (快速恢复连接): planFor then never takes the
	// held initiation, which stays held and goes out once the carrier is up.
	zeroRTT() bool
	authorizeCoalesced(ctx context.Context, probe, initiation []byte) (carrierConn, *cuventransport.Codec, error)
}

// bits are the NEG positions the client asks for: cw while coalescing.
func (o *openingScheduler) bits() cuventransport.NegSet {
	if !o.coalescing() {
		return 0
	}
	return cuventransport.NegSetOf(cuventransport.NegCW)
}
