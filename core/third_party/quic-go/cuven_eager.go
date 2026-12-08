package quic

import "sync/atomic"

// Cuven: R18 handover patch (number assigned at integration; core/REGISTRY.md §5). Migration before validation,
// DEFAULT OFF on both sides.
//
// Upstream moves a connection to a new client address only after both ends validated the path: the client waits
// for the answer to its PATH_CHALLENGE before it switches (one round trip on the new path), and the server waits
// for the answer to its own before it follows (a second one, because the server's challenge leaves with its
// answer to the client's). A client whose old path is gone (Wi-Fi left, the socket's writes fail) therefore gets
// its first byte on the new path two round trips after it learned of the change.
//
// RFC 9000, section 9.3, asks for less: "an endpoint MUST start sending subsequent packets to the new peer
// address" on a non-probing packet from it "and MUST initiate path validation", limiting what it sends there
// until the address is validated (three times what it received, section 8.1). The two halves here:
//
//   - client, Path.SwitchWithFirstProbe: the connection moves to the path with the path's first PATH_CHALLENGE
//     instead of after its answer, and sends one PING there (a non-probing packet). For a path the caller knows it
//     must use, because the old one is gone; validation goes on as before (Path.Probe returns when it is done).
//   - server, Config.MigrateBeforeValidation: the connection follows the highest-numbered non-probing packet to an
//     unvalidated address at once. Until that address answers the server's PATH_CHALLENGE (repeated with the usual
//     backoff on packets from it), the server sends it at most three times the bytes it received from it, sends
//     no NEW_TOKEN for it, and keeps the address it left as validated, so a packet from there with a higher number
//     takes the connection back at once (section 9.3.3: the spoofed or forwarded packet of an attacker costs one
//     reset of the congestion state and three times its own bytes sent to the spoofed address, then the next
//     genuine packet restores the path).
//
// A probing-only packet from a new address never moves the connection, as before, and a duplicate packet number is
// dropped before any path logic, so replaying a captured packet from another address later does nothing in either
// mode.

var cuvenEagerMigrations atomic.Uint64

// EagerMigrations counts the migrations this process's servers followed before the new path was validated.
func EagerMigrations() uint64 { return cuvenEagerMigrations.Load() }

// SwitchWithFirstProbe makes the connection move to this path when the path's first PATH_CHALLENGE is sent,
// without waiting for its answer. Call it before Probe, for a path that replaces one that is gone. Probe still
// returns when the path is validated, or with the context's error.
func (p *Path) SwitchWithFirstProbe() { p.eager.Store(true) }

// takeEagerPing reports, once, that the switch just applied did not wait for validation.
func (pm *pathManagerOutgoing) takeEagerPing() bool {
	pm.mx.Lock()
	defer pm.mx.Unlock()
	ping := pm.eagerPing
	pm.eagerPing = false
	return ping
}
