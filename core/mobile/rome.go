package mobile

import (
	"errors"

	"github.com/yujielab/cuven-vpn/core/mobilerome"
)

// Cuven Rome (ROME-CLIENT §8): the gomobile surface the app and the tunnel extension build against. R0 stubs; H1
// (hs) wires them to core/romeclient, W1 (wire) fills RomeLinkSummary and the ticket store. Rome replaces the
// Hysteria 2 relay (DECISIONS #8) once it lands.

var errRomeNotImplemented = errors.New("Cuven Rome: not available in this build")

// RomeLinkSummary is mobilerome.LinkSummary (the app calls that one, through CuvenEnroll; H1 drops this). It decodes a ROME1: link and returns a JSON summary without any secret: {"name", "hosts" (count),
// "port", "sni" ("" when none), "pinned", "carriers" ("q", "t" or "qt")}. It returns an error for a malformed link.
func RomeLinkSummary(link string) (string, error) {
	quiet()
	return mobilerome.LinkSummary(link)
}

// StartRome starts the engine on a Cuven Rome session for link (a ROME1: link; the seed stays in memory only).
// Shared setters (SetDialFirst, SetTransportPreference, SetShield) apply as for the other transports; highSecurity
// keeps no tickets and sends no 0-RTT.
func (e *Engine) StartRome(link string, mtu int64, blockLAN, highSecurity bool) error {
	quiet()
	return errRomeNotImplemented
}

// SetRomeTickets hands the engine the keychain's Rome resumption state before StartRome; ignored in 高安全模式.
func (e *Engine) SetRomeTickets(data []byte) { quiet() }

// RomeTickets returns the resumption state to keep in the keychain (after the handshake, at sleep and stop); nil in
// 高安全模式 or when there is none. The bytes are secret.
func (e *Engine) RomeTickets() []byte {
	quiet()
	return nil
}
