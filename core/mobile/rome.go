package mobile

import (
	"encoding/json"
	"errors"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// Cuven Rome (ROME-CLIENT §8): the gomobile surface the app and the tunnel extension build against. R0 stubs; H1
// (hs) wires them to core/romeclient, W1 (wire) fills RomeLinkSummary and the ticket store. Rome replaces the
// Hysteria 2 relay (DECISIONS #8) once it lands.

var errRomeLink = errors.New("not a valid ROME1: link")

var errRomeNotImplemented = errors.New("Cuven Rome: not available in this build")

// RomeLinkSummary decodes a ROME1: link and returns a JSON summary without any secret: {"name", "hosts" (count),
// "port", "sni" ("" when none), "pinned", "carriers" ("q", "t" or "qt")}. It returns an error for a malformed link.
func RomeLinkSummary(link string) (string, error) {
	quiet()
	l, err := rome.ParseLink(link)
	if err != nil {
		// A fixed message: ParseLink's can quote a key name taken from the link.
		return "", errRomeLink
	}
	clear(l.Seed[:])
	carriers := ""
	if l.Carriers == 0 || l.Carriers&rome.CarrierQUIC != 0 {
		carriers += "q"
	}
	if l.Carriers == 0 || l.Carriers&rome.CarrierTCP != 0 {
		carriers += "t"
	}
	// Only these fields: never the seed, the key ID, the pin's value or the addresses.
	out, err := json.Marshal(struct {
		Name     string `json:"name"`
		Hosts    int    `json:"hosts"`
		Port     uint16 `json:"port"`
		SNI      string `json:"sni"`
		Pinned   bool   `json:"pinned"`
		Carriers string `json:"carriers"`
	}{l.Name, len(l.Hosts), l.Port, l.SNI, l.Pin != nil, carriers})
	return string(out), err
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
