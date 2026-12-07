// Package mobilerome is the app's gomobile surface for Cuven Rome links (ROME-CLIENT §8). It is bound into
// CuvenEnroll, which the app links, so the app can show a ROME1: link's summary at import without the extension's
// CuvenCore. It depends on core/rome only.
package mobilerome

import (
	"encoding/json"
	"errors"

	"github.com/yujielab/cuven-vpn/core/internal/quiet"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// errLink is the one error LinkSummary returns: rome.ParseLink's errors can quote a key name taken from the link.
var errLink = errors.New("not a valid ROME1: link")

// LinkSummary decodes a ROME1: link and returns a JSON summary without any secret: {"name", "hosts" (count),
// "port", "sni" ("" when none), "pinned", "carriers" ("q", "t" or "qt")}. It returns an error for a malformed link.
func LinkSummary(link string) (string, error) {
	quiet.Silence()
	l, err := rome.ParseLink(link)
	if err != nil {
		return "", errLink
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
