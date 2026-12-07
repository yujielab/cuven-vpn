package mobileenroll

import (
	"errors"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/internal/quiet"
)

// errNotEnrollCode is RomeLink's only error. It holds no part of the text.
var errNotEnrollCode = errors.New("mobileenroll: not a valid CUVEN1 multi-device code")

// RomeLink returns the Cuven Rome link a 2-in-1 multi-device code carries:
// code is the scanned CUVEN1: text of kind "enroll", and the result is the
// full ROME1: link text of its optional "r" key (rome.ParseLink accepts it),
// or "" for a Solomon-only code. The code is decoded with the strict rules of
// cuvenpayload.DecodeEnroll; a text it rejects, a "wg" payload included, gives
// an error that holds no part of the text. The link holds the Rome user's
// private key: store it as a secret (mobilerome.LinkSummary describes it).
func RomeLink(code string) (string, error) {
	quiet.Silence()
	p, err := cuvenpayload.DecodeEnroll(code)
	if err != nil {
		return "", errNotEnrollCode
	}
	return p.RomeLink, nil
}
