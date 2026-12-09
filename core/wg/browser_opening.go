package wg

import (
	"sync/atomic"

	"github.com/quic-go/quic-go"
)

// The browser-template opening (stealth cell, 实验性, off by default; lab env CUVEN_BROWSER_OPENING=1). An opening
// classifier reads the first datagrams of a connection: their sizes, directions and rhythm. Against headless
// Chromium loading a page over HTTP/3 from the same server, Solomon's opening separated on single features
// (advlab battery, in-process, AUC 1.000). The template brings the first flights to Chromium's shape, piece by
// piece, each measured (wg TestSpeculativeOpeningTell, arm "template"):
//
//   - Initial datagrams of 1250 bytes, Chromium's size, instead of quic-go's 1200. quic-go also uses the size as the
//     path's starting maximum, as Chromium does until its path MTU probe. The cost is Chromium's own: on a path with a
//     1280-byte MTU (IPv6's minimum, a 464XLAT path to an IPv4 relay) the handshake does not pass, and the carrier
//     falls back to TCP after its QUIC attempt, as Chromium falls back to TCP. Off, Solomon keeps 1200 for exactly
//     that path (https3.go, quicInitialPacketSize).
//
// Off, the HTTP/3 carrier's QUIC configuration is unchanged.

// browserOpening is SetBrowserOpening's switch.
var browserOpening atomic.Bool

// SetBrowserOpening turns the browser-template opening on or off for HTTP/3 carriers dialled afterwards.
func SetBrowserOpening(on bool) { browserOpening.Store(on) }

// chromiumInitialSize is the UDP payload size of Chromium's Initial datagrams (and its starting maximum).
const chromiumInitialSize = 1250

// applyBrowserOpening shapes a carrier's QUIC configuration to the template while the switch is on.
func applyBrowserOpening(c *quic.Config) {
	if !browserOpening.Load() {
		return
	}
	c.InitialPacketSize = chromiumInitialSize
}
