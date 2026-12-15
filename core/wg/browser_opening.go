package wg

import (
	mrand "math/rand/v2"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// The browser-template opening (stealth cell, built in, on by default in every mode: builtin.go; lab kill-switch CUVEN_LAB_OFF=browser-opening). An opening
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
// The browser flight (a second switch on top of the template, built in, on by default; lab kill-switch CUVEN_LAB_OFF=browser-flight):
//
//   - Chromium's client flight after the handshake is 2 datagrams: the padded 1250 B one that carries its Finished,
//     then its GET (about 465 B). Solomon's was 3: the Finished's, a control-stream packet of about 40 B, and the
//     CONNECT-UDP request with the coalesced WireGuard initiation, padded by wire shaping to about 1100 B. With the
//     flight on, quic-go holds the Finished's datagram (patch 55, Config.FlightHold, at most browserFlightHold) until
//     the request and the initiation are written, so they ride in its padding, and then sends one PING packet of a
//     Chromium GET's size, a Chromium-like gap later (chromiumGETGaps): 1250 + about 465, as Chromium.
//   - Its two Initial datagrams leave a Chromium-like gap apart (patch 55's InitialGap, chromiumInitialGaps). Nothing waits on the network, so no round trip is added;
//     the hold is the time the client takes to write the request (well under a millisecond). Cost: one ~465 B
//     datagram per connection.
//   - The relay's half is cuven-wg-relay -browser-answer (cuventransport.HTTPS3Options.BrowserAnswer).
//
// Off, the HTTP/3 carrier's QUIC configuration is unchanged.

// browserOpening is SetBrowserOpening's switch.
var browserOpening atomic.Bool

// SetBrowserOpening turns the browser-template opening on or off for HTTP/3 carriers dialled afterwards.
func SetBrowserOpening(on bool) { browserOpening.Store(on) }

// browserFlight is SetBrowserFlight's switch.
var browserFlight atomic.Bool

// SetBrowserFlight turns the browser flight on or off for HTTP/3 carriers dialled afterwards. It acts only together
// with SetBrowserOpening.
func SetBrowserFlight(on bool) { browserFlight.Store(on) }

// browserFlightHold bounds how long the Finished's datagram waits for the request (patch 55).
const browserFlightHold = 5 * time.Millisecond

// chromiumGETSizes are the UDP payload sizes of Chromium's GET datagram after its Finished, against the decoy site
// (Chromium 1243 build, wg TestSpeculativeOpeningTell browser arm, n=30): the flight's second datagram draws one.
var chromiumGETSizes = []int{462, 466, 467, 467, 468, 468}

// chromiumInitialGaps are the deciles, in microseconds, of the time between Chromium's two Initial datagrams (same
// captures, n=78; the top decile cut at 1 ms: quic-go's wait for it runs in its run loop). quic-go's own gap is
// shorter (median 85 µs against 126).
var chromiumInitialGaps = [...]int{78, 89, 94, 102, 110, 126, 137, 148, 248, 526, 1000}

// initialGapBias is quic-go's own time from the first Initial to the second's send (packing, sealing, the send
// queue), measured in process: the drawn gap less it lands on Chromium's.
const initialGapBias = 35 * time.Microsecond

// chromiumGETSize draws the GET datagram's size.
func chromiumGETSize() int { return chromiumGETSizes[mrand.IntN(len(chromiumGETSizes))] }

// chromiumGETGaps are the deciles, in microseconds, of the time from Chromium's 1250 B Finished datagram to its GET
// (same captures, n=57). The flight's second datagram leaves after a gap drawn from them (uniform within a decile;
// the top decile is cut at 2 ms, so a long tail never delays the tunnel).
var chromiumGETGaps = [...]int{14, 294, 357, 390, 453, 516, 570, 691, 824, 1042, 2000}

// browserGETGap draws the time from the Finished's datagram to the GET-sized one; tests replace it.
var browserGETGap = func() time.Duration { return drawGap(chromiumGETGaps[:]) }

// drawGap draws a gap from deciles.
func drawGap(deciles []int) time.Duration {
	i := mrand.IntN(len(deciles) - 1)
	lo, hi := deciles[i], deciles[i+1]
	return time.Duration(lo+mrand.IntN(hi-lo+1)) * time.Microsecond
}

// yieldSpins bounds a yielding wait before it sleeps the rest: in real time the wait ends long before it.
const yieldSpins = 10000

// sendBrowserGET sends the flight's second datagram: a Chromium GET-sized PING, a Chromium-like gap after the
// released Finished's datagram (patch 55's PadPing). It runs on its own goroutine, so nothing waits for it.
func sendBrowserGET(conn interface{ PadPing(int) }) {
	due := time.Now().Add(browserGETGap())
	// The timer's slack here is about a millisecond: sleep all but the last 1.5 ms, then yield until due, so
	// sub-millisecond gaps keep their size. Once per connection.
	if d := time.Until(due) - 1500*time.Microsecond; d > 0 {
		time.Sleep(d)
	}
	// Bounded (yieldSpins): a clock that does not advance while this spins (testing/synctest's) must not livelock it.
	for spins := 0; time.Now().Before(due); spins++ {
		if spins >= yieldSpins {
			time.Sleep(time.Until(due))
			break
		}
		runtime.Gosched()
	}
	conn.PadPing(chromiumGETSize())
}

// browserFlightOn reports whether a carrier dialled now uses the browser flight.
func browserFlightOn() bool { return browserOpening.Load() && browserFlight.Load() }

// chromiumInitialSize is the UDP payload size of Chromium's Initial datagrams (and its starting maximum).
const chromiumInitialSize = 1250

// applyBrowserOpening shapes a carrier's QUIC configuration to the template while the switch is on.
func applyBrowserOpening(c *quic.Config) {
	if !browserOpening.Load() {
		return
	}
	c.InitialPacketSize = chromiumInitialSize
	if browserFlight.Load() {
		c.FlightHold = browserFlightHold
		c.InitialGap = func() time.Duration { return max(0, drawGap(chromiumInitialGaps[:])-initialGapBias) }
	}
}
