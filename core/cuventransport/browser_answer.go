package cuventransport

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// The browser answer (stealth cell, 实验性, off by default; cuven-wg-relay -browser-answer). The relay's half of the
// browser flight (wg browser_opening.go, CUVEN_BROWSER_FLIGHT=1). The decoy answers a browser's GET for its front
// page with 2 datagrams after the handshake: one with the handshake's 1-RTT frames (HANDSHAKE_DONE, the ticket,
// connection IDs, ACKs), sized by the relay's wire policy, then the front page's HEADERS and DATA (1097 B for the
// generated site's 983 B page, or the path's maximum once full-size padding takes it). The relay used to answer a
// CONNECT-UDP request with 5 or 6: those frames, the 200 and the WireGuard response each in a packet the wire policy
// padded on its own.
//
// With the switch on, quic-go holds what the relay sends once the handshake completes (patch 55, Config.FlightHold,
// at most browserAnswerHold) until the answer is ready:
//   - an authorized CONNECT-UDP session: the 200 and the first envelope back (the coalesced WireGuard response);
//   - every other request (the decoy, probers): at once, so they get the decoy's own shape and timing.
// Then everything leaves together: the first datagram sized by the wire policy (as the decoy's first), the second a
// PING packet of the decoy front page answer's size, computed from the decoy itself at start (decoyAnswerSize).
// The hold waits on the relay's own work (its WireGuard server's response, well under a millisecond), never on the
// network, so no round trip is added. Cost: up to one ~1.1 kB datagram per session.

// BrowserAnswerAll turns the browser answer on for HTTP/3 listeners started afterwards, as HTTPS3Options.BrowserAnswer
// does for one (cuven-wg-relay -browser-answer).
var BrowserAnswerAll atomic.Bool

// browserAnswerHold bounds the hold (patch 55): a session whose first envelope back takes longer answers without it.
const browserAnswerHold = 4 * time.Millisecond

// browserAnswerOverhead is a front page answer's bytes beyond its body in the decoy's datagram: the HEADERS frame of
// the decoy's response headers, the DATA frame's header and the 1-RTT packet's header and tag (measured: 1097 B on
// the wire for the generated site's 983 B front page).
const browserAnswerOverhead = 114

// fullPadAnswer is the size handed to quic-go for an answer the relay's full-size padding would take to the path's
// maximum (FullPadPolicy: at least fullPadFloor); quic-go clamps it to the maximum.
const fullPadAnswer = 1452

type flightAnswerKey struct{}

// flightAnswer is one request's hold on its connection's first flight.
type flightAnswer struct {
	conn  *quic.Conn
	once  sync.Once
	armed bool // set by serveConnectUDP: an authorized session releases on its first envelope back
	sizes []int
}

// release ends the hold with sizes (nil: as quic-go packs it). Only the first call counts.
func (f *flightAnswer) release(sizes []int) {
	if f == nil {
		return
	}
	f.once.Do(func() { f.conn.ReleaseFlight(sizes) })
}

// flightAnswerOf returns the request's hold, nil without -browser-answer.
func flightAnswerOf(r *http.Request) *flightAnswer {
	f, _ := r.Context().Value(flightAnswerKey{}).(*flightAnswer)
	return f
}

// browserAnswer is the relay's switch and the decoy's front page answer size.
type browserAnswer struct {
	frontPage int // the decoy front page answer's datagram, 0 when unknown (the wire policy decides it too)
}

// newBrowserAnswer measures the decoy's front page answer, served in process (a generated or static site; a proxied
// decoy is not fetched, and its size is left to the wire policy).
func newBrowserAnswer(decoy http.Handler, inProcess bool) *browserAnswer {
	b := &browserAnswer{}
	if decoy == nil || !inProcess {
		return b
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://decoy/", nil)
	decoy.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK && rec.Body.Len() > 0 {
		b.frontPage = rec.Body.Len() + browserAnswerOverhead
	}
	return b
}

// hold arms the hold of r's connection, nil when off.
func (b *browserAnswer) hold(r *http.Request) (*http.Request, *flightAnswer) {
	if b == nil {
		return r, nil
	}
	conn, _ := r.Context().Value(quicConnKey{}).(*quic.Conn)
	if conn == nil {
		return r, nil
	}
	f := &flightAnswer{conn: conn, sizes: b.sizes()}
	return r.WithContext(context.WithValue(r.Context(), flightAnswerKey{}, f)), f
}

// sizes is the answer's datagram sizes: the first left to the wire policy, the second the front page answer's, or the
// path's maximum: the decoy's own answer is one or the other about equally often (in-process captures against
// Chromium, n=38: 1097 B or 1200 B; full-size padding takes it when its headers push it to fullPadFloor).
func (b *browserAnswer) sizes() []int {
	second := 0
	if b.frontPage > 0 {
		second = b.frontPage
		if second >= fullPadFloor || rand.IntN(2) == 0 {
			second = fullPadAnswer
		}
	}
	return []int{0, second}
}
