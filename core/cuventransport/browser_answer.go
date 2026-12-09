package cuventransport

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// The browser answer (stealth cell, built in, on by default; cuven-wg-relay -browser-answer=false turns it off). The relay's half of the
// browser flight (wg browser_opening.go, CUVEN_BROWSER_FLIGHT=1). The decoy answers a browser's GET for its front
// page with 2 datagrams after the handshake: one with the handshake's 1-RTT frames (HANDSHAKE_DONE, the ticket,
// connection IDs, ACKs), sized by the relay's wire policy, then the front page's HEADERS and DATA (1097 B for the
// generated site's 983 B page, or the path's maximum once full-size padding takes it). The relay used to answer a
// CONNECT-UDP request with 5 or 6: those frames, the 200 and the WireGuard response each in a packet the wire policy
// padded on its own.
//
// With the switch on, quic-go holds what the relay sends once the handshake completes (patch 55, Config.FlightHold,
// at most browserAnswerHold) until the answer's first part is ready:
//   - an authorized CONNECT-UDP session: the 200 and the first envelope back (normally the probe's reply);
//   - every other request (the decoy, probers): at once, so they get the decoy's own shape and timing.
// That flight leaves as one datagram sized by the wire policy (as the decoy's first). The second datagram is the next
// envelope back (the coalesced WireGuard response), padded to the decoy front page answer's size (computed from the
// decoy itself at start: secondSize) and sent no earlier than a decoy-like gap (decoyAnswerGaps) after the first; a
// PING of that size stands in when the response is already in the first or does not come within browserAnswerHold.
// The holds wait on the relay's own work (its WireGuard server's response), never on the network, so no round trip
// is added. Cost: up to one ~1.1 kB datagram per session.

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
	conn   *quic.Conn
	once   sync.Once
	armed  bool // set by serveConnectUDP: an authorized session releases on its first envelope back
	answer *browserAnswer

	// The writer goroutine's state (h3EnvelopeConn.writeLoop), and the fallback's.
	mu       sync.Mutex
	released bool        // the first envelope back left in the released flight
	data     bool        // a Data envelope (the WireGuard response) left in it
	second   bool        // the second datagram is decided (sent, or the next envelope's)
	due      time.Time   // the second datagram's earliest time: the first's plus a decoy-like gap
	fallback *time.Timer // the PING that stands in for a WireGuard response that does not come
}

// release ends the hold: the held flight leaves as quic-go packs it, its datagram sized by the wire policy. Only the
// first call counts.
func (f *flightAnswer) release() {
	if f == nil {
		return
	}
	f.once.Do(func() { f.conn.ReleaseFlight(nil) })
}

// beforeEnvelope runs on the session's writer before it writes an envelope back while the answer is pending. The
// first envelope (normally the probe's reply) is written in the held flight, which then leaves (afterEnvelope). The
// next one, the WireGuard response when the first was the probe's, is the second datagram: it waits for the
// decoy-like gap, and quic-go pads its packet to the front page answer's size.
func (f *flightAnswer) beforeEnvelope() {
	f.mu.Lock()
	if !f.released || f.second {
		f.mu.Unlock()
		return
	}
	f.second = true
	f.fallback.Stop()
	due := f.due
	f.mu.Unlock()
	waitUntil(due)
	f.conn.PadPing(f.answer.secondSize()) // the PING and the envelope share the padded packet
}

// afterEnvelope runs after the writer wrote an envelope; data says whether a Data envelope was due (then a PING is the
// second datagram unless another envelope comes first). It reports whether the writer is done with the answer.
func (f *flightAnswer) afterEnvelope(data bool) (done bool) {
	f.mu.Lock()
	if f.released {
		f.mu.Unlock()
		return true // that was the second datagram
	}
	f.mu.Unlock()
	sent := f.conn.ReleaseFlight(nil)
	f.once.Do(func() {})
	select {
	case <-sent:
	case <-f.conn.Context().Done():
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released, f.data = true, data
	f.due = time.Now().Add(f.answer.drawGap())
	// With the WireGuard response already in the flight, a PING is the second datagram, at the gap; otherwise the
	// response is awaited, at most browserAnswerHold, before a PING stands in for it.
	wait := time.Until(f.due)
	if !data {
		wait = max(wait, browserAnswerHold)
	}
	f.fallback = time.AfterFunc(wait, func() {
		f.mu.Lock()
		if f.second {
			f.mu.Unlock()
			return
		}
		f.second = true
		f.mu.Unlock()
		waitUntil(f.due)
		f.conn.PadPing(f.answer.secondSize())
	})
	return false // the next envelope, if one comes before the fallback, is the second datagram
}

// waitUntil returns at t: a sleep for all but the last 1.5 ms (the timer's slack here is about a millisecond), then
// a yielding wait, so sub-millisecond gaps keep their size. It runs once per connection.
func waitUntil(t time.Time) {
	if d := time.Until(t) - 1500*time.Microsecond; d > 0 {
		time.Sleep(d)
	}
	// Bounded: a clock that does not advance while this spins (testing/synctest's) must not livelock it; in real
	// time the wait ends long before 10000 rounds.
	for spins := 0; time.Now().Before(t); spins++ {
		if spins >= 10000 {
			time.Sleep(time.Until(t))
			return
		}
		runtime.Gosched()
	}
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
	f := &flightAnswer{conn: conn, answer: b}
	return r.WithContext(context.WithValue(r.Context(), flightAnswerKey{}, f)), f
}

// secondSize is the answer's second datagram: the front page answer's size or the path's maximum, as the decoy's own
// answer is one or the other about equally often (in-process captures against Chromium, n=38: 1097 B or 1200 B;
// full-size padding takes it when its headers push it to fullPadFloor). 0 (unknown front page) leaves it to the
// wire policy.
func (b *browserAnswer) secondSize() int {
	if b.frontPage == 0 {
		return 0
	}
	if b.frontPage >= fullPadFloor || rand.IntN(2) == 0 {
		return fullPadAnswer
	}
	return b.frontPage
}

// decoyAnswerGaps are the deciles, in microseconds, of the time between the decoy's 2 answer datagrams to Chromium's
// GET (in-process captures, n=57; the top decile cut at 2 ms).
var decoyAnswerGaps = [...]int{3, 66, 180, 246, 298, 345, 413, 469, 589, 1569, 2000}

// drawGap draws the gap between the answer's 2 datagrams from decoyAnswerGaps.
func (b *browserAnswer) drawGap() time.Duration {
	i := rand.IntN(len(decoyAnswerGaps) - 1)
	lo, hi := decoyAnswerGaps[i], decoyAnswerGaps[i+1]
	return time.Duration(lo+rand.IntN(hi-lo+1)) * time.Microsecond
}
