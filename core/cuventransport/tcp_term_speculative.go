package cuventransport

import (
	"crypto/hmac"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Speculative TCP-TERM streams (r18 cold connect; NEG spc, offered with the relay's -tcp-termination-speculative,
// off by default). A client that expects the relay to grant trm sends its first CONNECT streams in the same flight
// as its CONNECT-UDP request, one round trip before that request's 200. Such a stream can reach its handler before
// the CONNECT-UDP handler has stored the session (the two handlers race, and packets reorder): without spc that
// stream is the decoy's. With spc the stream names the relay key it belongs to (SpeculativeHeader, the CONNECT-UDP
// path of that key) and carries the same exporter-bound bearer the CONNECT-UDP request does; the relay checks both
// exactly as serveConnectUDP does, and only then waits for the session.
//
// What someone without a relay key sees is unchanged: an unknown path, or a bearer that does not verify, goes to the
// decoy at once, after the same table lookup and one HMAC that a CONNECT-UDP request with a wrong bearer costs
// today. The wait and the 503 exist only behind a verified bearer, which is bound to this TLS connection.

// SpeculativeHeader is the request header of a speculative CONNECT stream: the CONNECT-UDP path of the relay key
// (ConnectUDPPathForKey). Only streams sent before the session's 200 carry it.
const SpeculativeHeader = "Cuven-Carrier"

// tcpTermSpeculativeWait bounds a verified speculative stream's wait for its session: the CONNECT-UDP request left
// in the same flight, so the wait is that handler's work or one retransmission.
const tcpTermSpeculativeWait = 2 * time.Second

// trmGate is closed once a connection's CONNECT-UDP request has decided trm. The zero value is ready to use.
type trmGate struct {
	mu      sync.Mutex
	ch      chan struct{}
	decided bool
}

// wait returns a channel that is closed once decide has run.
func (g *trmGate) wait() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ch == nil {
		g.ch = make(chan struct{})
		if g.decided {
			close(g.ch)
		}
	}
	return g.ch
}

// decide opens the gate; later calls do nothing.
func (g *trmGate) decide() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.decided {
		return
	}
	g.decided = true
	if g.ch != nil {
		close(g.ch)
	}
}

// awaitSpeculative handles a CONNECT stream on a connection that has no trm session (yet). It returns the session
// once the connection's CONNECT-UDP request stored one; refused when it answered the stream itself (503: a verified
// stream whose session has no trm, or did not come in time); neither for anything that is not a verified
// speculative stream, which the caller leaves to the decoy.
func (h *https3Relay) awaitSpeculative(w http.ResponseWriter, r *http.Request, slot *https3Slot) (trm *tcpTermSession, refused bool) {
	if !h.hub.speculative || r.TLS == nil {
		return nil, false
	}
	path := r.Header.Get(SpeculativeHeader)
	if path == "" {
		return nil, false
	}
	entry := h.hub.ring.lookupH3(path)
	if entry == nil {
		return nil, false
	}
	key, ok := entry.copyKey()
	if !ok {
		return nil, false
	}
	authorization, err := HTTPS3Authorization(key, *r.TLS)
	clear(key)
	if err != nil || !hmac.Equal([]byte(authorization), []byte(r.Header.Get("Authorization"))) {
		return nil, false
	}
	if hook := speculativeTestHook.Load(); hook != nil {
		(*hook)()
	}
	timer := time.NewTimer(tcpTermSpeculativeWait)
	defer timer.Stop()
	select {
	case <-slot.trmGate.wait():
	case <-timer.C:
	case <-r.Context().Done():
	}
	if trm = slot.trm.Load(); trm != nil {
		speculativeServed.Add(1)
		return trm, false
	}
	h.hub.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTCPRefused })
	refuseConnect(w, http.StatusServiceUnavailable)
	return nil, true
}

// speculativeServed counts the speculative streams that waited for, and got, their session (in memory; tests and the
// lab read it through SpeculativeServed). A speculative stream that found its session already stored is an ordinary
// TCP-TERM stream and is not counted.
var speculativeServed atomic.Uint64

// SpeculativeServed returns how many CONNECT streams this process served after waiting for their session.
func SpeculativeServed() uint64 { return speculativeServed.Load() }

// speculativeTestHook, set only by tests, runs when a speculative stream's bearer has verified, before it waits.
// Atomic: a handler of one test may still run while the test's cleanup clears it.
var speculativeTestHook atomic.Pointer[func()]
