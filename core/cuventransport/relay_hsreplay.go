package cuventransport

import (
	"bytes"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// Handshake response replay (the relay's -handshake-replay, built in and on by default; Solomon connect session, the 5.4 s cold
// connect at 3 % loss). A WireGuard handshake response travels to the client as one QUIC DATAGRAM, which a lossy path
// may drop. The client's initiation guard (wg/initiation_guard.go) then resends the same initiation bytes after
// max(250 ms, 3·SRTT), but the WireGuard server drops a byte-identical initiation as a replay (its TAI64N timestamp
// is not newer) and answers nothing, so the client waited for WireGuard's own 5 s REKEY_TIMEOUT: one cold connect in
// about 30 took 5.4 s at 3 % loss (latency track, n=30).
//
// The relay sees both messages. While the switch is on, a session keeps the latest initiation it forwarded and the
// response that answers it (the response's receiver index is the initiation's sender index). When the same
// initiation arrives again within HandshakeReplayWindow of that response, the relay sends the kept response again on
// the session instead of forwarding the copy (the server would drop it, and two identical initiations reaching
// wireguard-go together can both be accepted). The client's WireGuard takes the response once: a second copy finds
// no handshake waiting and is dropped.
//
// It needs no client change and no NEG position, and holds one initiation and one response per session in memory.
// An observer sees what a WireGuard server shows to a resent initiation it accepts: one response-sized datagram
// after it.

// HandshakeReplay is the relay's -handshake-replay switch, read for each session as it starts.
var HandshakeReplay atomic.Bool

// HandshakeReplayWindow bounds how long after the response a resent initiation is answered from memory: the client's
// guard stops resending at 4.5 s, and WireGuard's own retransmission at 5 s carries a fresh initiation.
const HandshakeReplayWindow = 4500 * time.Millisecond

// HandshakeReplays counts the responses relays in this process sent again, for tests and the cost read-out.
var HandshakeReplays atomic.Uint64

const (
	wgInitiationSize = 148
	wgResponseSize   = 92
)

// Duplicate initiations (on by default, a bug fix; Solomon idle session, solomon-idle 8d3d6558). Two byte-identical
// initiations that reach wireguard-go within the same moment can both be accepted: its replay check (the TAI64N
// timestamp) is not atomic with the update, so both get a response, with two responder indices; the client keys to
// one, the server keeps the other, and the session's data is dropped until the next handshake. Any path that
// forwards a copy can do it: flow-start duplication, the coalesced handshake beside the bind's own send, a resend.
// So a session forwards an initiation byte-identical to the one it forwarded less than DuplicateInitiationWindow ago
// only once that one is answered (then -handshake-replay may answer it from memory, or the server drops it as a
// replay); an unanswered copy within the window is dropped (DuplicateInitiationsDropped). A later copy is forwarded:
// the first may never have reached the server.

// DuplicateInitiationWindow is how long after forwarding an initiation an unanswered byte-identical copy is dropped.
const DuplicateInitiationWindow = time.Second

// DuplicateInitiationsDropped counts the copies relays in this process dropped.
var DuplicateInitiationsDropped atomic.Uint64

// handshakeReplay is one session's handshake memory: the latest initiation it forwarded, when, and the response that
// answers it. It drops unanswered duplicates always and, with -handshake-replay, answers a resend from memory.
type handshakeReplay struct {
	now    func() time.Time
	replay bool // -handshake-replay, read at the session's start

	mu          sync.Mutex
	initiation  [wgInitiationSize]byte
	held        bool
	forwardedAt time.Time
	response    []byte
	answeredAt  time.Time
}

func newHandshakeReplay() *handshakeReplay {
	return &handshakeReplay{now: time.Now, replay: HandshakeReplay.Load()}
}

func isWGInitiation(msg []byte) bool {
	return len(msg) == wgInitiationSize && binary.LittleEndian.Uint32(msg) == wgMessageInitiation
}

func isWGResponse(msg []byte) bool {
	return len(msg) == wgResponseSize && binary.LittleEndian.Uint32(msg) == wgMessageResponse
}

// upstream sees a message from the client before it is forwarded. drop says the caller must not forward msg (an
// unanswered duplicate); a non-nil response says it sends that to the client instead of forwarding msg (a resend of
// the answered initiation, with -handshake-replay). Otherwise msg is forwarded.
func (r *handshakeReplay) upstream(msg []byte) (response []byte, drop bool) {
	if r == nil || !isWGInitiation(msg) {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.held && bytes.Equal(r.initiation[:], msg) {
		if r.response == nil {
			if now.Sub(r.forwardedAt) < DuplicateInitiationWindow {
				DuplicateInitiationsDropped.Add(1)
				return nil, true
			}
			r.forwardedAt = now // the first may never have reached the server
			return nil, false
		}
		if r.replay && now.Sub(r.answeredAt) < HandshakeReplayWindow {
			HandshakeReplays.Add(1)
			return append([]byte(nil), r.response...), false
		}
		return nil, false
	}
	copy(r.initiation[:], msg)
	r.held = true
	r.forwardedAt = now
	r.response = nil
	return nil, false
}

// downstream sees a message from the WireGuard server on its way to the client, and keeps the response that answers
// the held initiation.
func (r *handshakeReplay) downstream(msg []byte) {
	if r == nil || !isWGResponse(msg) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.held || !bytes.Equal(msg[8:12], r.initiation[4:8]) {
		return
	}
	r.response = append(r.response[:0], msg...)
	r.answeredAt = r.now()
}
