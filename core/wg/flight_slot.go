package wg

import (
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go/http3"
)

// The opening's shape with the speculative first flight (stealth cell; built in, on by default: builtin.go
// "spec-shape", lab kill-switch CUVEN_LAB_OFF=spec-shape). It acts only with the browser flight and a speculative
// stream; without either nothing changes.
//
// With the browser flight the client's flight after the handshake is Chromium's two datagrams: the 1250 B one with
// its Finished and the carrier request, then a GET-sized one a Chromium-like gap later (browser_opening.go; a padded
// PING stands in for the GET). A speculative TCP-TERM stream added three more small things right behind them, each
// in a datagram of its own: its window raise (MAX_STREAM_DATA and MAX_DATA), its CONNECT HEADERS, and the device's
// first bytes. That is what told the two apart from the eighth record on (opening AUC 0.958 with the speculative
// stream against 0.860 without, in process, n=30: docs/research/solomon-connect.md).
//
// The slot is the flight's second datagram. A speculative stream opened before it has left does not send by itself:
// its HEADERS are queued without waking the sender (quic-go patch 60, on patch 43's deferred write) and its window
// raise is not issued yet. Then, whichever comes first:
//
//   - the device's first bytes on any such stream: every waiting stream's raise is queued, then its HEADERS, and the
//     write that follows carries them all in its own datagram, which takes the slot (no PING is sent);
//   - the GET gap ends: the same is queued and the GET-sized PING carries it (the padding to a GET's size is the
//     PING's own; a datagram that is already larger keeps its size).
//
// So a staged connection's request takes the GET's place instead of following it, and the raise and the HEADERS never
// travel alone. No round trip and no wait is added: a stream waits at most the GET gap (2 ms at most), and only for
// its HEADERS, never for the device's bytes. A stream opened after the slot has left is opened as before.
//
// Not measured against the classifier (that is the lab's final-tell.sh); the datagram counts are tested
// (TestSpecShapeFlightCounts).

// specShape is the switch.
var specShape atomic.Bool

// SetSpecShape turns the speculative first flight's opening shape on or off for carriers dialled afterwards.
func SetSpecShape(on bool) { specShape.Store(on) }

// slotConn is what the slot needs of the connection (quic.Conn).
type slotConn interface{ PadPing(int) }

// slotStream is a speculative stream waiting for the slot.
type slotStream struct {
	stream *http3.RequestStream
	raise  bool // its early window raise is still to be issued
}

// flightSlot is one connection's second flight datagram.
type flightSlot struct {
	conn slotConn

	mu      sync.Mutex
	taken   bool
	waiting []slotStream
}

func newFlightSlot(conn slotConn) *flightSlot { return &flightSlot{conn: conn} }

// open sends a speculative stream's request through send with its HEADERS deferred, and keeps the stream waiting
// for the slot. It reports false, without calling send, when the slot has left already: the caller then opens the
// stream as usual. raise: the stream wants the early window raise, which the slot issues.
func (s *flightSlot) open(stream *http3.RequestStream, raise bool, send func() error) (deferred bool, err error) {
	if s == nil {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken {
		return false, nil
	}
	stream.SetDeferRequestHeader(true)
	if err := send(); err != nil {
		return true, err
	}
	s.waiting = append(s.waiting, slotStream{stream, raise})
	return true, nil
}

// queueLocked queues every waiting stream's raise and then its HEADERS for the next packet, waking nothing.
func (s *flightSlot) queueLocked() {
	for _, w := range s.waiting {
		if w.raise {
			w.stream.RaiseReceiveWindowQueued(quicStreamWindow, quicConnectionWindow)
		}
		w.stream.QueueDeferred()
	}
	s.waiting = nil
}

// take is called before a waiting stream's first write: that write's datagram takes the slot.
func (s *flightSlot) take() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken {
		return
	}
	s.taken = true
	s.queueLocked()
}

// PadPing is the GET gap's end (sendBrowserGET): unless a stream's data took the slot, the GET-sized PING leaves
// now, with whatever was waiting.
func (s *flightSlot) PadPing(size int) {
	s.mu.Lock()
	if s.taken {
		s.mu.Unlock()
		return
	}
	s.taken = true
	s.queueLocked()
	s.mu.Unlock()
	s.conn.PadPing(size)
}
