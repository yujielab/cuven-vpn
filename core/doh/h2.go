package doh

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/http2/hpack"
)

// The HTTP/2 layer of the DNS-over-HTTPS client (RFC 8484 over RFC 9113), written for this one use: POST requests
// with a DNS message body and a DNS message answer, many in flight on one connection. It is dial-free: a Session runs
// over any established, authenticated byte stream, so ROADMAP16 decision 27's bulletin can share the framing while
// the resolver's dialing stays inside the tunnel (client.go). HPACK is the Go team's x/net/http2/hpack (decision 25),
// until DESIGN14 X3's h2lite replaces the framer.
//
// What it does not do, on purpose: server push (disabled in SETTINGS), priorities, trailers it would act on, request
// bodies above one frame, responses above MaxMessage. A peer that breaks the protocol ends the session; every stream
// in flight fails and the client dials again.

const (
	frameData         = 0x0
	frameHeaders      = 0x1
	framePriority     = 0x2
	frameRSTStream    = 0x3
	frameSettings     = 0x4
	framePushPromise  = 0x5
	framePing         = 0x6
	frameGoAway       = 0x7
	frameWindowUpdate = 0x8
	frameContinuation = 0x9

	flagEndStream  = 0x1
	flagAck        = 0x1
	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20

	settingHeaderTableSize      = 0x1
	settingEnablePush           = 0x2
	settingMaxConcurrentStreams = 0x3
	settingInitialWindowSize    = 0x4
	settingMaxFrameSize         = 0x5
	settingMaxHeaderListSize    = 0x6

	frameHeaderLen   = 9
	defaultFrameSize = 16384
	defaultWindow    = 65535
	maxWindow        = 1<<31 - 1

	// MaxMessage bounds a DNS message in either direction (RFC 1035 over TCP; RFC 8484 §6).
	MaxMessage = 65535
	// maxHeaderBlock bounds a response's header block, CONTINUATION frames included.
	maxHeaderBlock = 16 << 10
	// maxStreams bounds the streams in flight on one session (the resolver's 64 queries).
	maxStreams = 64
	// maxInFlightBytes is a session's own answer-byte budget when it shares none (Budget): an answer that would pass it
	// fails (the resolver answers SERVFAIL or, in strict modes, nothing) instead of growing the extension's memory.
	maxInFlightBytes = 1 << 20
	// connWindow is the connection receive window advertised beyond the default: room for every stream's answer.
	connWindow = 1 << 20
)

const clientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

var (
	// ErrSessionClosed: the session ended (closed, GOAWAY, a protocol error or a broken connection) before the
	// exchange finished. The exchange was not answered and may be retried on a new session.
	ErrSessionClosed = errors.New("doh: HTTP/2 session closed")
	errProtocol      = errors.New("doh: HTTP/2 protocol error")
	errTooLarge      = errors.New("doh: message too large")
	// errStreamDone: the stream finished while its request was being sent.
	errStreamDone = errors.New("doh: stream finished")
)

// StatusError is a response whose status or content type is not a DNS answer.
type StatusError struct {
	Status int
}

func (e *StatusError) Error() string { return "doh: HTTP status " + strconv.Itoa(e.Status) }

// stream is one exchange in flight.
type stream struct {
	id   uint32
	out  []byte // the answer so far: the caller's buffer, or a larger one
	head []byte // header block being assembled
	// status and typeOK are set by the response headers.
	status  int
	typeOK  bool
	headers bool
	// endOnHeaders: END_STREAM came on a HEADERS frame whose block continues.
	endOnHeaders bool
	// sendWindow is the stream's flow-control credit for the request body.
	sendWindow int64
	// body is the request body, sent by the writer.
	body []byte
	// done receives the result once, never under the session's lock.
	done     func(out []byte, err error)
	err      error
	finished bool
	released bool // its slot of the concurrency limit was returned
	timer    *time.Timer
	// sending: the writer is reading body; a stream finished meanwhile is delivered (deferred) once it stops, so
	// done never runs while the session still reads the caller's bytes.
	sending, deferred bool
	// headersSent: the peer has seen the stream; only then may it be reset.
	headersSent bool
}

// Session is one HTTP/2 connection carrying DNS exchanges. Its methods are safe for concurrent use.
type Session struct {
	conn      io.ReadWriteCloser
	authority string
	path      string

	writeMu sync.Mutex
	encoder *hpack.Encoder
	encBuf  bytes.Buffer
	wbuf    []byte

	mu          sync.Mutex
	cond        *sync.Cond // signals send-window credit, stream slots and closure
	streams     map[uint32]*stream
	active      int // streams holding a slot of the concurrency limit, sent or not
	inBytes     int // answer bytes held by this session's streams not yet finished
	budget      *Budget
	shared      bool // budget is shared with other sessions (then one session holds at most half of it)
	nextID      uint32
	peerMax     uint32 // SETTINGS_MAX_CONCURRENT_STREAMS
	peerWindow  int64  // SETTINGS_INITIAL_WINDOW_SIZE
	peerFrame   uint32 // SETTINGS_MAX_FRAME_SIZE
	connSend    int64  // connection send window
	recvUnacked uint32 // connection bytes received and not yet returned by WINDOW_UPDATE
	goAway      bool
	closed      bool
	err         error
	lastUse     time.Time
	// ready are finished streams whose done has not run.
	// pending are opened streams the writer has not taken yet, in order; wake tells the writer there are some.
	pending []*stream
	ready   []*stream
	wake    chan struct{}
	stop    chan struct{}

	decoder *hpack.Decoder
	cur     *stream // stream whose header block is being assembled
	// decodingStream is the stream whose block the decoder is decoding; only the read loop uses it.
	decodingStream *stream
	readerr        chan struct{}
}

// Budget bounds the answer bytes in flight across every session that shares it: one per resolver, shared by its DoH
// clients (the profile's, the spread presets', a discovered one), so their sum stays inside the resolver's memory line.
type Budget struct {
	mu          sync.Mutex
	used, limit int
	// parent, when set, is the budget this one draws from as well (Child).
	parent *Budget
}

// NewBudget returns a budget of limit bytes.
func NewBudget(limit int) *Budget { return &Budget{limit: limit} }

// Child returns a budget of at most limit bytes that draws from b too: the sessions sharing the child together never
// hold more than limit of b, so b's other sessions always keep the rest (分散解析's presets share a child of half, so
// the profile's provider keeps the other half however many presets stall).
func (b *Budget) Child(limit int) *Budget { return &Budget{limit: min(limit, b.limit), parent: b} }

func (b *Budget) take(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.limit {
		return false
	}
	if b.parent != nil && !b.parent.take(n) {
		return false
	}
	b.used += n
	return true
}

func (b *Budget) release(n int) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
	if b.parent != nil {
		b.parent.release(n)
	}
}

// Parent returns the budget a Child draws from, or nil.
func (b *Budget) Parent() *Budget { return b.parent }

// Limit returns the budget's limit in bytes.
func (b *Budget) Limit() int { return b.limit }

// Used returns the bytes taken now.
func (b *Budget) Used() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// NewSession starts HTTP/2 on conn, an established and authenticated byte stream (TLS with ALPN "h2"), for requests
// to authority and path. The session owns conn and closes it.
func NewSession(conn io.ReadWriteCloser, authority, path string) (*Session, error) {
	return newSession(conn, authority, path, nil)
}

// newSession is NewSession with a shared budget (nil: the session's own, maxInFlightBytes).
func newSession(conn io.ReadWriteCloser, authority, path string, budget *Budget) (*Session, error) {
	shared := budget != nil
	if !shared {
		budget = NewBudget(maxInFlightBytes)
	}
	if authority == "" || path == "" || path[0] != '/' {
		return nil, errors.New("doh: bad authority or path")
	}
	s := &Session{
		conn: conn, authority: authority, path: path, budget: budget, shared: shared,
		streams: make(map[uint32]*stream), nextID: 1,
		peerMax: 100, peerWindow: defaultWindow, peerFrame: defaultFrameSize, connSend: defaultWindow,
		wbuf: make([]byte, 0, frameHeaderLen+defaultFrameSize), readerr: make(chan struct{}),
		lastUse: time.Now(), wake: make(chan struct{}, 1),
		stop: make(chan struct{}),
	}
	s.cond = sync.NewCond(&s.mu)
	s.encoder = hpack.NewEncoder(&s.encBuf)
	s.decoder = hpack.NewDecoder(4096, s.onField)
	s.decoder.SetMaxStringLength(maxHeaderBlock)
	// Preface, our SETTINGS and the extra connection window, in one write.
	b := append([]byte(nil), clientPreface...)
	b = appendFrameHeader(b, 24, frameSettings, 0, 0)
	b = appendSetting(b, settingEnablePush, 0)
	// One byte more than the largest answer, so an oversized answer shows itself instead of stalling the stream.
	b = appendSetting(b, settingInitialWindowSize, MaxMessage+1)
	b = appendSetting(b, settingMaxConcurrentStreams, 0)
	b = appendSetting(b, settingMaxHeaderListSize, maxHeaderBlock)
	b = appendFrameHeader(b, 4, frameWindowUpdate, 0, 0)
	b = binary.BigEndian.AppendUint32(b, connWindow)
	if _, err := conn.Write(b); err != nil {
		_ = conn.Close()
		return nil, err
	}
	go s.readLoop()
	go s.writeLoop()
	return s, nil
}

func appendFrameHeader(b []byte, length int, typ, flags byte, id uint32) []byte {
	b = append(b, byte(length>>16), byte(length>>8), byte(length), typ, flags)
	return binary.BigEndian.AppendUint32(b, id&maxWindow)
}

func appendSetting(b []byte, id uint16, value uint32) []byte {
	b = binary.BigEndian.AppendUint16(b, id)
	return binary.BigEndian.AppendUint32(b, value)
}

// Ping sends an HTTP/2 PING, keeping the connection and the paths under it warm; it counts as a use. A dead
// connection fails the next exchange, which retries once on a fresh one.
func (s *Session) Ping() error {
	s.mu.Lock()
	s.lastUse = time.Now()
	s.mu.Unlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	b := appendFrameHeader(make([]byte, 0, 17), 8, framePing, 0, 0)
	return s.write(append(b, 'c', 'u', 'v', 'e', 'n', 'k', 'w', 0))
}

// LastUse returns when an exchange last started or ended on the session.
func (s *Session) LastUse() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUse
}

// Usable reports whether the session can take a new exchange: not closed and no GOAWAY received.
func (s *Session) Usable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && !s.goAway
}

// Exchange sends query as one POST and returns the answer, appended to buf[:0]: in buf when it fits, else in a
// larger buffer (at most MaxMessage). It fails with ErrSessionClosed when the session ended first, *StatusError for a
// non-DNS response, and ctx's error on timeout (the stream is then reset).
func (s *Session) Exchange(ctx context.Context, query, buf []byte) ([]byte, error) {
	if len(query) == 0 || len(query) > MaxMessage {
		return nil, errTooLarge
	}
	type result struct {
		out []byte
		err error
	}
	results := make(chan result, 1)
	st, err := s.open(ctx, query, buf[:0], func(out []byte, err error) { results <- result{out, err} })
	if err != nil {
		return nil, err
	}
	select {
	case r := <-results:
		return r.out, r.err
	case <-ctx.Done():
		s.abandon(st, ctx.Err())
		r := <-results
		return r.out, r.err
	}
}

// errBusy: Start found no free stream at once; the caller waits in Exchange instead.
var errBusy = errors.New("doh: no free stream")

// Start sends query as one POST without waiting: done receives the answer (appended to buf[:0]) or the error exactly
// once, later, from the session's own goroutines or a timer, never under a lock; done must not block. The exchange
// fails with context.DeadlineExceeded after timeout. Start itself never blocks: with no free stream, or a session
// that cannot take more, it returns an error and done is never called.
func (s *Session) Start(query, buf []byte, timeout time.Duration, done func(out []byte, err error)) error {
	if len(query) == 0 || len(query) > MaxMessage {
		return errTooLarge
	}
	s.mu.Lock()
	switch {
	case s.closed || s.goAway:
		s.mu.Unlock()
		return ErrSessionClosed
	case uint32(s.active) >= min(s.peerMax, maxStreams):
		s.mu.Unlock()
		return errBusy
	}
	st := s.enqueueLocked(query, buf[:0], done)
	if st == nil {
		s.mu.Unlock()
		return errBusy
	}
	st.timer = time.AfterFunc(timeout, func() { s.abandon(st, context.DeadlineExceeded) })
	s.mu.Unlock()
	return nil
}

// open allocates a stream once the peer's concurrency limit allows it, and queues it for the writer.
func (s *Session) open(ctx context.Context, query, out []byte, done func([]byte, error)) (*stream, error) {
	stop := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		switch {
		case s.closed || s.goAway:
			return nil, ErrSessionClosed
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case uint32(s.active) < min(s.peerMax, maxStreams) && len(s.pending) < maxPending:
			return s.enqueueLocked(query, out, done), nil
		}
		s.cond.Wait()
	}
}

// maxPending bounds the writer's queue. Streams that timed out while queued give their slot back but stay queued
// until the writer skips them; with the writer stalled on a dead connection, this bound makes new exchanges busy
// instead of growing the queue.
const maxPending = 2 * maxStreams

// enqueueLocked takes a slot and queues a new stream for the writer, or returns nil when the queue is full; the
// caller holds mu and checked the concurrency limit. It never blocks.
func (s *Session) enqueueLocked(query, out []byte, done func([]byte, error)) *stream {
	if len(s.pending) >= maxPending {
		return nil
	}
	s.active++
	s.lastUse = time.Now()
	st := &stream{out: out, body: query, done: done}
	s.pending = append(s.pending, st)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return st
}

// writeLoop sends the queued requests in order: stream ids must reach the peer in increasing order, so the id is
// taken here, by the one writer.
func (s *Session) writeLoop() {
	for {
		select {
		case <-s.stop:
			return
		case <-s.wake:
		}
		for {
			s.mu.Lock()
			if len(s.pending) == 0 {
				s.mu.Unlock()
				break
			}
			st := s.pending[0]
			s.pending[0] = nil
			s.pending = s.pending[1:]
			if s.closed || s.goAway || st.finished || s.nextID > maxWindow-2 {
				if !st.finished {
					s.complete(st, ErrSessionClosed)
				}
				s.mu.Unlock()
				s.deliver()
				continue
			}
			st.id, st.sendWindow = s.nextID, s.peerWindow
			s.nextID += 2
			s.streams[st.id] = st
			st.sending = true
			s.mu.Unlock()
			err := s.send(st)
			s.mu.Lock()
			st.sending = false
			if st.deferred {
				s.ready = append(s.ready, st)
			}
			s.mu.Unlock()
			if err != nil && !errors.Is(err, errStreamDone) {
				s.abandon(st, err)
			} else {
				s.deliver()
			}
		}
	}
}

// send writes the request: HEADERS, then the body in DATA frames as the flow-control windows allow.
func (s *Session) send(st *stream) error {
	s.writeMu.Lock()
	s.encBuf.Reset()
	for _, f := range [...]hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: s.authority},
		{Name: ":path", Value: s.path},
		{Name: "accept", Value: "application/dns-message"},
		{Name: "content-type", Value: "application/dns-message"},
		{Name: "content-length", Value: strconv.Itoa(len(st.body))},
	} {
		if err := s.encoder.WriteField(f); err != nil {
			s.writeMu.Unlock()
			return err
		}
	}
	block := s.encBuf.Bytes()
	// A stream that finished meanwhile (a timeout) is never opened on the wire, so it never needs a reset.
	s.mu.Lock()
	if st.finished {
		s.mu.Unlock()
		s.writeMu.Unlock()
		return errStreamDone
	}
	st.headersSent = true
	s.mu.Unlock()
	s.wbuf = appendFrameHeader(s.wbuf[:0], len(block), frameHeaders, flagEndHeaders, st.id)
	s.wbuf = append(s.wbuf, block...)
	err := s.write(s.wbuf)
	s.writeMu.Unlock()
	if err != nil {
		return err
	}
	body := st.body
	for len(body) > 0 {
		n, err := s.credit(st, len(body))
		if err != nil {
			return err
		}
		flags := byte(0)
		if n == len(body) {
			flags = flagEndStream
		}
		s.writeMu.Lock()
		s.wbuf = appendFrameHeader(s.wbuf[:0], n, frameData, flags, st.id)
		s.wbuf = append(s.wbuf, body[:n]...)
		err = s.write(s.wbuf)
		clear(s.wbuf)
		s.writeMu.Unlock()
		if err != nil {
			return err
		}
		body = body[n:]
	}
	return nil
}

// credit waits for send-window credit and takes up to want bytes of it, bounded by the peer's frame size. It gives
// up when the stream finished (a timeout) or the session closed.
func (s *Session) credit(st *stream, want int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		switch {
		case s.closed:
			return 0, ErrSessionClosed
		case st.finished:
			return 0, errStreamDone // answered, reset or timed out: the rest of the body is not needed
		}
		n := min(int64(want), st.sendWindow, s.connSend, int64(s.peerFrame))
		if n > 0 {
			st.sendWindow -= n
			s.connSend -= n
			return int(n), nil
		}
		s.cond.Wait()
	}
}

// write sends one frame; the caller holds writeMu. A failed write ends the session.
func (s *Session) write(b []byte) error {
	if _, err := s.conn.Write(b); err != nil {
		s.fail(ErrSessionClosed)
		return ErrSessionClosed
	}
	return nil
}

// abandon ends a stream with err (a timeout or a cancel) and resets it if the peer has seen it.
func (s *Session) abandon(st *stream, err error) {
	s.mu.Lock()
	live := st.headersSent && s.streams[st.id] == st
	finished := st.finished
	if !finished {
		s.complete(st, err)
	}
	closed := s.closed
	s.mu.Unlock()
	// The result first: a stalled write must not delay it.
	s.deliver()
	if !finished && live && !closed {
		s.writeMu.Lock()
		b := appendFrameHeader(s.wbuf[:0], 4, frameRSTStream, 0, st.id)
		s.wbuf = binary.BigEndian.AppendUint32(b, 0x8) // CANCEL
		_ = s.write(s.wbuf)
		s.writeMu.Unlock()
	}
}

// complete finishes st with err: it leaves the stream table, returns its slot and waits in ready for deliver. The
// caller holds mu.
func (s *Session) complete(st *stream, err error) {
	if st.finished {
		return
	}
	st.finished, st.err = true, err
	if st.timer != nil {
		st.timer.Stop()
	}
	if st.id != 0 && s.streams[st.id] == st {
		delete(s.streams, st.id)
	}
	if !st.released {
		st.released = true
		s.active--
		s.inBytes -= len(st.out)
		s.budget.release(len(st.out))
	}
	s.lastUse = time.Now()
	if st.sending {
		st.deferred = true
	} else {
		s.ready = append(s.ready, st)
	}
	s.cond.Broadcast()
}

// deliver runs done for the finished streams, outside the lock.
func (s *Session) deliver() {
	s.mu.Lock()
	ready := s.ready
	s.ready = nil
	s.mu.Unlock()
	for _, st := range ready {
		err := st.err
		if err == nil && (st.status != 200 || !st.typeOK) {
			err = &StatusError{Status: st.status}
		}
		if err != nil {
			clear(st.out)
			st.done(nil, err)
		} else {
			st.done(st.out, nil)
		}
		st.out = nil
	}
}

// Close ends the session; exchanges in flight fail with ErrSessionClosed.
func (s *Session) Close() error {
	s.fail(ErrSessionClosed)
	<-s.readerr
	return nil
}

// fail ends the session with err once: every stream, sent or queued, fails.
func (s *Session) fail(err error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed, s.err = true, err
	for _, st := range s.streams {
		s.complete(st, ErrSessionClosed)
	}
	for _, st := range s.pending {
		s.complete(st, ErrSessionClosed)
	}
	s.pending = nil
	close(s.stop)
	s.cond.Broadcast()
	s.mu.Unlock()
	_ = s.conn.Close()
	s.deliver()
}

// readLoop reads frames until the connection ends or the peer breaks the protocol.
func (s *Session) readLoop() {
	defer close(s.readerr)
	var head [frameHeaderLen]byte
	payload := make([]byte, defaultFrameSize)
	defer clear(payload)
	for {
		if _, err := io.ReadFull(s.conn, head[:]); err != nil {
			s.fail(ErrSessionClosed)
			return
		}
		length := int(head[0])<<16 | int(head[1])<<8 | int(head[2])
		typ, flags := head[3], head[4]
		id := binary.BigEndian.Uint32(head[5:]) & maxWindow
		if length > defaultFrameSize {
			s.protocolError(0x6) // FRAME_SIZE_ERROR
			return
		}
		p := payload[:length]
		if _, err := io.ReadFull(s.conn, p); err != nil {
			s.fail(ErrSessionClosed)
			return
		}
		err := s.handle(typ, flags, id, p)
		s.deliver()
		if err != nil {
			s.protocolError(0x1) // PROTOCOL_ERROR
			return
		}
		clear(p)
	}
}

// protocolError sends GOAWAY and ends the session.
func (s *Session) protocolError(code uint32) {
	s.writeMu.Lock()
	b := appendFrameHeader(make([]byte, 0, 17), 8, frameGoAway, 0, 0)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, code)
	_, _ = s.conn.Write(b)
	s.writeMu.Unlock()
	s.fail(ErrSessionClosed)
}

// handle processes one frame. An error is a connection error.
func (s *Session) handle(typ, flags byte, id uint32, p []byte) error {
	s.mu.Lock()
	inHeaders := s.cur != nil
	s.mu.Unlock()
	if inHeaders && typ != frameContinuation {
		return errProtocol
	}
	switch typ {
	case frameData:
		return s.onData(flags, id, p)
	case frameHeaders:
		return s.onHeaders(flags, id, p)
	case frameContinuation:
		return s.onContinuation(flags, id, p)
	case frameRSTStream:
		if id == 0 || len(p) != 4 {
			return errProtocol
		}
		s.mu.Lock()
		if st := s.streams[id]; st != nil {
			s.complete(st, fmt.Errorf("doh: stream reset (%d)", binary.BigEndian.Uint32(p)))
		}
		s.mu.Unlock()
		return nil
	case frameSettings:
		return s.onSettings(flags, id, p)
	case framePing:
		if id != 0 || len(p) != 8 {
			return errProtocol
		}
		if flags&flagAck != 0 {
			return nil
		}
		s.writeMu.Lock()
		b := appendFrameHeader(make([]byte, 0, 17), 8, framePing, flagAck, 0)
		err := s.write(append(b, p...))
		s.writeMu.Unlock()
		return err
	case frameGoAway:
		if id != 0 || len(p) < 8 {
			return errProtocol
		}
		last := binary.BigEndian.Uint32(p) & maxWindow
		s.mu.Lock()
		s.goAway = true
		for sid, st := range s.streams {
			if sid > last {
				s.complete(st, ErrSessionClosed)
				delete(s.streams, sid)
			}
		}
		s.cond.Broadcast()
		s.mu.Unlock()
		return nil
	case frameWindowUpdate:
		if len(p) != 4 {
			return errProtocol
		}
		inc := int64(binary.BigEndian.Uint32(p) & maxWindow)
		s.mu.Lock()
		defer s.mu.Unlock()
		if id == 0 {
			if inc == 0 || s.connSend+inc > maxWindow {
				return errProtocol
			}
			s.connSend += inc
		} else if st := s.streams[id]; st != nil {
			if inc == 0 || st.sendWindow+inc > maxWindow {
				s.complete(st, errProtocol)
				return nil
			}
			st.sendWindow += inc
		}
		s.cond.Broadcast()
		return nil
	case framePushPromise:
		// Push is disabled in our SETTINGS.
		return errProtocol
	case framePriority:
		if id == 0 || len(p) != 5 {
			return errProtocol
		}
		return nil
	default:
		// Unknown frame types are ignored (RFC 9113 §4.1).
		return nil
	}
}

func (s *Session) onSettings(flags byte, id uint32, p []byte) error {
	if id != 0 {
		return errProtocol
	}
	if flags&flagAck != 0 {
		if len(p) != 0 {
			return errProtocol
		}
		return nil
	}
	if len(p)%6 != 0 {
		return errProtocol
	}
	tableSize := int64(-1)
	s.mu.Lock()
	for ; len(p) > 0; p = p[6:] {
		value := binary.BigEndian.Uint32(p[2:6])
		switch binary.BigEndian.Uint16(p) {
		case settingHeaderTableSize:
			tableSize = int64(value)
		case settingMaxConcurrentStreams:
			s.peerMax = value
		case settingInitialWindowSize:
			if value > maxWindow {
				s.mu.Unlock()
				return errProtocol
			}
			delta := int64(value) - s.peerWindow
			s.peerWindow = int64(value)
			for _, st := range s.streams {
				st.sendWindow += delta
			}
		case settingMaxFrameSize:
			if value < defaultFrameSize || value > 1<<24-1 {
				s.mu.Unlock()
				return errProtocol
			}
			// We never send frames larger than our own buffer.
			s.peerFrame = min(value, defaultFrameSize)
		case settingEnablePush:
			if value > 1 {
				s.mu.Unlock()
				return errProtocol
			}
		}
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	s.writeMu.Lock()
	if tableSize >= 0 {
		// The decoder's dynamic table the peer allows (RFC 7541 §4.2): our encoder announces the new size at the
		// start of its next header block. A server allowing 0 would otherwise reject every request.
		s.encoder.SetMaxDynamicTableSizeLimit(uint32(min(tableSize, 4096)))
	}
	err := s.write(appendFrameHeader(make([]byte, 0, frameHeaderLen), 0, frameSettings, flagAck, 0))
	s.writeMu.Unlock()
	return err
}

// unpad strips the padding of a DATA or HEADERS frame.
func unpad(flags byte, p []byte) ([]byte, error) {
	if flags&flagPadded == 0 {
		return p, nil
	}
	if len(p) < 1 || int(p[0]) > len(p)-1 {
		return nil, errProtocol
	}
	return p[1 : len(p)-int(p[0])], nil
}

func (s *Session) onData(flags byte, id uint32, p []byte) error {
	if id == 0 {
		return errProtocol
	}
	// Flow control counts the whole frame, padding included.
	if err := s.returnCredit(uint32(len(p))); err != nil {
		return err
	}
	body, err := unpad(flags, p)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if st == nil || st.finished {
		return nil // a stream we reset or abandoned
	}
	if !st.headers {
		return errProtocol
	}
	// A session may hold at most half a shared budget, so a stalled session (one draining after a path change, or
	// another provider's) cannot take all of it. Its own budget it may fill.
	if len(st.out)+len(body) > MaxMessage || (s.shared && s.inBytes+len(body) > s.budget.limit/2) || !s.budget.take(len(body)) {
		s.complete(st, errTooLarge)
		return nil
	}
	s.inBytes += len(body)
	if len(st.out)+len(body) > cap(st.out) {
		grown := make([]byte, len(st.out), min(MaxMessage, max(2*cap(st.out), len(st.out)+len(body))))
		copy(grown, st.out)
		clear(st.out)
		st.out = grown
	}
	st.out = append(st.out, body...)
	if flags&flagEndStream != 0 {
		s.complete(st, nil)
	}
	return nil
}

// returnCredit counts received DATA bytes and returns them to the peer's connection window in large steps. Stream
// windows need no update: a stream's answer is at most MaxMessage, within the default stream window.
func (s *Session) returnCredit(n uint32) error {
	s.mu.Lock()
	s.recvUnacked += n
	send := s.recvUnacked
	if send < connWindow/2 {
		s.mu.Unlock()
		return nil
	}
	s.recvUnacked = 0
	s.mu.Unlock()
	s.writeMu.Lock()
	b := appendFrameHeader(make([]byte, 0, 13), 4, frameWindowUpdate, 0, 0)
	err := s.write(binary.BigEndian.AppendUint32(b, send))
	s.writeMu.Unlock()
	return err
}

func (s *Session) onHeaders(flags byte, id uint32, p []byte) error {
	if id == 0 || id%2 == 0 {
		return errProtocol
	}
	block, err := unpad(flags, p)
	if err != nil {
		return err
	}
	if flags&flagPriority != 0 {
		if len(block) < 5 {
			return errProtocol
		}
		block = block[5:]
	}
	s.mu.Lock()
	st := s.streams[id]
	if st == nil || st.finished {
		// A late response to a stream we gave up: its block must still be decoded for the HPACK state.
		st = &stream{id: id, finished: true}
	}
	st.head = append(st.head[:0], block...)
	s.cur = st
	s.mu.Unlock()
	if flags&flagEndHeaders != 0 {
		return s.endHeaders(st, flags&flagEndStream != 0)
	}
	s.mu.Lock()
	st.endOnHeaders = flags&flagEndStream != 0
	s.mu.Unlock()
	return nil
}

func (s *Session) onContinuation(flags byte, id uint32, p []byte) error {
	s.mu.Lock()
	st := s.cur
	if st == nil || st.id != id {
		s.mu.Unlock()
		return errProtocol
	}
	if len(st.head)+len(p) > maxHeaderBlock {
		s.mu.Unlock()
		return errProtocol
	}
	st.head = append(st.head, p...)
	endStream := st.endOnHeaders
	s.mu.Unlock()
	if flags&flagEndHeaders != 0 {
		return s.endHeaders(st, endStream)
	}
	return nil
}

// endHeaders decodes a complete header block for st.
func (s *Session) endHeaders(st *stream, endStream bool) error {
	s.mu.Lock()
	s.cur = nil
	block := st.head
	st.head = nil
	s.mu.Unlock()
	if len(block) > maxHeaderBlock {
		return errProtocol
	}
	s.decodingStream = st
	_, err := s.decoder.Write(block)
	if err == nil {
		err = s.decoder.Close()
	}
	s.decodingStream = nil
	clear(block)
	if err != nil {
		return errProtocol
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.finished {
		return nil
	}
	switch {
	case !st.headers && st.status >= 100 && st.status < 200:
		// An informational response; the final one follows.
		st.status = 0
		return nil
	case !st.headers:
		st.headers = true
		if endStream || st.status != 200 || !st.typeOK {
			s.complete(st, nil)
		}
	default:
		// Trailers: the body is complete.
		s.complete(st, nil)
	}
	return nil
}

// onField receives the decoded fields of the header block endHeaders decodes, on the read loop.
func (s *Session) onField(f hpack.HeaderField) {
	st := s.decodingStream
	if st == nil || st.headers {
		return
	}
	switch f.Name {
	case ":status":
		if n, err := strconv.Atoi(f.Value); err == nil && n >= 100 && n <= 999 {
			st.status = n
		}
	case "content-type":
		st.typeOK = f.Value == "application/dns-message"
	}
}
