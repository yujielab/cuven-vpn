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
	done       chan error // buffered 1; receives once
	finished   bool
	released   bool // its slot of the concurrency limit was returned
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

	decoder *hpack.Decoder
	cur     *stream // stream whose header block is being assembled
	// decodingStream is the stream whose block the decoder is decoding; only the read loop uses it.
	decodingStream *stream
	readerr        chan struct{}
}

// NewSession starts HTTP/2 on conn, an established and authenticated byte stream (TLS with ALPN "h2"), for requests
// to authority and path. The session owns conn and closes it.
func NewSession(conn io.ReadWriteCloser, authority, path string) (*Session, error) {
	if authority == "" || path == "" || path[0] != '/' {
		return nil, errors.New("doh: bad authority or path")
	}
	s := &Session{
		conn: conn, authority: authority, path: path,
		streams: make(map[uint32]*stream), nextID: 1,
		peerMax: 100, peerWindow: defaultWindow, peerFrame: defaultFrameSize, connSend: defaultWindow,
		wbuf: make([]byte, 0, frameHeaderLen+defaultFrameSize), readerr: make(chan struct{}),
		lastUse: time.Now(),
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
	st, err := s.open(ctx, buf[:0])
	if err != nil {
		return nil, err
	}
	if err := s.send(ctx, st, query); err != nil {
		s.abandon(st, 0x8) // CANCEL
		return nil, err
	}
	select {
	case err := <-st.done:
		s.forget(st)
		if err != nil {
			return nil, err
		}
		if st.status != 200 || !st.typeOK {
			return nil, &StatusError{Status: st.status}
		}
		return st.out, nil
	case <-ctx.Done():
		s.abandon(st, 0x8)
		return nil, ctx.Err()
	}
}

// open allocates a stream once the peer's concurrency limit allows it.
func (s *Session) open(ctx context.Context, out []byte) (*stream, error) {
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
		case uint32(s.active) < min(s.peerMax, maxStreams):
			s.active++
			s.lastUse = time.Now()
			return &stream{out: out, done: make(chan error, 1)}, nil
		}
		s.cond.Wait()
	}
}

// send writes the request: HEADERS, then the body in DATA frames as the flow-control windows allow.
func (s *Session) send(ctx context.Context, st *stream, body []byte) error {
	s.writeMu.Lock()
	s.encBuf.Reset()
	for _, f := range [...]hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: s.authority},
		{Name: ":path", Value: s.path},
		{Name: "accept", Value: "application/dns-message"},
		{Name: "content-type", Value: "application/dns-message"},
		{Name: "content-length", Value: strconv.Itoa(len(body))},
	} {
		if err := s.encoder.WriteField(f); err != nil {
			s.writeMu.Unlock()
			return err
		}
	}
	block := s.encBuf.Bytes()
	if len(block) > defaultFrameSize {
		s.writeMu.Unlock()
		return errTooLarge
	}
	// Stream ids must reach the peer in increasing order, so the id is taken under the write lock that sends the
	// HEADERS frame.
	s.mu.Lock()
	if s.closed || s.goAway || s.nextID > maxWindow-2 {
		s.goAway = true
		s.mu.Unlock()
		s.writeMu.Unlock()
		return ErrSessionClosed
	}
	st.id, st.sendWindow = s.nextID, s.peerWindow
	s.nextID += 2
	s.streams[st.id] = st
	s.mu.Unlock()
	s.wbuf = appendFrameHeader(s.wbuf[:0], len(block), frameHeaders, flagEndHeaders, st.id)
	s.wbuf = append(s.wbuf, block...)
	err := s.write(s.wbuf)
	s.writeMu.Unlock()
	if err != nil {
		return err
	}
	for len(body) > 0 {
		n, err := s.credit(ctx, st, len(body))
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

// credit waits for send-window credit and takes up to want bytes of it, bounded by the peer's frame size.
func (s *Session) credit(ctx context.Context, st *stream, want int) (int, error) {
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
		case s.closed:
			return 0, ErrSessionClosed
		case st.finished:
			return 0, errProtocol
		case ctx.Err() != nil:
			return 0, ctx.Err()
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

// abandon resets a stream the caller no longer waits for.
func (s *Session) abandon(st *stream, code uint32) {
	s.mu.Lock()
	_, live := s.streams[st.id]
	if live {
		delete(s.streams, st.id)
	}
	st.finished = true
	s.release(st)
	s.cond.Broadcast()
	closed := s.closed
	s.mu.Unlock()
	if live && !closed {
		s.writeMu.Lock()
		b := appendFrameHeader(s.wbuf[:0], 4, frameRSTStream, 0, st.id)
		s.wbuf = binary.BigEndian.AppendUint32(b, code)
		_ = s.write(s.wbuf)
		s.writeMu.Unlock()
	}
}

// forget removes a finished stream.
func (s *Session) forget(st *stream) {
	s.mu.Lock()
	if s.streams[st.id] == st {
		delete(s.streams, st.id)
	}
	s.release(st)
	s.lastUse = time.Now()
	s.cond.Broadcast()
	s.mu.Unlock()
}

// release returns st's slot of the concurrency limit once; the caller holds mu.
func (s *Session) release(st *stream) {
	if !st.released {
		st.released = true
		s.active--
	}
}

// Close ends the session; exchanges in flight fail with ErrSessionClosed.
func (s *Session) Close() error {
	s.fail(ErrSessionClosed)
	<-s.readerr
	return nil
}

// fail ends the session with err once.
func (s *Session) fail(err error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed, s.err = true, err
	for id, st := range s.streams {
		st.finish(ErrSessionClosed)
		delete(s.streams, id)
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	_ = s.conn.Close()
}

func (st *stream) finish(err error) {
	if st.finished {
		return
	}
	st.finished = true
	st.done <- err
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
		if err := s.handle(typ, flags, id, p); err != nil {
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
			st.finish(fmt.Errorf("doh: stream reset (%d)", binary.BigEndian.Uint32(p)))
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
				st.finish(ErrSessionClosed)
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
				st.finish(errProtocol)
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
	s.mu.Lock()
	for ; len(p) > 0; p = p[6:] {
		value := binary.BigEndian.Uint32(p[2:6])
		switch binary.BigEndian.Uint16(p) {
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
	if len(st.out)+len(body) > MaxMessage {
		st.finish(errTooLarge)
		return nil
	}
	if len(st.out)+len(body) > cap(st.out) {
		grown := make([]byte, len(st.out), min(MaxMessage, max(2*cap(st.out), len(st.out)+len(body))))
		copy(grown, st.out)
		clear(st.out)
		st.out = grown
	}
	st.out = append(st.out, body...)
	if flags&flagEndStream != 0 {
		st.finish(nil)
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
			st.finish(nil)
		}
	default:
		// Trailers: the body is complete.
		st.finish(nil)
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
