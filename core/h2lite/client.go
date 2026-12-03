package h2lite

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ClientConfig is a client connection's policy: its first flight, its windows and its header encoding. A persona
// supplies it; DefaultClientConfig is Cuven's TCP carrier as it was with x/net.
type ClientConfig struct {
	// Settings is the first SETTINGS frame, in order. SettingInitialWindowSize in it is the stream window announced
	// to the server before any data flows; SettingHeaderTableSize and SettingMaxHeaderListSize bound our decoder.
	Settings []Setting
	// ConnWindowUpdate is the increment of the connection-level WINDOW_UPDATE sent in the first flight (0: none).
	ConnWindowUpdate uint32
	// StreamWindow and ConnWindow are the receive windows the connection grows to once a stream's first DATA
	// arrives ("announce, then raise"); zero keeps the announced ones.
	StreamWindow uint32
	ConnWindow   uint32
	// Huffman and Indexing are the HPACK encoder's policy.
	Huffman  Huffman
	Indexing Indexing
	// MaxHeaderListSize bounds a response's decoded header list (default 64 KiB).
	MaxHeaderListSize uint32
	// RefreshMin is the smallest WINDOW_UPDATE sent, unless an update at least doubles what the server may still send
	// (x/net's rule, so the carrier's upstream record pattern is unchanged; zero selects 4096).
	RefreshMin uint32
	// SplitFirstFlight writes the preface, SETTINGS and WINDOW_UPDATE in one write and the first HEADERS in the next
	// (two TLS records), as x/net does; otherwise all four go in one write.
	SplitFirstFlight bool
}

// DefaultClientConfig returns the opening chrometls.NewHTTP2ClientConn sent through x/net, so a carrier on h2lite is
// byte-for-byte the same length on the wire: SETTINGS ENABLE_PUSH 0, INITIAL_WINDOW_SIZE window, MAX_FRAME_SIZE 16384,
// MAX_HEADER_LIST_SIZE 262144; a connection WINDOW_UPDATE of window; the preface, SETTINGS and WINDOW_UPDATE in one
// write and the HEADERS in the next.
func DefaultClientConfig(window uint32) ClientConfig {
	return ClientConfig{
		Settings: []Setting{
			{SettingEnablePush, 0}, {SettingInitialWindowSize, window}, {SettingMaxFrameSize, DefaultMaxFrameSize},
			{SettingMaxHeaderListSize, 262144},
		},
		ConnWindowUpdate:  window,
		MaxHeaderListSize: 262144,
		SplitFirstFlight:  true,
	}
}

const (
	defaultWindow = 65535
	// maxContinuations bounds the CONTINUATION frames of one header block (a CONTINUATION flood).
	maxContinuations = 64
	// maxHeaderBlock bounds a header block before decoding.
	maxHeaderBlock           = 1 << 20
	defaultMaxHeaderListSize = 64 << 10
	// encoderTableLimit caps the dynamic table our encoder uses, whatever the server allows.
	encoderTableLimit = 4096
)

var (
	ErrClosed       = errors.New("h2lite: connection closed")
	ErrGoAway       = errors.New("h2lite: the server is going away")
	ErrStreamClosed = errors.New("h2lite: stream closed")
)

// ClientConn is one HTTP/2 client connection.
type ClientConn struct {
	conn net.Conn
	cfg  ClientConfig

	// wmu serializes writes, header encoding and stream id allocation, so header blocks reach the server in the order
	// they were encoded and stream ids increase.
	wmu     sync.Mutex
	wbuf    []byte
	encoder *Encoder
	started bool
	nextID  uint32

	mu       sync.Mutex
	cond     *sync.Cond
	streams  map[uint32]*Stream
	err      error // set once; the connection is dead
	goAway   bool
	lastID   uint32 // GOAWAY's last stream id
	sendConn int64  // connection send window
	peer     struct {
		initialWindow uint32
		maxFrame      uint32
		maxStreams    uint32
		maxHeaderList uint32
	}
	recvConn struct {
		window   uint32 // the connection window granted to the server
		left     int64  // what the server may still send
		consumed uint32 // read by the application since the last WINDOW_UPDATE
		raised   bool
	}
	opened uint32 // the highest stream id opened
	// reserved counts NewStream calls past the stream-limit check that have not registered their stream yet.
	reserved int
	// peerSettings is set once the server's first SETTINGS arrived; streams after the first wait for it, so they
	// respect its stream limit instead of being refused.
	peerSettings bool
	pings        map[[8]byte]chan struct{}
	// pending holds control frames queued while a writer held wmu (sendControl).
	pending []byte
	decoder *Decoder
	done    chan struct{}
}

// NewClientConn returns a client connection over conn (a TLS connection that negotiated h2). Nothing is written until
// the first NewStream, which sends the preface, SETTINGS, WINDOW_UPDATE and the request's HEADERS in one write.
func NewClientConn(conn net.Conn, cfg ClientConfig) *ClientConn {
	if cfg.MaxHeaderListSize == 0 {
		cfg.MaxHeaderListSize = defaultMaxHeaderListSize
	}
	tableSize := uint32(4096)
	for _, s := range cfg.Settings {
		if s.ID == SettingHeaderTableSize {
			tableSize = s.Value
		}
	}
	cc := &ClientConn{
		conn: conn, cfg: cfg, encoder: NewEncoder(4096), nextID: 1,
		streams: make(map[uint32]*Stream), sendConn: defaultWindow,
		pings: make(map[[8]byte]chan struct{}), done: make(chan struct{}),
		// Until the server acknowledges our SETTINGS it may use the default table size.
		decoder: NewDecoder(max(tableSize, 4096), cfg.MaxHeaderListSize),
	}
	cc.encoder.Huffman, cc.encoder.Indexing = cfg.Huffman, cfg.Indexing
	cc.cond = sync.NewCond(&cc.mu)
	cc.peer.initialWindow, cc.peer.maxFrame, cc.peer.maxStreams = defaultWindow, DefaultMaxFrameSize, 100
	cc.recvConn.window = defaultWindow + cfg.ConnWindowUpdate
	cc.recvConn.left = int64(cc.recvConn.window)
	return cc
}

// announcedStreamWindow is the stream window our first SETTINGS announces.
func (cc *ClientConn) announcedStreamWindow() uint32 {
	for _, s := range cc.cfg.Settings {
		if s.ID == SettingInitialWindowSize {
			return s.Value
		}
	}
	return defaultWindow
}

// fail ends the connection with err (once) and wakes everyone.
func (cc *ClientConn) fail(err error) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	cc.failLocked(err)
}

func (cc *ClientConn) failLocked(err error) {
	if cc.err != nil {
		return
	}
	cc.err = err
	for _, s := range cc.streams {
		s.endLocked(err)
	}
	cc.cond.Broadcast()
	close(cc.done)
	_ = cc.conn.Close()
}

// Done is closed when the connection has ended.
func (cc *ClientConn) Done() <-chan struct{} { return cc.done }

// Err returns why the connection ended, or nil.
func (cc *ClientConn) Err() error {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return cc.err
}

// Close sends GOAWAY and closes the connection.
func (cc *ClientConn) Close() error {
	// GOAWAY only when no write is in progress: a blocked writer must not keep Close (and the socket) waiting;
	// closing the connection breaks that write.
	if cc.wmu.TryLock() {
		if cc.started {
			_ = cc.writeLocked(AppendGoAway(cc.wbuf[:0], 0, ErrCodeNo, nil))
		}
		cc.wmu.Unlock()
	}
	cc.fail(ErrClosed)
	return nil
}

// writeLocked writes p in one Write; wmu is held.
func (cc *ClientConn) writeLocked(p []byte) error {
	for {
		cc.mu.Lock()
		if len(cc.pending) > 0 && cc.started {
			p = append(p, cc.pending...)
			cc.pending = cc.pending[:0]
		}
		cc.mu.Unlock()
		if len(p) == 0 {
			return nil
		}
		cc.wbuf = p[:0]
		if _, err := cc.conn.Write(p); err != nil {
			cc.fail(err)
			return err
		}
		// Control frames queued during this write go out now, not with some later write.
		p = cc.wbuf[:0]
	}
}

// Request is one request's head.
type Request struct {
	Method, Scheme, Authority, Path string
	// Header holds the regular fields, in order, names in lower case.
	Header []HeaderField
	// EndStream sends the request without a body.
	EndStream bool
	// Pad pads the HEADERS frame (0, or 1..MaxPad bytes; D14-P5c).
	Pad int
}

// Response is a response's head.
type Response struct {
	Status int
	Header []HeaderField
}

// HTTPHeader returns the response's header fields as an http.Header (pseudo-headers left out).
func (r *Response) HTTPHeader() http.Header {
	header := make(http.Header, len(r.Header))
	for _, f := range r.Header {
		if !strings.HasPrefix(f.Name, ":") {
			header.Add(f.Name, f.Value)
		}
	}
	return header
}

// Get returns the first value of name (lower case), or "".
func (r *Response) Get(name string) string {
	for _, f := range r.Header {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// Stream is one request stream.
type Stream struct {
	cc *ClientConn
	id uint32

	// Guarded by cc.mu.
	response   *Response
	headerDone chan struct{}
	buf        chunkBuffer // received, unread DATA
	recvEnded  bool        // END_STREAM received
	err        error       // reset or connection error
	sendWindow int64
	recvLeft   int64
	recvWindow uint32
	consumed   uint32
	gotData    bool
	sentEnd    bool

	wmu sync.Mutex // one writer at a time
}

// NewStream opens a stream and sends req's HEADERS (the connection's first flight with the first request).
func (cc *ClientConn) NewStream(ctx context.Context, req Request) (*Stream, error) {
	fields := make([]HeaderField, 0, 4+len(req.Header))
	fields = append(fields, HeaderField{Name: ":method", Value: req.Method})
	if req.Method != "CONNECT" {
		fields = append(fields, HeaderField{Name: ":scheme", Value: req.Scheme})
	}
	fields = append(fields, HeaderField{Name: ":authority", Value: req.Authority})
	if req.Method != "CONNECT" {
		fields = append(fields, HeaderField{Name: ":path", Value: req.Path})
	}
	fields = append(fields, req.Header...)
	if req.Pad < 0 || req.Pad > MaxPad {
		return nil, errors.New("h2lite: padding out of range")
	}

	cc.mu.Lock()
	for cc.err == nil && !cc.goAway &&
		(uint32(len(cc.streams)+cc.reserved) >= cc.peer.maxStreams || (cc.opened > 0 || cc.reserved > 0) && !cc.peerSettings) {
		if ctx.Err() != nil {
			cc.mu.Unlock()
			return nil, ctx.Err()
		}
		cc.waitLocked(ctx)
	}
	switch {
	case cc.err != nil:
		err := cc.err
		cc.mu.Unlock()
		return nil, err
	case cc.goAway:
		cc.mu.Unlock()
		return nil, ErrGoAway
	}
	cc.reserved++
	cc.mu.Unlock()
	unreserve := func() {
		cc.mu.Lock()
		cc.reserved--
		cc.cond.Broadcast()
		cc.mu.Unlock()
	}

	cc.wmu.Lock()
	defer cc.wmu.Unlock()
	if cc.nextID > maxWindow {
		unreserve()
		return nil, ErrGoAway
	}
	s := &Stream{cc: cc, id: cc.nextID, headerDone: make(chan struct{})}
	cc.mu.Lock()
	cc.reserved--
	if cc.err != nil {
		err := cc.err
		cc.mu.Unlock()
		return nil, err
	}
	s.sendWindow = int64(cc.peer.initialWindow)
	s.recvWindow = cc.announcedStreamWindow()
	s.recvLeft = int64(s.recvWindow)
	s.sentEnd = req.EndStream
	cc.streams[s.id] = s
	cc.opened = s.id
	maxFrame := int(cc.peer.maxFrame)
	cc.mu.Unlock()
	cc.nextID += 2

	buf := cc.wbuf[:0]
	first := !cc.started
	if first {
		buf = append(buf, ClientPreface...)
		buf = AppendSettings(buf, cc.cfg.Settings)
		if cc.cfg.ConnWindowUpdate > 0 {
			buf = AppendWindowUpdate(buf, 0, cc.cfg.ConnWindowUpdate)
		}
	}
	if first && cc.cfg.SplitFirstFlight {
		if err := cc.writeLocked(buf); err != nil {
			return nil, err
		}
		buf = cc.wbuf[:0]
	}
	block := cc.encoder.AppendBlock(nil, fields)
	buf = AppendHeaders(buf, s.id, block, req.EndStream, req.Pad, maxFrame)
	if err := cc.writeLocked(buf); err != nil {
		return nil, err
	}
	if first {
		cc.started = true
		go cc.readLoop()
	}
	return s, nil
}

// waitLocked waits on cond until woken or ctx ends.
func (cc *ClientConn) waitLocked(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() {
		cc.mu.Lock()
		cc.cond.Broadcast()
		cc.mu.Unlock()
	})
	cc.cond.Wait()
	stop()
}

// ID returns the stream id.
func (s *Stream) ID() uint32 { return s.id }

// Response waits for the response head (skipping 1xx).
func (s *Stream) Response(ctx context.Context) (*Response, error) {
	select {
	case <-s.headerDone:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	s.cc.mu.Lock()
	defer s.cc.mu.Unlock()
	if s.response == nil {
		return nil, s.err
	}
	return s.response, nil
}

// Read reads response body bytes; io.EOF follows END_STREAM.
func (s *Stream) Read(p []byte) (int, error) {
	cc := s.cc
	cc.mu.Lock()
	for s.buf.Len() == 0 && !s.recvEnded && s.err == nil {
		cc.cond.Wait()
	}
	if s.buf.Len() == 0 {
		// A complete response stays complete, whatever reset follows it (RFC 9113 §8.1: RST_STREAM(NO_ERROR)).
		err := io.EOF
		if !s.recvEnded {
			err = s.err
		} else if s.sentEnd || s.err != nil {
			s.forgetLocked()
		}
		cc.mu.Unlock()
		return 0, err
	}
	n := s.buf.Read(p)
	updates := s.creditLocked(uint32(n))
	cc.mu.Unlock()
	cc.sendUpdates(updates)
	return n, nil
}

// windowUpdate is a WINDOW_UPDATE to send.
type windowUpdate struct{ stream, increment uint32 }

// creditLocked returns n bytes read (or padding, or discarded) to the windows and returns the WINDOW_UPDATEs due, by
// x/net's rule: accumulated credit goes out once it reaches RefreshMin or at least doubles the remaining window.
func (s *Stream) creditLocked(n uint32) []windowUpdate {
	cc := s.cc
	updates := cc.creditConnLocked(n, nil)
	if !s.recvEnded && s.err == nil {
		s.consumed += n
		// consumed > 0: with the window used up (recvLeft 0), crediting an unpadded frame's zero padding would
		// otherwise send a WINDOW_UPDATE of 0, which the peer must treat as a stream PROTOCOL_ERROR (RFC 9113
		// §6.9). The server's credit has always had this guard.
		if s.consumed > 0 && (s.consumed >= cc.refreshMin() || int64(s.consumed) >= s.recvLeft) {
			updates = append(updates, windowUpdate{s.id, s.consumed})
			s.recvLeft += int64(s.consumed)
			s.consumed = 0
		}
	}
	return updates
}

// creditConnLocked returns n bytes to the connection window.
func (cc *ClientConn) creditConnLocked(n uint32, updates []windowUpdate) []windowUpdate {
	cc.recvConn.consumed += n
	if cc.recvConn.consumed > 0 && (cc.recvConn.consumed >= cc.refreshMin() || int64(cc.recvConn.consumed) >= cc.recvConn.left) {
		updates = append(updates, windowUpdate{0, cc.recvConn.consumed})
		cc.recvConn.left += int64(cc.recvConn.consumed)
		cc.recvConn.consumed = 0
	}
	return updates
}

func (cc *ClientConn) refreshMin() uint32 {
	if cc.cfg.RefreshMin == 0 {
		return 4096
	}
	return cc.cfg.RefreshMin
}

func (cc *ClientConn) sendUpdates(updates []windowUpdate) {
	if len(updates) == 0 {
		return
	}
	var buf []byte
	for _, u := range updates {
		buf = AppendWindowUpdate(buf, u.stream, u.increment)
	}
	cc.sendControl(buf)
}

// sendControl writes control frames (WINDOW_UPDATE, RST_STREAM, acknowledgements). When a writer holds the
// connection (a DATA write blocked on a full send buffer), the frames are queued and that writer sends them with its
// next write, so a reader, Close or the read loop never waits behind a blocked write.
func (cc *ClientConn) sendControl(frames []byte) {
	if !cc.wmu.TryLock() {
		cc.mu.Lock()
		cc.pending = append(cc.pending, frames...)
		overflow := len(cc.pending) > maxPendingControl
		cc.mu.Unlock()
		if overflow {
			// A peer that floods control frames (PING, SETTINGS) while never reading: end the connection rather
			// than queue without bound.
			cc.fail(ConnError{Code: ErrCodeEnhanceYourCalm, Reason: "control frames queued without bound"})
			return
		}
		// The holder may have finished meanwhile: try once more to flush.
		if !cc.wmu.TryLock() {
			return
		}
		frames = nil
	}
	defer cc.wmu.Unlock()
	if !cc.started {
		return // nothing may precede the preface
	}
	_ = cc.writeLocked(append(cc.wbuf[:0], frames...))
}

// Write sends p as DATA frames, waiting for flow-control credit; frames that fit the windows at once go out in one
// write.
func (s *Stream) Write(p []byte) (int, error) { return s.write(p, 0, false) }

// WritePadded is Write with each DATA frame padded by pad bytes (1..MaxPad), which count against flow control.
func (s *Stream) WritePadded(p []byte, pad int) (int, error) { return s.write(p, pad, false) }

// CloseWrite ends the request body (END_STREAM).
func (s *Stream) CloseWrite() error {
	_, err := s.write(nil, 0, true)
	return err
}

func (s *Stream) write(p []byte, pad int, end bool) (int, error) {
	if pad < 0 || pad > MaxPad {
		return 0, errors.New("h2lite: padding out of range")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	cc := s.cc
	written := 0
	for {
		cc.mu.Lock()
		for s.err == nil && !s.sentEnd && len(p) > 0 && (s.sendWindow <= int64(pad) || cc.sendConn <= int64(pad)) {
			cc.cond.Wait()
		}
		if s.err != nil || s.sentEnd {
			err := s.err
			if err == nil {
				err = ErrStreamClosed
			}
			cc.mu.Unlock()
			return written, err
		}
		// Take what the windows and the frame size allow now.
		var frames []int
		budget := min(s.sendWindow, cc.sendConn)
		maxFrame := int64(cc.peer.maxFrame)
		rest := int64(len(p))
		for rest > 0 && budget > int64(pad) {
			n := min(rest, budget-int64(pad), maxFrame-int64(pad))
			if n <= 0 {
				break
			}
			frames = append(frames, int(n))
			cost := n + int64(pad)
			budget -= cost
			s.sendWindow -= cost
			cc.sendConn -= cost
			rest -= n
		}
		last := end && rest == 0
		if last {
			s.sentEnd = true
		}
		cc.mu.Unlock()

		cc.wmu.Lock()
		buf := cc.wbuf[:0]
		off := 0
		for i, n := range frames {
			buf = AppendData(buf, s.id, p[off:off+n], last && i == len(frames)-1, pad)
			off += n
		}
		if last && len(frames) == 0 {
			buf = AppendData(buf, s.id, nil, true, 0)
		}
		err := cc.writeLocked(buf)
		cc.wmu.Unlock()
		if err != nil {
			return written, err
		}
		written += off
		p = p[off:]
		if len(p) == 0 && (!end || last) {
			if last {
				s.maybeForget()
			}
			return written, nil
		}
	}
}

// Close resets the stream (CANCEL) unless it has ended in both directions.
func (s *Stream) Close() error {
	cc := s.cc
	cc.mu.Lock()
	done := s.sentEnd && s.recvEnded
	if s.err == nil {
		s.err = ErrStreamClosed
	}
	// Unread data still holds connection credit: return it.
	updates := cc.creditConnLocked(uint32(s.buf.Len()), nil)
	s.buf.Reset()
	_, known := cc.streams[s.id]
	s.forgetLocked()
	cc.mu.Unlock()
	cc.sendUpdates(updates)
	if !done && known {
		cc.sendControl(AppendRSTStream(nil, s.id, ErrCodeCancel))
	}
	return nil
}

// forgetLocked drops the stream from the connection's table, freeing its MAX_CONCURRENT_STREAMS slot.
func (s *Stream) forgetLocked() {
	if s.cc.streams[s.id] == s {
		delete(s.cc.streams, s.id)
		s.cc.cond.Broadcast()
	}
}

// maybeForget drops a stream that has ended in both directions.
func (s *Stream) maybeForget() {
	cc := s.cc
	cc.mu.Lock()
	if s.sentEnd && s.recvEnded {
		delete(cc.streams, s.id)
		cc.cond.Broadcast()
	}
	cc.mu.Unlock()
}

// endLocked ends the stream with err (nil keeps a clean end).
func (s *Stream) endLocked(err error) {
	if s.err == nil && err != nil {
		s.err = err
	}
	select {
	case <-s.headerDone:
	default:
		close(s.headerDone)
	}
}

// Ping sends a PING and waits for its acknowledgement.
func (cc *ClientConn) Ping(ctx context.Context) error {
	var data [8]byte
	_, _ = rand.Read(data[:])
	ack := make(chan struct{})
	cc.mu.Lock()
	if cc.err != nil {
		err := cc.err
		cc.mu.Unlock()
		return err
	}
	cc.pings[data] = ack
	cc.mu.Unlock()
	cc.wmu.Lock()
	started := cc.started
	cc.wmu.Unlock()
	if !started {
		cc.mu.Lock()
		delete(cc.pings, data)
		cc.mu.Unlock()
		return errors.New("h2lite: PING before the first stream")
	}
	cc.wmu.Lock()
	err := cc.writeLocked(AppendPing(cc.wbuf[:0], false, data))
	cc.wmu.Unlock()
	if err == nil {
		select {
		case <-ack:
		case <-cc.done:
			err = cc.Err()
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	cc.mu.Lock()
	delete(cc.pings, data)
	cc.mu.Unlock()
	return err
}

// readLoop reads the server's frames until the connection ends.
func (cc *ClientConn) readLoop() {
	fr := NewFrameReader(cc.conn, maxFrameSizeOf(cc.cfg.Settings))
	err := cc.serve(fr)
	var ce ConnError
	if errors.As(err, &ce) && cc.wmu.TryLock() {
		_ = cc.writeLocked(AppendGoAway(cc.wbuf[:0], 0, ce.Code, nil))
		cc.wmu.Unlock()
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	cc.fail(err)
}

func maxFrameSizeOf(settings []Setting) uint32 {
	for _, s := range settings {
		if s.ID == SettingMaxFrameSize {
			return s.Value
		}
	}
	return DefaultMaxFrameSize
}

func (cc *ClientConn) serve(fr *FrameReader) error {
	first := true
	var block []byte // a header block being reassembled
	var blockStream uint32
	var blockEnd bool
	continuations := 0
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			var se StreamError
			if errors.As(err, &se) {
				cc.resetStream(se.StreamID, se.Code)
				continue
			}
			return err
		}
		// RFC 9113 §3.4 wants the server's SETTINGS first; like x/net, any SETTINGS frame (an early ACK included) is
		// accepted, so minimal servers that acknowledge before sending their own still work.
		if first && f.Type != FrameSettings {
			return protocolError("the server's first frame is not SETTINGS")
		}
		first = false
		if blockStream != 0 && f.Type != FrameContinuation {
			return protocolError("a frame interrupted a header block")
		}
		switch f.Type {
		case FrameSettings:
			if err := cc.handleSettings(&f); err != nil {
				return err
			}
		case FramePing:
			if f.Has(FlagAck) {
				var data [8]byte
				copy(data[:], f.Payload)
				cc.mu.Lock()
				if ch, ok := cc.pings[data]; ok {
					close(ch)
					delete(cc.pings, data)
				}
				cc.mu.Unlock()
				continue
			}
			var data [8]byte
			copy(data[:], f.Payload)
			cc.sendControl(AppendPing(nil, true, data))
		case FrameGoAway:
			cc.mu.Lock()
			cc.goAway, cc.lastID = true, f.LastStreamID()
			for id, s := range cc.streams {
				if id > cc.lastID {
					s.endLocked(ErrGoAway)
					delete(cc.streams, id)
				}
			}
			cc.cond.Broadcast()
			cc.mu.Unlock()
		case FrameWindowUpdate:
			if err := cc.handleWindowUpdate(&f); err != nil {
				return err
			}
		case FrameRSTStream:
			cc.mu.Lock()
			if s, ok := cc.streams[f.StreamID]; ok {
				s.endLocked(StreamError{StreamID: f.StreamID, Code: f.ErrCode()})
				delete(cc.streams, f.StreamID)
				cc.cond.Broadcast()
			} else if f.StreamID > cc.opened {
				cc.mu.Unlock()
				return protocolError("RST_STREAM on an idle stream")
			}
			cc.mu.Unlock()
		case FramePushPromise:
			return protocolError("PUSH_PROMISE with push disabled")
		case FrameHeaders:
			if f.StreamID%2 == 0 {
				return protocolError("HEADERS on a server-initiated stream")
			}
			block = append(block[:0], f.Payload...)
			blockStream, blockEnd, continuations = f.StreamID, f.Has(FlagEndStream), 0
			if f.Has(FlagEndHeaders) {
				if err := cc.handleHeaders(blockStream, block, blockEnd); err != nil {
					return err
				}
				blockStream = 0
			}
		case FrameContinuation:
			if blockStream == 0 || f.StreamID != blockStream {
				return protocolError("unexpected CONTINUATION")
			}
			continuations++
			if continuations > maxContinuations || len(block)+len(f.Payload) > maxHeaderBlock {
				return ConnError{Code: ErrCodeEnhanceYourCalm, Reason: "header block too large"}
			}
			block = append(block, f.Payload...)
			if f.Has(FlagEndHeaders) {
				if err := cc.handleHeaders(blockStream, block, blockEnd); err != nil {
					return err
				}
				blockStream = 0
			}
		case FrameData:
			if err := cc.handleData(&f); err != nil {
				return err
			}
		}
	}
}

func (cc *ClientConn) handleSettings(f *Frame) error {
	if f.Has(FlagAck) {
		// Our SETTINGS took effect.
		cc.mu.Lock()
		for _, s := range cc.cfg.Settings {
			if s.ID == SettingHeaderTableSize {
				cc.decoder.SetAllowedTableSize(s.Value)
			}
		}
		cc.mu.Unlock()
		return nil
	}
	settings, err := f.Settings()
	if err != nil {
		return err
	}
	cc.mu.Lock()
	cc.peerSettings = true
	var tableSize *uint32
	for _, s := range settings {
		switch s.ID {
		case SettingEnablePush:
			if s.Value != 0 {
				cc.mu.Unlock()
				return protocolError("a server sent SETTINGS_ENABLE_PUSH 1")
			}
		case SettingInitialWindowSize:
			delta := int64(s.Value) - int64(cc.peer.initialWindow)
			for _, st := range cc.streams {
				st.sendWindow += delta
				if st.sendWindow > maxWindow {
					cc.mu.Unlock()
					return ConnError{Code: ErrCodeFlowControl, Reason: "stream window over 2^31-1"}
				}
			}
			cc.peer.initialWindow = s.Value
		case SettingMaxFrameSize:
			cc.peer.maxFrame = s.Value
		case SettingMaxConcurrentStreams:
			cc.peer.maxStreams = s.Value
		case SettingMaxHeaderListSize:
			cc.peer.maxHeaderList = s.Value
		case SettingHeaderTableSize:
			v := s.Value
			tableSize = &v
		}
	}
	cc.cond.Broadcast()
	cc.mu.Unlock()
	// The encoder is guarded by wmu: its size change waits for a writer, as the next header block must carry it.
	if tableSize != nil {
		cc.wmu.Lock()
		cc.encoder.SetMaxTableSize(min(*tableSize, encoderTableLimit))
		cc.wmu.Unlock()
	}
	cc.sendControl(AppendSettingsAck(nil))
	return nil
}

func (cc *ClientConn) handleWindowUpdate(f *Frame) error {
	increment := int64(f.WindowIncrement())
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if f.StreamID == 0 {
		cc.sendConn += increment
		if cc.sendConn > maxWindow {
			return ConnError{Code: ErrCodeFlowControl, Reason: "connection window over 2^31-1"}
		}
	} else if s, ok := cc.streams[f.StreamID]; ok {
		s.sendWindow += increment
		if s.sendWindow > maxWindow {
			s.endLocked(StreamError{StreamID: s.id, Code: ErrCodeFlowControl})
			delete(cc.streams, s.id)
			cc.cond.Broadcast()
			go cc.resetStream(s.id, ErrCodeFlowControl)
			return nil
		}
	}
	cc.cond.Broadcast()
	return nil
}

func (cc *ClientConn) resetStream(id uint32, code ErrCode) {
	cc.mu.Lock()
	if s, ok := cc.streams[id]; ok {
		s.endLocked(StreamError{StreamID: id, Code: code})
		delete(cc.streams, id)
		cc.cond.Broadcast()
	}
	opened := id <= cc.opened
	cc.mu.Unlock()
	if opened { // never RST_STREAM an idle stream
		cc.sendControl(AppendRSTStream(nil, id, code))
	}
}

// handleHeaders decodes a complete header block (always, for HPACK state) and delivers it to its stream.
func (cc *ClientConn) handleHeaders(id uint32, block []byte, end bool) error {
	var fields []HeaderField
	status := -1
	regular := false
	var malformed bool
	cc.mu.Lock()
	err := cc.decoder.Decode(block, func(f HeaderField) error {
		switch {
		case strings.HasPrefix(f.Name, ":"):
			if f.Name != ":status" || status != -1 || regular {
				malformed = true
				return nil
			}
			n, err := strconv.Atoi(f.Value)
			if err != nil || len(f.Value) != 3 || n < 100 {
				malformed = true
				return nil
			}
			status = n
		default:
			regular = true
			if f.Name == "" || f.Name != strings.ToLower(f.Name) || strings.ContainsAny(f.Name, "\r\n\x00: ") ||
				strings.ContainsAny(f.Value, "\r\n\x00") {
				malformed = true // RFC 9113 §8.2.1
			}
			fields = append(fields, f)
		}
		return nil
	})
	if err != nil {
		cc.mu.Unlock()
		if errors.Is(err, errHeaderListTooLarge) {
			// The block was decoded to its end, so the table is still in step with the server's; the response
			// cannot be delivered, and a client of only Cuven relays ends the connection rather than keep a
			// stream-level path for it (x/net's client fails only that request).
			return ConnError{Code: ErrCodeCompression, Reason: "response header list too large"}
		}
		return ConnError{Code: ErrCodeCompression, Reason: err.Error()}
	}
	s, ok := cc.streams[id]
	if !ok {
		idle := id > cc.opened
		cc.mu.Unlock()
		if idle {
			return protocolError("HEADERS on an idle stream")
		}
		return nil // a stream we already closed
	}
	if s.response == nil {
		switch {
		case malformed || status == -1:
			cc.mu.Unlock()
			cc.resetStream(id, ErrCodeProtocol)
			return nil
		case status < 200:
			if end || status == 101 {
				cc.mu.Unlock()
				cc.resetStream(id, ErrCodeProtocol)
				return nil
			}
			cc.mu.Unlock()
			return nil // informational
		}
		s.response = &Response{Status: status, Header: fields}
		close(s.headerDone)
	} else if !end || status != -1 {
		// Trailers must end the stream and carry no pseudo-header.
		cc.mu.Unlock()
		cc.resetStream(id, ErrCodeProtocol)
		return nil
	}
	if end {
		s.recvEnded = true
		cc.cond.Broadcast()
	}
	forget := s.recvEnded && s.sentEnd
	if forget {
		delete(cc.streams, id)
	}
	cc.mu.Unlock()
	return nil
}

func (cc *ClientConn) handleData(f *Frame) error {
	length := int64(f.Length)
	cc.mu.Lock()
	cc.recvConn.left -= length
	if cc.recvConn.left < 0 {
		cc.mu.Unlock()
		return ConnError{Code: ErrCodeFlowControl, Reason: "connection window exceeded"}
	}
	s, ok := cc.streams[f.StreamID]
	if !ok || s.response == nil || s.recvEnded {
		// Data for a closed stream still used connection credit: return it.
		updates := cc.creditConnLocked(uint32(length), nil)
		known, idle := ok, f.StreamID > cc.opened
		early := ok && s.response == nil
		cc.mu.Unlock()
		cc.sendUpdates(updates)
		switch {
		case idle:
			return protocolError("DATA on an idle stream")
		case early:
			cc.resetStream(f.StreamID, ErrCodeProtocol) // DATA before HEADERS
		case known:
			cc.resetStream(f.StreamID, ErrCodeStreamClosed)
		}
		return nil
	}
	s.recvLeft -= length
	if s.recvLeft < 0 {
		updates := cc.creditConnLocked(uint32(length), nil)
		cc.mu.Unlock()
		cc.sendUpdates(updates)
		cc.resetStream(f.StreamID, ErrCodeFlowControl)
		return nil
	}
	var updates []windowUpdate
	if !s.gotData {
		// Announce, then raise: the first DATA grows the windows to their targets.
		s.gotData = true
		if target := cc.cfg.StreamWindow; target > s.recvWindow {
			updates = append(updates, windowUpdate{s.id, target - s.recvWindow})
			s.recvLeft += int64(target - s.recvWindow)
			s.recvWindow = target
		}
		if target := cc.cfg.ConnWindow; !cc.recvConn.raised && target > cc.recvConn.window {
			updates = append(updates, windowUpdate{0, target - cc.recvConn.window})
			cc.recvConn.left += int64(target - cc.recvConn.window)
			cc.recvConn.window = target
		}
		cc.recvConn.raised = true
	}
	s.buf.Write(f.Payload)
	if f.Has(FlagEndStream) {
		s.recvEnded = true
	}
	// Padding is consumed at once.
	updates = append(updates, s.creditLocked(uint32(f.Padded))...)
	if s.recvEnded && s.sentEnd && s.buf.Len() == 0 {
		delete(cc.streams, s.id)
	}
	cc.cond.Broadcast()
	cc.mu.Unlock()
	cc.sendUpdates(updates)
	return nil
}

// SetDeadline is the underlying connection's.
func (cc *ClientConn) SetDeadline(t time.Time) error { return cc.conn.SetDeadline(t) }
