package h2lite

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ServerConfig is a server connection's policy. The relay announces the reference server's values to everyone and
// raises a carrier's windows only after it is authorized (ResponseWriter.RaiseReceiveWindow): announce, then raise.
type ServerConfig struct {
	// Settings is the server's SETTINGS frame, in order. SettingInitialWindowSize in it is every stream's receive
	// window; SettingMaxConcurrentStreams is enforced; SettingMaxFrameSize bounds received frames.
	Settings []Setting
	// ConnWindowUpdate is the connection-level WINDOW_UPDATE sent right after SETTINGS (0: none).
	ConnWindowUpdate uint32
	// MaxHeaderListSize bounds a request's decoded header list (default 16 KiB).
	MaxHeaderListSize uint32
	// PrefaceTimeout bounds how long the client may take to send its preface and first SETTINGS (default 10 s).
	PrefaceTimeout time.Duration
	// IdleTimeout closes a connection without open streams for this long (default 60 s; negative: never).
	IdleTimeout time.Duration
	// ReadTimeout and WriteTimeout bound a request's body reads and its response writes from the request's start,
	// as net/http's do (0: none); a handler clears or moves them with http.ResponseController.
	ReadTimeout, WriteTimeout time.Duration
	// WriteStall bounds every write to the connection (default 30 s; negative: none): a peer that stops reading
	// cannot hold a handler or the read loop in a blocked write.
	WriteStall time.Duration
	// BaseContext is the parent context of every request (with the connection's values); nil is Background.
	BaseContext context.Context
}

func (c *ServerConfig) setting(id SettingID, fallback uint32) uint32 {
	for _, s := range c.Settings {
		if s.ID == id {
			return s.Value
		}
	}
	return fallback
}

// ResponseWriter is what h2lite's handlers get; it implements http.ResponseWriter and http.Flusher, the deadline
// methods http.ResponseController uses, and RaiseReceiveWindow.
type ResponseWriter interface {
	http.ResponseWriter
	http.Flusher
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	// RaiseReceiveWindow grows the request stream's and the connection's receive windows to at least the given
	// sizes with WINDOW_UPDATE frames (a carrier, once authorized).
	RaiseReceiveWindow(stream, conn uint32)
}

// ServeConn serves HTTP/2 on conn (a TLS connection that negotiated h2) with handler until the connection ends.
func ServeConn(conn net.Conn, cfg ServerConfig, handler http.Handler) error {
	if cfg.MaxHeaderListSize == 0 {
		cfg.MaxHeaderListSize = 16 << 10
	}
	if cfg.PrefaceTimeout == 0 {
		cfg.PrefaceTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 60 * time.Second
	}
	if cfg.WriteStall == 0 {
		cfg.WriteStall = 30 * time.Second
	}
	base := cfg.BaseContext
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	sc := &serverConn{
		conn: conn, cfg: cfg, handler: handler, ctx: ctx, cancel: cancel,
		streams: make(map[uint32]*serverStream), encoder: NewEncoder(4096),
		decoder:    NewDecoder(cfg.setting(SettingHeaderTableSize, 4096), cfg.MaxHeaderListSize),
		maxStreams: cfg.setting(SettingMaxConcurrentStreams, 100), initialRecv: cfg.setting(SettingInitialWindowSize, defaultWindow),
		peerWindow: defaultWindow, peerMaxFrame: DefaultMaxFrameSize, sendConn: defaultWindow,
		done: make(chan struct{}),
	}
	sc.cond = sync.NewCond(&sc.mu)
	sc.recvConn.window = defaultWindow + cfg.ConnWindowUpdate
	sc.recvConn.left = int64(sc.recvConn.window)
	if tc, ok := conn.(*tls.Conn); ok {
		state := tc.ConnectionState()
		sc.tlsState = &state
	}
	return sc.serve()
}

type serverConn struct {
	conn     net.Conn
	cfg      ServerConfig
	handler  http.Handler
	ctx      context.Context
	cancel   context.CancelFunc
	tlsState *tls.ConnectionState

	wmu     sync.Mutex // writes and the HPACK encoder
	wbuf    []byte
	encoder *Encoder

	mu           sync.Mutex
	cond         *sync.Cond
	streams      map[uint32]*serverStream
	lastID       uint32
	maxStreams   uint32
	initialRecv  uint32
	peerWindow   uint32 // the client's SETTINGS_INITIAL_WINDOW_SIZE
	peerMaxFrame uint32
	sendConn     int64
	recvConn     struct {
		window   uint32
		left     int64
		consumed uint32
	}
	pending  []byte
	err      error
	goAway   bool
	decoder  *Decoder
	done     chan struct{}
	handlers sync.WaitGroup
}

type serverStream struct {
	sc        *serverConn
	id        uint32
	ctx       context.Context
	cancel    context.CancelFunc
	body      chunkBuffer
	bodyEnded bool // END_STREAM received
	// bodyClosed is set by the handler's Body.Close: later DATA is discarded and credited back at once. It is not
	// an error of the stream, whose response goes on.
	bodyClosed bool
	err        error
	recvLeft   int64
	recvWindow uint32
	consumed   uint32
	sendWindow int64
	sentEnd    bool
	reset      bool
	// readDeadline and writeDeadline bound Body.Read and the response's writes (zero: none).
	readDeadline, writeDeadline time.Time
}

var errStreamTimeout = errors.New("h2lite: stream deadline exceeded")

// waitLocked waits on the connection's cond until woken or deadline passes; it reports false once it has passed.
func (sc *serverConn) waitLocked(deadline time.Time) bool {
	if deadline.IsZero() {
		sc.cond.Wait()
		return true
	}
	d := time.Until(deadline)
	if d <= 0 {
		return false
	}
	timer := time.AfterFunc(d, func() {
		sc.mu.Lock()
		sc.cond.Broadcast()
		sc.mu.Unlock()
	})
	sc.cond.Wait()
	timer.Stop()
	return time.Now().Before(deadline)
}

func (sc *serverConn) fail(err error) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.err != nil {
		return
	}
	sc.err = err
	for _, s := range sc.streams {
		if s.err == nil {
			s.err = err
		}
		s.cancel()
	}
	sc.cond.Broadcast()
	close(sc.done)
	sc.cancel()
	_ = sc.conn.Close()
}

// writeLocked writes p and any queued control frames; wmu is held.
func (sc *serverConn) writeLocked(p []byte) error {
	for {
		sc.mu.Lock()
		if len(sc.pending) > 0 {
			p = append(p, sc.pending...)
			sc.pending = sc.pending[:0]
		}
		sc.mu.Unlock()
		if len(p) == 0 {
			return nil
		}
		sc.wbuf = p[:0]
		if sc.cfg.WriteStall > 0 {
			_ = sc.conn.SetWriteDeadline(time.Now().Add(sc.cfg.WriteStall))
		}
		if _, err := sc.conn.Write(p); err != nil {
			sc.fail(err)
			return err
		}
		p = sc.wbuf[:0]
	}
}

// sendControl writes control frames now, or queues them for the writer that holds the connection.
func (sc *serverConn) sendControl(frames []byte) {
	if !sc.wmu.TryLock() {
		sc.mu.Lock()
		sc.pending = append(sc.pending, frames...)
		overflow := len(sc.pending) > maxPendingControl
		sc.mu.Unlock()
		if overflow {
			// A peer that floods control frames (PING, SETTINGS) while never reading: end the connection rather
			// than queue without bound.
			sc.fail(ConnError{Code: ErrCodeEnhanceYourCalm, Reason: "control frames queued without bound"})
			return
		}
		if !sc.wmu.TryLock() {
			return
		}
		frames = nil
	}
	defer sc.wmu.Unlock()
	_ = sc.writeLocked(append(sc.wbuf[:0], frames...))
}

func (sc *serverConn) serve() error {
	defer func() {
		sc.handlers.Wait()
	}()
	_ = sc.conn.SetReadDeadline(time.Now().Add(sc.cfg.PrefaceTimeout))
	preface := make([]byte, len(ClientPreface))
	if _, err := io.ReadFull(sc.conn, preface); err != nil || string(preface) != ClientPreface {
		sc.fail(errors.New("h2lite: no client preface"))
		return sc.err
	}
	// The server's opening: SETTINGS, then the connection WINDOW_UPDATE.
	opening := AppendSettings(nil, sc.cfg.Settings)
	if sc.cfg.ConnWindowUpdate > 0 {
		opening = AppendWindowUpdate(opening, 0, sc.cfg.ConnWindowUpdate)
	}
	sc.wmu.Lock()
	err := sc.writeLocked(opening)
	sc.wmu.Unlock()
	if err != nil {
		return err
	}
	fr := NewFrameReader(sc.conn, sc.cfg.setting(SettingMaxFrameSize, DefaultMaxFrameSize))
	err = sc.readFrames(fr)
	var ce ConnError
	if errors.As(err, &ce) && sc.wmu.TryLock() {
		sc.mu.Lock()
		last := sc.lastID
		sc.mu.Unlock()
		_ = sc.writeLocked(AppendGoAway(sc.wbuf[:0], last, ce.Code, nil))
		sc.wmu.Unlock()
	}
	if err == nil {
		err = io.EOF
	}
	sc.fail(err)
	return err
}

// requestHeaderBlock bounds a request's header block (HEADERS and CONTINUATION together, before HPACK decoding) at twice
// the header list limit plus 4 KiB, which every real client's block for a list within the limit fits. It also bounds
// the connection's block buffer, so a 1 MiB HEADERS frame cannot make it a second frame-sized buffer.
func requestHeaderBlock(maxHeaderList uint32) int { return int(2*maxHeaderList) + 4096 }

// idleDeadline sets the read deadline: the idle timeout while no stream is open, none otherwise.
func (sc *serverConn) idleDeadline() {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if len(sc.streams) == 0 && sc.cfg.IdleTimeout > 0 {
		_ = sc.conn.SetReadDeadline(time.Now().Add(sc.cfg.IdleTimeout))
	} else {
		_ = sc.conn.SetReadDeadline(time.Time{})
	}
}

func (sc *serverConn) readFrames(fr *FrameReader) error {
	first := true
	var block []byte
	var blockStream uint32
	var blockEnd bool
	continuations := 0
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			var se StreamError
			if errors.As(err, &se) {
				sc.resetStream(se.StreamID, se.Code)
				continue
			}
			return err
		}
		if first && (f.Type != FrameSettings || f.Has(FlagAck)) {
			return protocolError("the client's first frame is not SETTINGS")
		}
		if first {
			// The idle timeout runs from here and from the end of each last stream, not from every frame: PINGs
			// and SETTINGS alone do not keep a connection without streams.
			sc.idleDeadline()
		}
		first = false
		if blockStream != 0 && f.Type != FrameContinuation {
			return protocolError("a frame interrupted a header block")
		}
		switch f.Type {
		case FrameSettings:
			if err := sc.handleSettings(&f); err != nil {
				return err
			}
		case FramePing:
			if !f.Has(FlagAck) {
				var data [8]byte
				copy(data[:], f.Payload)
				sc.sendControl(AppendPing(nil, true, data))
			}
		case FrameGoAway:
			sc.mu.Lock()
			sc.goAway = true
			sc.mu.Unlock()
		case FrameWindowUpdate:
			if err := sc.handleWindowUpdate(&f); err != nil {
				return err
			}
		case FrameRSTStream:
			sc.mu.Lock()
			if f.StreamID > sc.lastID {
				sc.mu.Unlock()
				return protocolError("RST_STREAM on an idle stream")
			}
			if s, ok := sc.streams[f.StreamID]; ok {
				s.reset = true
				if s.err == nil {
					s.err = StreamError{StreamID: s.id, Code: f.ErrCode()}
				}
				s.cancel()
				sc.cond.Broadcast()
			}
			sc.mu.Unlock()
		case FramePushPromise:
			return protocolError("PUSH_PROMISE from a client")
		case FrameHeaders:
			if f.StreamID%2 == 0 {
				return protocolError("HEADERS on an even stream")
			}
			if len(f.Payload) > requestHeaderBlock(sc.cfg.MaxHeaderListSize) {
				return ConnError{Code: ErrCodeEnhanceYourCalm, Reason: "header block too large"}
			}
			block = append(block[:0], f.Payload...)
			blockStream, blockEnd, continuations = f.StreamID, f.Has(FlagEndStream), 0
			if f.Has(FlagEndHeaders) {
				if err := sc.handleHeaders(blockStream, block, blockEnd); err != nil {
					return err
				}
				blockStream = 0
			}
		case FrameContinuation:
			if blockStream == 0 || f.StreamID != blockStream {
				return protocolError("unexpected CONTINUATION")
			}
			continuations++
			if continuations > maxContinuations || len(block)+len(f.Payload) > requestHeaderBlock(sc.cfg.MaxHeaderListSize) {
				return ConnError{Code: ErrCodeEnhanceYourCalm, Reason: "header block too large"}
			}
			block = append(block, f.Payload...)
			if f.Has(FlagEndHeaders) {
				if err := sc.handleHeaders(blockStream, block, blockEnd); err != nil {
					return err
				}
				blockStream = 0
			}
		case FrameData:
			if err := sc.handleData(&f); err != nil {
				return err
			}
		}
	}
}

func (sc *serverConn) handleSettings(f *Frame) error {
	if f.Has(FlagAck) {
		sc.mu.Lock()
		sc.decoder.SetAllowedTableSize(sc.cfg.setting(SettingHeaderTableSize, 4096))
		sc.mu.Unlock()
		return nil
	}
	settings, err := f.Settings()
	if err != nil {
		return err
	}
	var tableSize *uint32
	sc.mu.Lock()
	for _, s := range settings {
		switch s.ID {
		case SettingInitialWindowSize:
			delta := int64(s.Value) - int64(sc.peerWindow)
			for _, st := range sc.streams {
				st.sendWindow += delta
				if st.sendWindow > maxWindow {
					sc.mu.Unlock()
					return ConnError{Code: ErrCodeFlowControl, Reason: "stream window over 2^31-1"}
				}
			}
			sc.peerWindow = s.Value
		case SettingMaxFrameSize:
			sc.peerMaxFrame = s.Value
		case SettingHeaderTableSize:
			v := s.Value
			tableSize = &v
		}
	}
	sc.cond.Broadcast()
	sc.mu.Unlock()
	if tableSize != nil {
		sc.wmu.Lock()
		sc.encoder.SetMaxTableSize(min(*tableSize, encoderTableLimit))
		sc.wmu.Unlock()
	}
	sc.sendControl(AppendSettingsAck(nil))
	return nil
}

func (sc *serverConn) handleWindowUpdate(f *Frame) error {
	increment := int64(f.WindowIncrement())
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if f.StreamID == 0 {
		sc.sendConn += increment
		if sc.sendConn > maxWindow {
			return ConnError{Code: ErrCodeFlowControl, Reason: "connection window over 2^31-1"}
		}
	} else if s, ok := sc.streams[f.StreamID]; ok {
		s.sendWindow += increment
		if s.sendWindow > maxWindow {
			go sc.resetStream(s.id, ErrCodeFlowControl)
		}
	}
	sc.cond.Broadcast()
	return nil
}

// resetStream ends stream id with code (RST_STREAM) and returns its unread credit.
func (sc *serverConn) resetStream(id uint32, code ErrCode) {
	sc.mu.Lock()
	known := id <= sc.lastID
	var updates []windowUpdate
	if s, ok := sc.streams[id]; ok {
		if s.err == nil {
			s.err = StreamError{StreamID: id, Code: code}
		}
		s.reset = true
		updates = sc.creditConnLocked(uint32(s.body.Len()))
		s.body.Reset()
		s.cancel()
		sc.cond.Broadcast()
	}
	sc.mu.Unlock()
	sc.sendUpdates(updates)
	if known {
		sc.sendControl(AppendRSTStream(nil, id, code))
	}
}

func (sc *serverConn) refreshMin() uint32 { return 4096 }

func (sc *serverConn) creditConnLocked(n uint32) []windowUpdate {
	sc.recvConn.consumed += n
	if sc.recvConn.consumed > 0 && (sc.recvConn.consumed >= sc.refreshMin() || int64(sc.recvConn.consumed) >= sc.recvConn.left) {
		u := []windowUpdate{{0, sc.recvConn.consumed}}
		sc.recvConn.left += int64(sc.recvConn.consumed)
		sc.recvConn.consumed = 0
		return u
	}
	return nil
}

func (sc *serverConn) sendUpdates(updates []windowUpdate) {
	if len(updates) == 0 {
		return
	}
	var buf []byte
	for _, u := range updates {
		buf = AppendWindowUpdate(buf, u.stream, u.increment)
	}
	sc.sendControl(buf)
}

// handleHeaders decodes a request's header block and starts its handler.
func (sc *serverConn) handleHeaders(id uint32, block []byte, end bool) error {
	var fields []HeaderField
	sc.mu.Lock()
	err := sc.decoder.Decode(block, func(f HeaderField) error {
		fields = append(fields, f)
		return nil
	})
	// A list past MaxHeaderListSize was decoded to its end (the table is consistent): the request gets 431, as from
	// x/net, from the fields before the limit.
	tooLarge := errors.Is(err, errHeaderListTooLarge)
	if err != nil && !tooLarge {
		sc.mu.Unlock()
		return ConnError{Code: ErrCodeCompression, Reason: "request header block"}
	}
	if s, ok := sc.streams[id]; ok || id <= sc.lastID {
		sc.mu.Unlock()
		if ok && end && !s.bodyEnded {
			// Trailers: accepted and ignored.
			sc.mu.Lock()
			s.bodyEnded = true
			sc.cond.Broadcast()
			sc.mu.Unlock()
			return nil
		}
		return ConnError{Code: ErrCodeStreamClosed, Reason: "HEADERS on a closed stream"}
	}
	sc.lastID = id
	if sc.goAway || uint32(len(sc.streams)) >= sc.maxStreams {
		sc.mu.Unlock()
		sc.sendControl(AppendRSTStream(nil, id, ErrCodeRefusedStream))
		return nil
	}
	req, malformed := sc.newRequest(fields)
	if malformed {
		sc.mu.Unlock()
		sc.sendControl(AppendRSTStream(nil, id, ErrCodeProtocol))
		return nil
	}
	ctx, cancel := context.WithCancel(sc.ctx)
	s := &serverStream{
		sc: sc, id: id, ctx: ctx, cancel: cancel, bodyEnded: end,
		recvWindow: sc.initialRecv, recvLeft: int64(sc.initialRecv), sendWindow: int64(sc.peerWindow),
	}
	if now := time.Now(); sc.cfg.ReadTimeout > 0 || sc.cfg.WriteTimeout > 0 {
		if sc.cfg.ReadTimeout > 0 {
			s.readDeadline = now.Add(sc.cfg.ReadTimeout)
		}
		if sc.cfg.WriteTimeout > 0 {
			s.writeDeadline = now.Add(sc.cfg.WriteTimeout)
		}
	}
	sc.streams[id] = s
	if len(sc.streams) == 1 {
		// No idle timeout while a stream is open (re-armed by forget when the last one ends).
		_ = sc.conn.SetReadDeadline(time.Time{})
	}
	sc.mu.Unlock()
	req = req.WithContext(ctx)
	req.Body = &requestBody{s: s}
	if end {
		req.Body = http.NoBody
	}
	handler := sc.handler
	if tooLarge {
		handler = http.HandlerFunc(headerListTooLarge)
	}
	sc.handlers.Add(1)
	go sc.runHandler(s, req, handler)
	return nil
}

// headerListTooLarge is x/net's answer to a header list past the limit (RFC 9113 §10.5.1).
func headerListTooLarge(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
	io.WriteString(w, "<h1>HTTP Error 431</h1><p>Request Header Field(s) Too Large</p>")
}

// newRequest builds the http.Request of a header list (RFC 9113 §8.3.1); malformed is set for any violation.
func (sc *serverConn) newRequest(fields []HeaderField) (*http.Request, bool) {
	var method, scheme, authority, path, protocol string
	header := make(http.Header)
	regular := false
	for _, f := range fields {
		if strings.HasPrefix(f.Name, ":") {
			if regular {
				return nil, true
			}
			var slot *string
			switch f.Name {
			case ":method":
				slot = &method
			case ":scheme":
				slot = &scheme
			case ":authority":
				slot = &authority
			case ":path":
				slot = &path
			case ":protocol":
				slot = &protocol
			default:
				return nil, true
			}
			if *slot != "" {
				return nil, true
			}
			*slot = f.Value
			continue
		}
		regular = true
		if f.Name != strings.ToLower(f.Name) || strings.ContainsAny(f.Name, "\r\n\x00: ") ||
			strings.ContainsAny(f.Value, "\r\n\x00") {
			return nil, true
		}
		switch f.Name {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
			return nil, true
		case "te":
			if f.Value != "trailers" {
				return nil, true
			}
		}
		header.Add(f.Name, f.Value)
	}
	if method == "" || (method != http.MethodConnect && (scheme == "" || path == "")) {
		return nil, true
	}
	if method == http.MethodConnect && protocol == "" && (scheme != "" || path != "") {
		return nil, true
	}
	if authority == "" {
		authority = header.Get("Host")
	}
	header.Del("Host")
	requestURI := path
	if method == http.MethodConnect && protocol == "" {
		requestURI = authority
	}
	u, err := url.ParseRequestURI(requestURI)
	if method == http.MethodConnect && protocol == "" {
		u, err = &url.URL{Host: authority}, nil
	}
	if err != nil {
		return nil, true
	}
	req := &http.Request{
		Method: method, URL: u, Proto: "HTTP/2.0", ProtoMajor: 2, Header: header, Host: authority,
		RequestURI: requestURI, RemoteAddr: sc.conn.RemoteAddr().String(), TLS: sc.tlsState, ContentLength: -1,
	}
	if protocol != "" {
		req.Header.Set(":protocol", protocol)
	}
	if cl := header.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n >= 0 {
			req.ContentLength = n
		}
	}
	return req, false
}

func (sc *serverConn) handleData(f *Frame) error {
	length := int64(f.Length)
	sc.mu.Lock()
	sc.recvConn.left -= length
	if sc.recvConn.left < 0 {
		sc.mu.Unlock()
		return ConnError{Code: ErrCodeFlowControl, Reason: "connection window exceeded"}
	}
	s, ok := sc.streams[f.StreamID]
	if !ok || s.bodyEnded || s.reset {
		updates := sc.creditConnLocked(uint32(length))
		idle := f.StreamID > sc.lastID
		sc.mu.Unlock()
		sc.sendUpdates(updates)
		if idle {
			return protocolError("DATA on an idle stream")
		}
		sc.resetStream(f.StreamID, ErrCodeStreamClosed)
		return nil
	}
	s.recvLeft -= length
	if s.recvLeft < 0 {
		updates := sc.creditConnLocked(uint32(length))
		sc.mu.Unlock()
		sc.sendUpdates(updates)
		sc.resetStream(f.StreamID, ErrCodeFlowControl)
		return nil
	}
	credit := uint32(f.Padded)
	if s.bodyClosed {
		credit = uint32(length)
	} else {
		s.body.Write(f.Payload)
	}
	updates := s.creditLocked(credit)
	if f.Has(FlagEndStream) {
		s.bodyEnded = true
	}
	sc.cond.Broadcast()
	sc.mu.Unlock()
	sc.sendUpdates(updates)
	return nil
}

func (s *serverStream) creditLocked(n uint32) []windowUpdate {
	sc := s.sc
	updates := sc.creditConnLocked(n)
	if !s.bodyEnded && s.err == nil {
		s.consumed += n
		if s.consumed > 0 && (s.consumed >= sc.refreshMin() || int64(s.consumed) >= s.recvLeft) {
			updates = append(updates, windowUpdate{s.id, s.consumed})
			s.recvLeft += int64(s.consumed)
			s.consumed = 0
		}
	}
	return updates
}

// requestBody is a request's body: the stream's received DATA.
type requestBody struct{ s *serverStream }

func (b *requestBody) Read(p []byte) (int, error) {
	s := b.s
	sc := s.sc
	sc.mu.Lock()
	if s.bodyClosed {
		sc.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	for s.body.Len() == 0 && !s.bodyEnded && s.err == nil {
		if !sc.waitLocked(s.readDeadline) {
			sc.mu.Unlock()
			sc.resetStream(s.id, ErrCodeCancel)
			return 0, errStreamTimeout
		}
	}
	if s.body.Len() == 0 {
		err := io.EOF
		if !s.bodyEnded {
			err = s.err
		}
		sc.mu.Unlock()
		return 0, err
	}
	n := s.body.Read(p)
	updates := s.creditLocked(uint32(n))
	sc.mu.Unlock()
	sc.sendUpdates(updates)
	return n, nil
}

func (b *requestBody) Close() error {
	s := b.s
	sc := s.sc
	sc.mu.Lock()
	updates := sc.creditConnLocked(uint32(s.body.Len()))
	s.body.Reset()
	s.bodyClosed = true
	sc.mu.Unlock()
	sc.sendUpdates(updates)
	return nil
}

// runHandler runs the handler of one stream and ends the stream.
func (sc *serverConn) runHandler(s *serverStream, req *http.Request, handler http.Handler) {
	defer sc.handlers.Done()
	w := &responseWriter{s: s, req: req, header: make(http.Header)}
	defer func() {
		if r := recover(); r != nil {
			// http.ErrAbortHandler and every other panic reset the stream, as net/http does.
			sc.resetStream(s.id, ErrCodeInternal)
			sc.forget(s)
			return
		}
	}()
	handler.ServeHTTP(w, req)
	w.finish()
	// A body the handler did not read to its end: tell the client to stop sending (RST_STREAM NO_ERROR, RFC 9113
	// §8.1), which also returns its credit.
	sc.mu.Lock()
	unread := !s.bodyEnded && !s.reset
	sc.mu.Unlock()
	if unread {
		sc.resetStream(s.id, ErrCodeNo)
	}
	sc.forget(s)
}

func (sc *serverConn) forget(s *serverStream) {
	sc.mu.Lock()
	// A body received in full that the handler did not read still holds connection credit.
	updates := sc.creditConnLocked(uint32(s.body.Len()))
	s.body.Reset()
	if sc.streams[s.id] == s {
		delete(sc.streams, s.id)
		sc.cond.Broadcast()
	}
	if len(sc.streams) == 0 && sc.err == nil && sc.cfg.IdleTimeout > 0 {
		// The read loop set no deadline while the stream was open and may be blocked in a read now. Under mu, as
		// idleDeadline's, so a stream opened meanwhile always clears it again.
		_ = sc.conn.SetReadDeadline(time.Now().Add(sc.cfg.IdleTimeout))
	}
	s.cancel()
	sc.mu.Unlock()
	sc.sendUpdates(updates)
}

// handlerBuffer is how much a handler's body is held before the headers go out (x/net's 4 KiB), so a short
// response gets a Content-Length.
const handlerBuffer = 4 << 10

type responseWriter struct {
	s           *serverStream
	req         *http.Request
	header      http.Header
	status      int
	wroteHeader bool
	sentHeader  bool
	handlerDone bool
	buf         bytes.Buffer
}

func (w *responseWriter) Header() http.Header { return w.header }

func (w *responseWriter) WriteHeader(code int) {
	if w.wroteHeader || code < 100 || code > 999 {
		return
	}
	if code < 200 { // informational responses are not supported; 1xx is never sent
		return
	}
	w.wroteHeader, w.status = true, code
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if !bodyAllowed(w.status) {
		return 0, http.ErrBodyNotAllowed
	}
	if w.req.Method == http.MethodHead {
		return len(p), nil
	}
	if !w.sentHeader && w.buf.Len()+len(p) <= handlerBuffer {
		return w.buf.Write(p)
	}
	if err := w.flushHeader(nil); err != nil {
		return 0, err
	}
	return w.s.writeData(p, false)
}

func (w *responseWriter) Flush() { _ = w.FlushError() }

// FlushError is Flush that returns the write's error (http.ResponseController.Flush uses it).
func (w *responseWriter) FlushError() error {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.flushHeader(nil)
}

// flushHeader sends the response HEADERS (once) and any buffered body.
func (w *responseWriter) flushHeader(final *bool) error {
	if w.sentHeader {
		if w.buf.Len() > 0 {
			p := bytes.Clone(w.buf.Bytes())
			w.buf.Reset()
			_, err := w.s.writeData(p, false)
			return err
		}
		return nil
	}
	w.sentHeader = true
	body := w.buf.Bytes()
	h := w.header
	var ctype, clen string
	if v := h.Get("Content-Length"); v != "" {
		if _, err := strconv.ParseUint(v, 10, 63); err == nil {
			clen = v
		}
	}
	h.Del("Content-Length")
	_, hasContentType := h["Content-Type"]
	if !hasContentType && bodyAllowed(w.status) && len(body) > 0 && h.Get("Content-Encoding") == "" {
		ctype = http.DetectContentType(body)
	}
	if clen == "" && w.handlerDone && bodyAllowed(w.status) && (len(body) > 0 || w.req.Method != http.MethodHead) {
		clen = strconv.Itoa(len(body))
	}
	var date string
	if _, ok := h["Date"]; !ok {
		date = time.Now().UTC().Format(http.TimeFormat)
	}
	fields := []HeaderField{{Name: ":status", Value: strconv.Itoa(w.status)}}
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range h {
			if !yield(k) {
				return
			}
		}
	}) {
		lower := strings.ToLower(k)
		switch lower {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
			continue
		}
		for _, v := range h[k] {
			if strings.ContainsAny(v, "\r\n\x00") {
				continue
			}
			fields = append(fields, HeaderField{Name: lower, Value: v})
		}
	}
	if ctype != "" {
		fields = append(fields, HeaderField{Name: "content-type", Value: ctype})
	}
	if clen != "" {
		fields = append(fields, HeaderField{Name: "content-length", Value: clen})
	}
	if date != "" {
		fields = append(fields, HeaderField{Name: "date", Value: date})
	}
	end := w.handlerDone && len(body) == 0 || w.req.Method == http.MethodHead
	if err := w.s.writeHeaders(fields, end); err != nil {
		return err
	}
	if end {
		return nil
	}
	if len(body) > 0 {
		p := bytes.Clone(body)
		w.buf.Reset()
		last := w.handlerDone
		_, err := w.s.writeData(p, last)
		return err
	}
	return nil
}

// finish completes the response after the handler returned.
func (w *responseWriter) finish() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	w.handlerDone = true
	if !w.sentHeader {
		_ = w.flushHeader(nil)
		return
	}
	if w.buf.Len() > 0 {
		p := bytes.Clone(w.buf.Bytes())
		w.buf.Reset()
		_, _ = w.s.writeData(p, true)
		return
	}
	_, _ = w.s.writeData(nil, true)
}

// SetReadDeadline and SetWriteDeadline move the stream's deadlines (zero: none), for http.ResponseController.
func (w *responseWriter) SetReadDeadline(t time.Time) error {
	w.s.sc.mu.Lock()
	w.s.readDeadline = t
	w.s.sc.cond.Broadcast()
	w.s.sc.mu.Unlock()
	return nil
}

func (w *responseWriter) SetWriteDeadline(t time.Time) error {
	w.s.sc.mu.Lock()
	w.s.writeDeadline = t
	w.s.sc.cond.Broadcast()
	w.s.sc.mu.Unlock()
	return nil
}

// RaiseReceiveWindow grows the stream's and the connection's receive windows.
func (w *responseWriter) RaiseReceiveWindow(stream, conn uint32) {
	s := w.s
	sc := s.sc
	var updates []windowUpdate
	sc.mu.Lock()
	if stream > s.recvWindow && !s.bodyEnded {
		updates = append(updates, windowUpdate{s.id, stream - s.recvWindow})
		s.recvLeft += int64(stream - s.recvWindow)
		s.recvWindow = stream
	}
	if conn > sc.recvConn.window {
		updates = append(updates, windowUpdate{0, conn - sc.recvConn.window})
		sc.recvConn.left += int64(conn - sc.recvConn.window)
		sc.recvConn.window = conn
	}
	sc.mu.Unlock()
	sc.sendUpdates(updates)
}

func bodyAllowed(status int) bool {
	return !(status >= 100 && status < 200 || status == http.StatusNoContent || status == http.StatusNotModified)
}

func (s *serverStream) writeHeaders(fields []HeaderField, end bool) error {
	sc := s.sc
	sc.mu.Lock()
	if s.err != nil && s.reset {
		err := s.err
		sc.mu.Unlock()
		return err
	}
	maxFrame := int(sc.peerMaxFrame)
	if end {
		s.sentEnd = true
	}
	sc.mu.Unlock()
	sc.wmu.Lock()
	defer sc.wmu.Unlock()
	block := sc.encoder.AppendBlock(nil, fields)
	return sc.writeLocked(AppendHeaders(sc.wbuf[:0], s.id, block, end, 0, maxFrame))
}

// writeData sends p as DATA frames under flow control; end ends the stream.
func (s *serverStream) writeData(p []byte, end bool) (int, error) {
	sc := s.sc
	written := 0
	for {
		sc.mu.Lock()
		for s.err == nil && sc.err == nil && len(p) > 0 && (s.sendWindow <= 0 || sc.sendConn <= 0) {
			if !sc.waitLocked(s.writeDeadline) {
				sc.mu.Unlock()
				sc.resetStream(s.id, ErrCodeCancel)
				return written, errStreamTimeout
			}
		}
		if s.err != nil || sc.err != nil {
			err := s.err
			if err == nil {
				err = sc.err
			}
			sc.mu.Unlock()
			return written, err
		}
		if s.sentEnd {
			sc.mu.Unlock()
			return written, errors.New("h2lite: write after the end of the response")
		}
		var frames []int
		budget := min(s.sendWindow, sc.sendConn)
		rest := int64(len(p))
		for rest > 0 && budget > 0 {
			n := min(rest, budget, int64(sc.peerMaxFrame))
			frames = append(frames, int(n))
			budget -= n
			s.sendWindow -= n
			sc.sendConn -= n
			rest -= n
		}
		last := end && rest == 0
		if last {
			s.sentEnd = true
		}
		sc.mu.Unlock()
		sc.wmu.Lock()
		buf := sc.wbuf[:0]
		off := 0
		for i, n := range frames {
			buf = AppendData(buf, s.id, p[off:off+n], last && i == len(frames)-1, 0)
			off += n
		}
		if last && len(frames) == 0 {
			buf = AppendData(buf, s.id, nil, true, 0)
		}
		err := sc.writeLocked(buf)
		sc.wmu.Unlock()
		if err != nil {
			return written, err
		}
		written += off
		p = p[off:]
		if len(p) == 0 && (!end || last) {
			return written, nil
		}
	}
}
