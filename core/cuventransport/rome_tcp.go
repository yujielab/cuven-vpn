package cuventransport

import (
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

const romeCopyBuffer = 32 << 10

var romeBuffers = sync.Pool{New: func() any { b := make([]byte, romeCopyBuffer); return &b }}

// serveTCPFlow serves one TCP flow request (ROME-v1 §6): it dials the destination and then copies both ways until
// both sides have ended or the session ends.
func (s *RomeServer) serveTCPFlow(w http.ResponseWriter, r *http.Request, rc *romeConn) {
	sess := rc.session
	fail := func(errType string) {
		w.Header().Set("Proxy-Status", rome.ProxyStatus(errType))
		w.WriteHeader(romeStatus(errType))
	}
	var f rome.FlowHeader
	flowHeader := r.Header.Get(rome.HeaderFlow) != ""
	if flowHeader {
		var err error
		if f, err = rome.ParseFlowHeader(r.Header.Get(rome.HeaderFlow)); err != nil {
			fail(rome.ErrRequest)
			return
		}
	}
	a, err := rome.ParseAuthority(r.Host)
	if err != nil {
		if flowHeader && !f.Resume {
			sess.useID(f.ID) // named, so used (§6.1)
		}
		fail(rome.ErrRequest)
		return
	}
	var id uint64
	if flowHeader {
		if s.opts.ResumeGrace > 0 {
			s.serveResumableFlow(w, r, rc, f, a)
			return
		}
		if f.Resume {
			fail(rome.ErrTerminated) // this server keeps no flows for resumption
			return
		}
		id = f.ID
	}
	if errType := sess.acquireFlow(id); errType != "" {
		fail(errType)
		return
	}
	defer sess.releaseFlow()
	ctx, cancel := romeContext(r.Context(), sess)
	defer cancel()
	conn, errType := s.egress.dialTCP(ctx, a)
	if errType != "" {
		fail(errType)
		return
	}
	defer conn.Close()
	// The session's end closes the destination connection, which ends both copies.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-sess.done:
			abortTCP(conn)
		case <-stop:
		}
	}()
	if rc.carrier == romeQ {
		s.pipeH3(w, conn, rc, sess)
		return
	}
	s.pipeH2(w, r, conn, sess)
}

// serveResumableFlow serves a flow request with rome-flow on a server with resumption (§6.5): a new resumable
// flow, or a lost flow's next stream from the offsets both sides report.
func (s *RomeServer) serveResumableFlow(w http.ResponseWriter, r *http.Request, rc *romeConn, fh rome.FlowHeader, a rome.Authority) {
	sess := rc.session
	fail := func(errType string) {
		w.Header().Set("Proxy-Status", rome.ProxyStatus(errType))
		w.WriteHeader(romeStatus(errType))
	}
	var f *romeTCPFlow
	fresh := !fh.Resume
	if fresh {
		if errType := sess.acquireFlow(fh.ID); errType != "" {
			fail(errType)
			return
		}
		ctx, cancel := romeContext(r.Context(), sess)
		dest, errType := s.egress.dialTCP(ctx, a)
		cancel()
		if errType != "" {
			sess.releaseFlow()
			fail(errType)
			return
		}
		f = newRomeTCPFlow(sess, fh.ID, a.String(), dest)
		sess.mu.Lock()
		if sess.closed() {
			sess.mu.Unlock()
			_ = dest.Close()
			sess.releaseFlow()
			return
		}
		sess.tcp[fh.ID] = f
		sess.mu.Unlock()
		sess.flowOpened() // rome_quiet.go
		go f.pump()
	} else {
		sess.mu.Lock()
		f = sess.tcp[fh.ID]
		sess.mu.Unlock()
		if f == nil || f.target != a.String() {
			fail(rome.ErrTerminated)
			return
		}
	}
	recv, ok := f.resumePoint(fh.Offset)
	if !ok {
		fail(rome.ErrTerminated)
		return
	}
	attached := sync.OnceFunc(f.attachDone) // once its attach is over; the handler lives as long as the attachment
	defer attached()
	st := &romeFlowStream{ended: make(chan struct{}), conn: rc}
	w.Header().Set(rome.HeaderPad, rome.RandomPad(32))
	if !fresh {
		w.Header().Set(rome.HeaderFlow, rome.FlowHeader{ID: fh.ID, Offset: recv, Resume: true}.String())
	}
	giveUp := func() {
		if fresh {
			f.abort()
		}
	}
	if rc.carrier == romeQ {
		str := w.(http3.HTTPStreamer).HTTPStream()
		if fresh {
			rc.flowCopy(str) // a new flow's start, twice more when armed (core/rome/flowcopy); not a resumed one's
		}
		if exp.On(romeCoalesceExp) {
			str.SetDeferFrameHeaders(true) // coalesce-relay (rome_recover.go; quic-go patch 43)
		}
		romeReadAhead(str)
		st.w, st.halfClose = str, true
		st.pri = rc.budget.NewFlow(str.SetPriority) // interactive first (core/rome/sched); nil with sched off
		st.end = func(reset bool) {
			if reset {
				str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
				str.CancelRead(quic.StreamErrorCode(http3.ErrCodeConnectError))
				return
			}
			_ = str.Close()
		}
		w.WriteHeader(http.StatusOK)
		if http.NewResponseController(w).Flush() != nil {
			giveUp()
			return
		}
		_, ok := f.attach(st, fh.Offset)
		attached()
		if !ok {
			str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
			str.CancelRead(quic.StreamErrorCode(http3.ErrCodeConnectError))
			return
		}
		if up := s.earlyGate(rc, sess, str); !exp.On(romeInlineExp) || up != io.Reader(str) || !romeStartInline(f, st, str) {
			go f.uplink(st, up)
		}
		<-st.ended
		return
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Time{}) != nil || controller.SetWriteDeadline(time.Time{}) != nil {
		giveUp()
		return
	}
	var reset atomic.Bool
	st.w, st.halfClose = flushWriter{w, controller}, false
	st.end = func(r bool) {
		if r {
			reset.Store(true)
		}
		st.close()
	}
	w.WriteHeader(http.StatusOK)
	if controller.Flush() != nil {
		giveUp()
		return
	}
	_, ok = f.attach(st, fh.Offset)
	attached()
	if !ok {
		panic(http.ErrAbortHandler)
	}
	go f.uplink(st, r.Body)
	<-st.ended
	_ = r.Body.Close()
	if reset.Load() {
		panic(http.ErrAbortHandler)
	}
}

// pipeH3 copies between the destination and the flow's HTTP/3 stream.
func (s *RomeServer) pipeH3(w http.ResponseWriter, conn net.Conn, rc *romeConn, sess *romeSession) {
	str := w.(http3.HTTPStreamer).HTTPStream()
	rc.flowCopy(str) // the flow's start, twice more when armed (core/rome/flowcopy)
	w.Header().Set(rome.HeaderPad, rome.RandomPad(32))
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return
	}
	romeReadAhead(str)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // client to destination
		defer wg.Done()
		_, err := copyBuffered(conn, s.earlyGate(rc, sess, str), nil)
		if err == nil {
			romeCloseWrite(conn) // the client's FIN
			return
		}
		abortTCP(conn) // the client reset its stream
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeConnectError))
	}()
	// destination to client, interactive first (core/rome/sched): this goroutine is the stream's only writer
	down := romeSchedWriter{st: &romeFlowStream{pri: rc.budget.NewFlow(str.SetPriority)}, w: str}
	if _, err := copyBuffered(down, conn, sess.downlink); err == nil {
		_ = str.Close() // the destination's FIN; the client may still send (half-close)
	} else {
		// A reset, or the session ended: reset both directions, which also ends the copy above.
		str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeConnectError))
		abortTCP(conn)
	}
	wg.Wait()
}

// pipeH2 copies between the destination and the flow's HTTP/2 stream. net/http cannot end the response while the
// handler still reads the request body, so a FIN from the destination ends the whole stream: the client's half-close
// is carried, the destination's ends the flow (README, Cuven Rome).
func (s *RomeServer) pipeH2(w http.ResponseWriter, r *http.Request, conn net.Conn, sess *romeSession) {
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Time{}) != nil || controller.SetWriteDeadline(time.Time{}) != nil {
		return
	}
	w.Header().Set(rome.HeaderPad, rome.RandomPad(32))
	w.WriteHeader(http.StatusOK)
	if controller.Flush() != nil {
		return
	}
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		if _, err := copyBuffered(conn, r.Body, nil); err == nil {
			romeCloseWrite(conn)
		} else {
			abortTCP(conn)
		}
	}()
	_, err := copyBuffered(flushWriter{w, controller}, conn, sess.downlink)
	select {
	case <-upDone:
	default:
		_ = r.Body.Close()
	}
	if err != nil {
		// A reset from the destination, or the session ended: reset the stream (RST_STREAM) rather than end it.
		panic(http.ErrAbortHandler)
	}
}

type flushWriter struct {
	w http.ResponseWriter
	c *http.ResponseController
}

func (f flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if err == nil {
		err = f.c.Flush()
	}
	return n, err
}

// copyBuffered copies src to dst with a pooled buffer. Before each write it asks gate, when there is one, to let the
// bytes go (the session's downlink: rate limit and accounting). It returns nil at the end of src, as io.Copy does.
func copyBuffered(dst io.Writer, src io.Reader, gate func(int) bool) (int64, error) {
	bp := romeBuffers.Get().(*[]byte)
	defer romeBuffers.Put(bp)
	buf := *bp
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if gate != nil && !gate(n) {
				return total, errors.New("Rome session ended")
			}
			written, werr := dst.Write(buf[:n])
			total += int64(written)
			if werr != nil {
				return total, werr
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func romeCloseWrite(conn net.Conn) {
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
		return
	}
	_ = conn.Close()
}

// abortTCP resets a TCP connection instead of closing it cleanly.
func abortTCP(conn net.Conn) {
	if c, ok := conn.(*net.TCPConn); ok {
		_ = c.SetLinger(0)
	}
	_ = conn.Close()
}
