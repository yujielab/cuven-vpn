package cuventransport

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// romeLostWait is how long a flow whose stream failed waits to learn whether its session lost the connection (and
// the flow should wait for a resume) or the client reset just this flow (and the destination should be reset too).
const romeLostWait = 2 * time.Second

// romeAckEvery asks for a ROME_FLOW_ACK once this many uplink bytes arrived unacknowledged (§6.5).
const romeAckEvery = 64 << 10

// romeTCPFlow is a resumable TCP flow (ROME-v1 §6.5). Its destination connection outlives the client's streams
// while the session can resume. Downlink bytes the client has not acknowledged are kept, up to the resume buffer,
// so that a new stream carries on from the offset the client reports; uplink bytes are counted, acknowledged in
// ROME_FLOW_ACK and reported on a resume. A sender that outruns its buffer keeps sending: the flow then stops being
// resumable, it is never slowed down (speed first).
type romeTCPFlow struct {
	id     uint64
	sess   *romeSession
	dest   net.Conn
	target string
	limit  int

	mu        sync.Mutex
	cond      *sync.Cond
	buf       []byte // Downlink bytes from offset acked on.
	acked     uint64 // The client's downlink offset: everything before it arrived.
	read      uint64 // Downlink bytes read from the destination.
	resumable bool
	destEnd   int // 0 open, 1 the destination's FIN, 2 a reset or read error
	out       *romeFlowStream
	gen       int
	recv      uint64 // Uplink bytes written to the destination.
	reported  uint64 // recv as last sent in ROME_FLOW_ACK.
	upEnd     bool   // The client's FIN reached the destination.
	finished  bool   // The current stream carried the destination's end.
	done      bool

	// progress is when the flow last finished on a stream or the client's acknowledgement last moved; release is the
	// timer of releaseIfSilent (maybeDone).
	progress time.Time
	release  *time.Timer

	wmu  sync.Mutex // Serializes writes to the current stream and sent.
	sent uint64     // Downlink bytes written to the current stream, as an offset.
}

// romeFlowStream is one attachment of a flow: a client stream's two directions.
type romeFlowStream struct {
	w io.Writer
	// halfClose: the stream can carry the client's bytes after the destination's FIN (HTTP/3). An HTTP/2 stream
	// ends both ways with the response, so the destination's FIN ends the flow's uplink too.
	halfClose bool
	// end finishes the stream's downlink: with reset false a FIN, else a reset of both directions. It is called once,
	// with the flow's write lock held.
	end   func(reset bool)
	ended chan struct{} // Closed when the attachment ends.
	once  sync.Once
	gen   int
	conn  *romeConn // The connection the stream belongs to.
}

func (st *romeFlowStream) close() { st.once.Do(func() { close(st.ended) }) }

func newRomeTCPFlow(sess *romeSession, id uint64, target string, dest net.Conn) *romeTCPFlow {
	f := &romeTCPFlow{id: id, sess: sess, dest: dest, target: target, limit: sess.srv.opts.ResumeBuffer, resumable: true}
	f.cond = sync.NewCond(&f.mu)
	return f
}

// resumePoint checks that the flow can resume from the client's downlink offset and returns the uplink offset to
// report (rome-flow: o=).
func (f *romeTCPFlow) resumePoint(from uint64) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.done || from > f.read || from < f.acked || (from < f.read && !f.resumable) {
		return 0, false
	}
	return f.recv, true
}

// attach makes st the flow's stream, resending from offset from (the client's received bytes), and returns the
// uplink offset the client resends from. It fails when the flow can no longer resume from there.
func (f *romeTCPFlow) attach(st *romeFlowStream, from uint64) (uint64, bool) {
	f.wmu.Lock()
	f.mu.Lock()
	if f.done || from > f.read || from < f.acked || (from < f.read && !f.resumable) || f.finished && from == f.read {
		f.mu.Unlock()
		f.wmu.Unlock()
		return 0, false
	}
	f.buf = f.buf[from-f.acked:]
	f.acked = from
	if old := f.out; old != nil {
		old.close()
	}
	f.gen++
	st.gen = f.gen
	f.out = st
	f.finished = false // this stream has not carried the destination's end, whatever an earlier one did
	f.sent = from
	resend := append([]byte(nil), f.buf...)
	destEnd := f.destEnd
	recv := f.recv
	f.mu.Unlock()
	f.cond.Broadcast()
	if len(resend) > 0 {
		if _, err := st.w.Write(resend); err != nil {
			f.wmu.Unlock()
			go f.lost(st)
			return recv, true
		}
		f.sent = from + uint64(len(resend))
	}
	if destEnd != 0 {
		f.finishLocked(st, destEnd == 2)
	}
	f.wmu.Unlock()
	f.maybeDone()
	return recv, true
}

// finishLocked carries the destination's end on st; f.wmu is held, and the caller runs maybeDone after releasing
// it.
func (f *romeTCPFlow) finishLocked(st *romeFlowStream, reset bool) {
	f.mu.Lock()
	if f.out != st || f.finished {
		f.mu.Unlock()
		return
	}
	f.finished = true
	f.progress = time.Now()
	if !st.halfClose {
		f.upEnd = true // the response's end ends the request too
	}
	f.mu.Unlock()
	if !st.halfClose {
		romeCloseWrite(f.dest)
	}
	st.end(reset)
}

// pump copies the destination's bytes to the client's current stream, keeping what the client has not acknowledged
// while the flow is resumable. It runs for the flow's life.
func (f *romeTCPFlow) pump() {
	bp := romeBuffers.Get().(*[]byte)
	defer romeBuffers.Put(bp)
	buf := *bp
	for {
		f.mu.Lock()
		for f.out == nil && !f.done && (!f.resumable || len(f.buf) >= f.limit) {
			f.cond.Wait() // detached with a full buffer: wait for the resume (or the end)
		}
		if f.done {
			f.mu.Unlock()
			return
		}
		f.mu.Unlock()
		n, err := f.dest.Read(buf)
		if n > 0 {
			if !f.sess.downlink(n) {
				return
			}
			f.mu.Lock()
			off := f.read
			f.read += uint64(n)
			if f.resumable {
				if len(f.buf)+n > f.limit && f.out != nil {
					f.resumable, f.buf = false, nil // outrun: keep the speed, give up resumability
				} else {
					f.buf = append(f.buf, buf[:n]...)
				}
			}
			st := f.out
			f.mu.Unlock()
			if st != nil {
				f.writeAt(st, off, buf[:n])
			}
		}
		if err != nil {
			f.mu.Lock()
			f.destEnd = 1
			if err != io.EOF {
				f.destEnd = 2
			}
			st := f.out
			f.mu.Unlock()
			if st != nil {
				f.wmu.Lock()
				// Only when everything read so far went out on this stream (otherwise attach carries the end).
				if f.sent == f.readOffset() {
					f.finishLocked(st, f.destEnd == 2)
				}
				f.wmu.Unlock()
			}
			f.maybeDone()
			return
		}
	}
}

func (f *romeTCPFlow) readOffset() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.read
}

// writeAt writes bytes at offset off to st, skipping what an attach already resent.
func (f *romeTCPFlow) writeAt(st *romeFlowStream, off uint64, data []byte) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	f.mu.Lock()
	current := f.out == st
	f.mu.Unlock()
	if !current {
		return
	}
	if f.sent > off {
		skip := f.sent - off
		if skip >= uint64(len(data)) {
			return
		}
		data, off = data[skip:], off+skip
	}
	if _, err := st.w.Write(data); err != nil {
		go f.lost(st)
		return
	}
	f.sent = off + uint64(len(data))
}

// uplink copies the client's stream to the destination for one attachment.
func (f *romeTCPFlow) uplink(st *romeFlowStream, r io.Reader) {
	bp := romeBuffers.Get().(*[]byte)
	defer romeBuffers.Put(bp)
	buf := *bp
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := f.dest.Write(buf[:n]); werr != nil {
				f.abort()
				return
			}
			f.mu.Lock()
			f.recv += uint64(n)
			due := f.recv-f.reported >= romeAckEvery
			f.mu.Unlock()
			if due {
				f.sess.requestAck()
			}
		}
		if err == io.EOF {
			romeCloseWrite(f.dest)
			f.mu.Lock()
			f.upEnd = true
			f.mu.Unlock()
			f.sess.requestAck()
			f.maybeDone()
			return
		}
		if err != nil {
			f.lost(st)
			return
		}
	}
}

// lost handles a failed stream: if the session lost its connection within romeLostWait the flow waits for a
// resume; otherwise the client reset the flow, and so is the destination.
func (f *romeTCPFlow) lost(st *romeFlowStream) {
	f.mu.Lock()
	current := f.out == st
	resumable := f.resumable
	f.mu.Unlock()
	if !current {
		return
	}
	deadline := time.Now().Add(romeLostWait)
	for {
		if f.sess.closed() || time.Now().After(deadline) {
			f.abort()
			return
		}
		if f.sess.connection() != st.conn {
			// The session lost the stream's connection, or moved to another one: wait for the resume.
			if resumable {
				f.detach(st)
			} else {
				f.abort()
			}
			return
		}
		select {
		case <-f.sess.detachedSignal():
		case <-f.sess.done:
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// detach leaves the flow without a stream until a resume.
func (f *romeTCPFlow) detach(st *romeFlowStream) {
	f.wmu.Lock()
	f.mu.Lock()
	if f.out == st {
		f.out = nil
	}
	f.mu.Unlock()
	f.wmu.Unlock()
	st.close()
	f.cond.Broadcast()
}

// ack applies a ROME_FLOW_ACK entry: the client received the downlink up to off.
func (f *romeTCPFlow) ack(off uint64) {
	f.mu.Lock()
	if off > f.acked && off <= f.read {
		if f.resumable {
			f.buf = f.buf[off-f.acked:]
		}
		f.acked = off
		f.progress = time.Now()
	}
	f.mu.Unlock()
	f.cond.Broadcast()
	f.maybeDone()
}

// takeAck returns the uplink offset to acknowledge, if it moved since the last ROME_FLOW_ACK.
func (f *romeTCPFlow) takeAck() (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recv == f.reported {
		return 0, false
	}
	f.reported = f.recv
	return f.recv, true
}

// maybeDone ends the flow once both directions ended and the client has every downlink byte (or the flow cannot
// resume anyway).
func (f *romeTCPFlow) maybeDone() {
	f.mu.Lock()
	complete := f.upEnd && f.finished && (f.acked >= f.read || !f.resumable)
	if !complete && f.upEnd && f.finished && !f.done && f.release == nil {
		// Only the client's last acknowledgement is missing. A client that drops the flow without sending it would
		// otherwise pin the destination connection, the buffer and a slot of the user's flow limit until the session
		// ends.
		f.release = time.AfterFunc(f.sess.srv.opts.ResumeGrace, f.releaseIfSilent)
	}
	f.mu.Unlock()
	if complete {
		f.end(false)
	}
}

// releaseIfSilent ends a flow that has finished both ways on its stream and whose client has acknowledged nothing
// more for the resume grace, while the session stayed on that stream's connection. A resume needs the kept bytes
// only if the client loses the connection before it has them: a client that is still taking them acknowledges as it
// goes (every 250 ms at the latest), which moves progress and puts the release off; a session whose connection was
// lost or replaced in the meantime keeps the flow (the grace timer or the resume decides). What this gives up: a
// client that holds the last bytes unread for longer than the grace, acknowledging nothing, and loses its connection
// after that.
func (f *romeTCPFlow) releaseIfSilent() {
	grace := f.sess.srv.opts.ResumeGrace
	f.mu.Lock()
	if f.done || !f.upEnd || !f.finished {
		f.release = nil // resumed on another stream meanwhile: maybeDone arms it again when that one finishes
		f.mu.Unlock()
		return
	}
	st, wait := f.out, grace-time.Since(f.progress)
	if wait > 0 {
		f.release.Reset(wait)
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	if st == nil || f.sess.connection() != st.conn {
		f.mu.Lock()
		f.release = nil
		f.mu.Unlock()
		return // detached or moved: the flow waits for the resume, or ends with the session
	}
	f.end(false)
}

// abort resets the destination and the current stream.
func (f *romeTCPFlow) abort() { f.end(true) }

func (f *romeTCPFlow) end(reset bool) {
	f.mu.Lock()
	if f.done {
		f.mu.Unlock()
		return
	}
	f.done = true
	if f.release != nil {
		f.release.Stop()
	}
	st := f.out
	f.out = nil
	f.buf = nil
	f.mu.Unlock()
	f.cond.Broadcast()
	if reset {
		abortTCP(f.dest)
	} else {
		_ = f.dest.Close()
	}
	if st != nil {
		f.wmu.Lock()
		if reset {
			st.end(true)
		}
		f.wmu.Unlock()
		st.close()
	}
	f.sess.removeTCP(f)
}

// requestAck asks the session's acknowledger to send ROME_FLOW_ACK soon.
func (s *romeSession) requestAck() {
	select {
	case s.ackNow <- struct{}{}:
	default:
	}
}

// acknowledge sends the session's ROME_FLOW_ACK capsules: every 250 ms, and when a flow asks.
func (s *romeSession) acknowledge(done <-chan struct{}) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
		case <-s.ackNow:
		}
		s.mu.Lock()
		flows := make([]*romeTCPFlow, 0, len(s.tcp))
		for _, f := range s.tcp {
			flows = append(flows, f)
		}
		s.mu.Unlock()
		var acks []rome.FlowAck
		for _, f := range flows {
			if off, ok := f.takeAck(); ok {
				acks = append(acks, rome.FlowAck{FlowID: f.id, Received: off})
			}
		}
		if len(acks) > 0 {
			if c := s.controlStream(); c == nil || c.send(rome.AppendFlowAcks(nil, acks)) != nil {
				return
			}
		}
	}
}

// removeTCP forgets an ended flow and frees its slot.
func (s *romeSession) removeTCP(f *romeTCPFlow) {
	s.mu.Lock()
	present := s.tcp[f.id] == f
	if present {
		delete(s.tcp, f.id)
		s.flows--
	}
	s.mu.Unlock()
}
