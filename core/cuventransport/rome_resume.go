package cuventransport

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/idletick"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/rome/sched"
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
	chunks    romeChunks // Downlink bytes from offset acked on.
	acked     uint64     // The client's downlink offset: everything before it arrived.
	read      uint64     // Downlink bytes read from the destination.
	resumable bool
	destEnd   int // 0 open, 1 the destination's FIN, 2 a reset or read error
	out       *romeFlowStream
	gen       int
	recv      uint64 // Uplink bytes written to the destination.
	reported  uint64 // recv as last sent in ROME_FLOW_ACK.
	upEnd     bool   // The client's FIN reached the destination.
	finished  bool   // The current stream carried the destination's end.
	lingering bool   // Both directions ended; the slot and the destination were released (maybeDone).
	attaching int    // Requests between resumePoint and the end of their attach (serveResumableFlow).
	swept     bool   // The resumed session's sweep closed the flow: it no longer attaches.
	upGen     int    // The attachment whose uplink bytes count: resumePoint fixes the reported offset for the next one.
	done      bool
	slotFreed bool // Guarded by sess.mu: the flow no longer counts against the session's flow limit.

	// progress is when the flow last finished on a stream or the client's acknowledgement last moved; release is the
	// timer of releaseIfSilent (maybeDone). Guarded by mu.
	progress time.Time
	release  *time.Timer

	wmu  sync.Mutex // Serializes writes to the current stream and sent.
	sent uint64     // Downlink bytes written to the current stream, as an offset.
	umu  sync.Mutex // Serializes writes to the destination across attachments; before mu.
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
	// pri is the stream's place among the connection's flows (core/rome/sched, carrier Q); nil: not scheduled.
	// The flow's write lock guards it.
	pri *sched.Flow
}

// romeSchedWriter writes a flow that is not resumable through writeSched.
type romeSchedWriter struct {
	st *romeFlowStream
	w  io.Writer
}

func (s romeSchedWriter) Write(b []byte) (int, error) {
	if err := s.st.writeSched(s.w.Write, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// writeSched writes data to the stream with write, cut at the scheduling classes' bounds so that each part leaves
// with its class's urgency. The flow's write lock is held.
func (st *romeFlowStream) writeSched(write func([]byte) (int, error), data []byte) error {
	if st.pri == nil {
		_, err := write(data)
		return err
	}
	for len(data) > 0 {
		n := st.pri.Chunk(len(data))
		st.pri.Before(n)
		_, err := write(data[:n])
		st.pri.Done()
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (st *romeFlowStream) close() { st.once.Do(func() { close(st.ended) }) }

func newRomeTCPFlow(sess *romeSession, id uint64, target string, dest net.Conn) *romeTCPFlow {
	f := &romeTCPFlow{id: id, sess: sess, dest: dest, target: target, limit: sess.srv.opts.ResumeBuffer, resumable: true}
	f.chunks.kept = exp.On(romeKeptWriteExp)
	f.cond = sync.NewCond(&f.mu)
	return f
}

// resumePoint checks that the flow can resume from the client's downlink offset and returns the uplink offset to
// report (rome-flow: o=). From here the uplink counts only on the next attachment: bytes an earlier stream yields
// later, the client sends again (§6.5). The caller calls attachDone once its attach is over, whatever its outcome.
func (f *romeTCPFlow) resumePoint(from uint64) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.done || f.swept || from > f.read || from < f.acked || (from < f.read && !f.resumable) {
		return 0, false
	}
	f.attaching++
	f.upGen = f.gen + 1
	return f.recv, true
}

// attachDone ends what resumePoint began.
func (f *romeTCPFlow) attachDone() {
	f.mu.Lock()
	f.attaching--
	f.mu.Unlock()
}

// attach makes st the flow's stream, resending from offset from (the client's received bytes), and returns the
// uplink offset the client resends from. It fails when the flow can no longer resume from there.
func (f *romeTCPFlow) attach(st *romeFlowStream, from uint64) (uint64, bool) {
	f.wmu.Lock()
	f.mu.Lock()
	// A client resuming from the last byte has every byte but not the destination's end, which the new stream carries.
	if f.done || f.swept || from > f.read || from < f.acked || (from < f.read && !f.resumable) {
		f.mu.Unlock()
		f.wmu.Unlock()
		return 0, false
	}
	if f.resumable {
		f.trimLocked(from - f.acked)
	}
	f.acked = from
	if old := f.out; old != nil {
		old.close()
	}
	f.gen++
	st.gen = f.gen
	f.out = st
	f.finished = false // this stream has not carried the destination's end, whatever an earlier one did
	f.sent = from
	resend := f.chunks.bytes()
	destEnd := f.destEnd
	recv := f.recv
	f.mu.Unlock()
	f.cond.Broadcast()
	if len(resend) > 0 {
		if err := st.writeSched(st.w.Write, resend); err != nil {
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
// while the flow is resumable. It runs for the flow's life. A resumable flow reads straight into its resume buffer
// (romeChunks), so keeping the bytes costs no copy.
func (f *romeTCPFlow) pump() {
	var scratch *[]byte // the pump's own buffer once the flow is not resumable
	defer func() {
		if scratch != nil {
			romePutChunk(scratch)
		}
	}()
	bulkOK, bulk := exp.On(romeBulkReadExp), false // bulk: the last read was large (bulkread-relay)
	for {
		f.mu.Lock()
		for f.out == nil && !f.done && (!f.resumable || f.chunks.n >= f.limit || !f.sess.bufferRoom()) {
			f.cond.Wait() // detached with a full buffer, or the session's or server's: wait for the resume (or the end)
		}
		if f.done {
			f.mu.Unlock()
			return
		}
		keep := f.resumable
		var dst []byte
		if keep {
			dst = f.chunks.space(bulk)
		} else {
			if scratch != nil && (cap(*scratch) == romeBulkBuffer) != bulk {
				romePutChunk(scratch)
				scratch = nil
			}
			if scratch == nil {
				scratch = romeGetChunk(bulk)
			}
			dst = (*scratch)[:cap(*scratch)]
		}
		f.mu.Unlock()
		n, err := f.dest.Read(dst)
		bulk = bulkOK && (n == len(dst) || n >= romeCopyBuffer)
		if n > 0 {
			if !f.sess.downlink(n) {
				return
			}
			f.mu.Lock()
			off := f.read
			f.read += uint64(n)
			if keep && f.resumable && !f.done {
				f.keepLocked(n)
			}
			st := f.out
			// Read under f.mu: the flow's end rewrites the chunk list (romeChunks.drop), this field with it.
			kept := keep && f.chunks.kept
			f.mu.Unlock()
			if st != nil {
				f.writeAt(st, off, dst[:n], kept)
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
func (f *romeTCPFlow) writeAt(st *romeFlowStream, off uint64, data []byte, kept bool) {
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
	write := st.w.Write
	if k, ok := st.w.(interface{ WriteKept([]byte) (int, error) }); ok && kept {
		write = k.WriteKept // keptwrite-relay: the stream's frames hold the resume buffer's bytes
	}
	if err := st.writeSched(write, data); err != nil {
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
		if n > 0 && !f.upWrite(st, buf[:n]) {
			return
		}
		if err != nil {
			f.upFinish(st, err)
			return
		}
	}
}

// upCount counts n uplink bytes of st as received; the caller holds f.umu. ok is false when st's bytes no longer
// count (a resume took the offset before them: the client sends them again); due asks for a ROME_FLOW_ACK.
func (f *romeTCPFlow) upCount(st *romeFlowStream, n int) (ok, due bool) {
	// Counted as received when taken off the stream (§6.5), so a resume during a slow write to the destination
	// reports them; f.umu keeps the destination's writes in order across attachments.
	f.mu.Lock()
	ok = st.gen == f.upGen && !f.done
	if ok {
		f.recv += uint64(n)
	}
	due = f.recv-f.reported >= romeAckThreshold()
	f.mu.Unlock()
	return ok, due
}

// upWrite writes uplink bytes of st to the destination; false when the uplink is over.
func (f *romeTCPFlow) upWrite(st *romeFlowStream, p []byte) bool {
	f.umu.Lock()
	ok, due := f.upCount(st, len(p))
	if !ok {
		f.umu.Unlock()
		return false
	}
	_, werr := f.dest.Write(p)
	f.umu.Unlock()
	if werr != nil {
		f.abort()
		return false
	}
	if due {
		f.sess.requestAck()
	}
	return true
}

// upFinish ends st's uplink on its stream's error: the client's FIN (io.EOF) or a failed stream.
func (f *romeTCPFlow) upFinish(st *romeFlowStream, err error) {
	if err == io.EOF {
		f.umu.Lock()
		f.mu.Lock()
		ok := st.gen == f.upGen && !f.done
		if ok {
			f.upEnd = true
		}
		f.mu.Unlock()
		if ok {
			romeCloseWrite(f.dest)
		}
		f.umu.Unlock()
		if ok {
			f.sess.requestAck()
			f.maybeDone()
		}
		return
	}
	select {
	case <-st.ended:
		// This side ended the attachment: on HTTP/2 the destination's end closes the request body. The flow
		// is finished or elsewhere, not lost.
	default:
		f.lost(st)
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
			f.trimLocked(off - f.acked)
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
// resume anyway). A flow that finished both ways on its stream and waits only for the client's last ROME_FLOW_ACK
// no longer counts against the session's flow limit and has its destination closed at once; it keeps only its buffer,
// as long as a resume could need it (releaseIfSilent).
func (f *romeTCPFlow) maybeDone() {
	f.mu.Lock()
	both := f.upEnd && f.finished
	complete := both && (f.acked >= f.read || !f.resumable)
	waiting := both && !complete && !f.done
	first := waiting && !f.lingering
	if first {
		f.lingering = true
	}
	if waiting && f.release == nil {
		f.release = time.AfterFunc(f.sess.srv.opts.finishLinger, f.releaseIfSilent)
	}
	f.mu.Unlock()
	if complete {
		f.end(false)
		return
	}
	if first {
		if !f.sess.releaseSlot(f) {
			// The session already keeps as many finished flows as it may have open ones: this one is not kept for
			// a resume, so lingering flows (each holding at least one pooled buffer) stay bounded in real memory.
			f.end(false)
			return
		}
		_ = f.dest.Close() // nothing more to read or write
	}
}

// releaseIfSilent ends a flow that has finished both ways on its stream and whose client has acknowledged nothing
// more for finishLinger, while the session stayed on that stream's connection. The linger is longer than the QUIC
// idle timeout, so a connection that stopped working meanwhile has been found dead and the session detached: the
// client is there and does not take the bytes. A resume would need them only if the client then lost its connection
// before taking them, which is what this gives up. A client still taking them acknowledges as it goes (every 250 ms at
// the latest), which moves progress and puts the end off; a flow resumed on another stream since is checked again once
// that stream finishes (maybeDone); a detached flow waits for the resume, or for the grace's end or the resumed
// session's sweep.
func (f *romeTCPFlow) releaseIfSilent() {
	linger := f.sess.srv.opts.finishLinger
	f.mu.Lock()
	if f.done || !f.upEnd || !f.finished {
		f.release = nil
		f.mu.Unlock()
		return
	}
	st, wait := f.out, linger-time.Since(f.progress)
	if wait > 0 {
		f.release.Reset(wait)
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	if st == nil || f.sess.connection() != st.conn {
		// Detached or moved: the flow waits for the resume, the session's grace or the resumed session's sweep
		// (§8.2), and is checked again a linger later.
		f.mu.Lock()
		if !f.done {
			f.release.Reset(linger)
		}
		f.mu.Unlock()
		return
	}
	f.end(false)
}

// keepLocked keeps the n bytes the pump just read into f.chunks.space; f.mu is held. On a live stream, a flow that
// would go over its own buffer or the session's or server's bound stops being resumable and keeps its speed. A
// detached flow keeps them: its reads wait for room (pump), so it goes over by at most one read.
func (f *romeTCPFlow) keepLocked(n int) {
	attached := f.out != nil
	if attached && (f.chunks.n+n > f.limit || !f.sess.takeBuffer(n, false)) {
		f.sess.giveBuffer(f.chunks.n)
		f.resumable = false
		f.chunks.drop() // the last buffer, holding the bytes just read, is the pump's until it has written them
		return
	}
	if !attached {
		f.sess.takeBuffer(n, true)
	}
	f.chunks.grow(n)
}

// trimLocked drops the first n buffered bytes, which the client has; f.mu is held.
func (f *romeTCPFlow) trimLocked(n uint64) {
	f.chunks.trim(int(n))
	f.sess.giveBuffer(int(n))
}

// romeChunks is a flow's resume buffer: the downlink bytes the client has not acknowledged, kept in the pooled
// buffers (romeBuffers) the pump read them into, so that keeping them costs no copy, allocation or clearing. The
// flow's mu guards it. Only the pump adds bytes, and only into the last buffer, which therefore never goes back to the
// pool from here: the pump may be reading into it. A buffer before it goes back once the client has all its bytes.
type romeChunks struct {
	list []*[]byte // each holds bytes in [0, len); the first from head on
	head int
	n    int // bytes kept
	// kept (keptwrite-relay): the buffers were written with WriteKept, so the QUIC stream's frames may still hold
	// them after the client acknowledged their bytes. They are fresh allocations and never go back to the pool: the
	// garbage collector frees each once neither the flow nor the stream holds it.
	kept bool
}

// romeChunkMinRead is the least free room in the last buffer worth reading into; below it the pump takes a new one.
const romeChunkMinRead = 4 << 10

// space returns room to read into after the last kept byte, in a new buffer of romeBulkBuffer bytes when bulk and
// one is needed. The caller reads into it and then calls grow, or leaves it unused.
func (c *romeChunks) space(bulk bool) []byte {
	if k := len(c.list); k > 0 {
		if last := *c.list[k-1]; cap(last)-len(last) >= romeChunkMinRead {
			return last[len(last):cap(last)]
		}
	}
	var bp *[]byte
	if c.kept {
		b := make([]byte, 0, romeChunkSize(bulk))
		bp = &b
	} else {
		bp = romeGetChunk(bulk)
		*bp = (*bp)[:0]
	}
	c.list = append(c.list, bp)
	return (*bp)[:cap(*bp)]
}

// grow keeps n bytes read into the room space returned.
func (c *romeChunks) grow(n int) {
	last := c.list[len(c.list)-1]
	*last = (*last)[:len(*last)+n]
	c.n += n
}

// trim drops the first n kept bytes.
func (c *romeChunks) trim(n int) {
	c.n -= n
	for n > 0 {
		avail := len(*c.list[0]) - c.head
		if n < avail || len(c.list) == 1 {
			c.head += n
			return
		}
		n -= avail
		if !c.kept {
			romePutChunk(c.list[0])
		}
		c.list[0] = nil
		c.list = c.list[1:]
		c.head = 0
	}
}

// bytes returns a copy of the kept bytes.
func (c *romeChunks) bytes() []byte {
	out := make([]byte, 0, c.n)
	for i, bp := range c.list {
		b := *bp
		if i == 0 {
			b = b[c.head:]
		}
		out = append(out, b...)
	}
	return out
}

// drop forgets every kept byte. The buffers go back to the pool except the last, which the pump may still be using;
// the garbage collector takes it.
func (c *romeChunks) drop() {
	for i := 0; i+1 < len(c.list) && !c.kept; i++ {
		romePutChunk(c.list[i])
	}
	*c = romeChunks{kept: c.kept}
}

// romeChunkSize is a downlink buffer's size: romeBulkBuffer when bulk, else romeCopyBuffer.
func romeChunkSize(bulk bool) int {
	if bulk {
		return romeBulkBuffer
	}
	return romeCopyBuffer
}

// keptwrite-relay (rome-cpu2): a resumable carrier Q flow writes its downlink to the stream with WriteKept (quic-go
// patch 56), so the STREAM frames in flight hold slices of the resume buffer instead of copies. The bytes the
// client has not acknowledged were kept twice, once in the resume buffer and once in the frames awaiting their QUIC
// ACK; now once, and the copy into the frames is gone. The resume buffer's buffers are then fresh allocations that
// the garbage collector frees (romeChunks.kept). The bytes on the wire are unchanged.
const romeKeptWriteExp = "keptwrite-relay"

// romeGetChunk takes a downlink buffer: romeBulkBuffer bytes when bulk, else romeCopyBuffer.
func romeGetChunk(bulk bool) *[]byte {
	if bulk {
		return romeBulkBuffers.Get().(*[]byte)
	}
	return romeBuffers.Get().(*[]byte)
}

// romePutChunk returns a buffer to its pool (romeBuffers or romeBulkBuffers, by its size) at its full length, as the
// pools' other users take them.
func romePutChunk(bp *[]byte) {
	*bp = (*bp)[:cap(*bp)]
	if cap(*bp) == romeBulkBuffer {
		romeBulkBuffers.Put(bp)
		return
	}
	romeBuffers.Put(bp)
}

// bulkread-relay (rome-cpu2; built in, core/rome/exp): a flow's downlink is read from the destination into 128 KiB
// buffers instead of 32 KiB while its reads come back large (a read that fills its room or returns at least
// romeCopyBuffer bytes); a smaller read goes back to 32 KiB buffers, so an idle or interactive flow keeps the small
// ones. Each read is one http3 DATA frame and one wakeup of the QUIC connection's goroutine (and one of the pump
// when the packer has taken it): at max download a quarter of the reads and handoffs per byte. The bytes, the resume
// buffer's bound and what is acknowledged are unchanged.
const romeBulkReadExp = "bulkread-relay"

// romeBulkBuffer is a bulk read's buffer size (bulkread-relay).
const romeBulkBuffer = 128 << 10

var romeBulkBuffers = sync.Pool{New: func() any { b := make([]byte, romeBulkBuffer); return &b }}

// romeBudget is a bound on resume buffer bytes, shared by flows.
type romeBudget struct {
	limit int64
	used  atomic.Int64
}

// take reserves n bytes; it fails when they do not fit, unless force.
func (b *romeBudget) take(n int, force bool) bool {
	for {
		u := b.used.Load()
		if !force && u+int64(n) > b.limit {
			return false
		}
		if b.used.CompareAndSwap(u, u+int64(n)) {
			return true
		}
	}
}

func (b *romeBudget) give(n int) { b.used.Add(-int64(n)) }

func (b *romeBudget) room() bool { return b.used.Load() < b.limit }

// takeBuffer reserves n resume buffer bytes from the session's bound and the server's.
func (s *romeSession) takeBuffer(n int, force bool) bool {
	if !s.budget.take(n, force) {
		return false
	}
	if !s.srv.budget.take(n, force) {
		s.budget.give(n)
		return false
	}
	return true
}

func (s *romeSession) giveBuffer(n int) {
	if n > 0 {
		s.budget.give(n)
		s.srv.budget.give(n)
	}
}

// bufferRoom reports whether the session's and the server's bounds have room.
func (s *romeSession) bufferRoom() bool { return s.budget.room() && s.srv.budget.room() }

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
	f.sess.giveBuffer(f.chunks.n)
	f.chunks.drop()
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
//
// Its clock is the 250 ms grid of the ticker it had (idletick.Grid). With quiet timers (rome_quiet.go) a session
// without a TCP flow holds no timer: there is nothing to acknowledge until one opens, and the first flow brings
// back the grid's next tick, so an acknowledgement leaves when the ticker would have sent it.
func (s *romeSession) acknowledge(done <-chan struct{}) {
	grid := idletick.NewGrid(romeAckTick, &romeAckFires)
	defer grid.Stop()
	quiet := exp.On(expQuietRelay)
	parked := false
	for {
		select {
		case <-done:
			return
		case <-grid.C():
			grid.Fired()
			grid.Next()
		case <-s.ackNow:
		case <-s.ackFlows:
			if parked {
				parked = false
				grid.Next()
			}
			continue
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
		switch {
		case quiet && len(flows) == 0 && !parked:
			parked = true
			grid.Park()
		case parked && len(flows) > 0:
			parked = false
			grid.Next()
		}
	}
}

// removeTCP forgets an ended flow and frees its slot.
func (s *romeSession) removeTCP(f *romeTCPFlow) {
	s.mu.Lock()
	if s.tcp[f.id] == f {
		delete(s.tcp, f.id)
		if !f.slotFreed {
			f.slotFreed = true
			s.flows--
		} else {
			s.lingering-- // releaseSlot moved it from the open flows to the lingering ones
		}
	}
	s.mu.Unlock()
}

// releaseSlot frees a finished flow's slot of the session's flow limit while the flow waits for its last
// acknowledgement; its ID stays taken. Lingering flows are bounded like open ones (the user's flow limit): it reports
// false, freeing nothing, when the session already keeps that many, and the caller then ends the flow.
func (s *romeSession) releaseSlot(f *romeTCPFlow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tcp[f.id] != f || f.slotFreed {
		return true
	}
	if s.lingering >= s.user.flows {
		return false
	}
	f.slotFreed = true
	s.flows--
	s.lingering++
	return true
}
