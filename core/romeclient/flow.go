package romeclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// TCP flows (ROME-v1 §6), lifted from cuven-rome-labclient's flow.go. The lab client pumped a local socket; here
// the flow is the net.Conn core/tunnel copies the device's connection into: Write is the uplink, Read the downlink,
// CloseWrite the device's FIN. Every flow is requested resumable; whether it stays resumable is the resume buffer's
// (S1) decision, and the stub keeps nothing, so until S1 lands a lost connection resets the flows.

const ackEvery = 64 << 10 // downlink growth that sends a ROME_FLOW_ACK at once (spec §6.5)

// flowAckEvery is ackEvery, or the experiment ack-every=KiB's value (64 to 16384; off by default): a bulk download
// sends a ROME_FLOW_ACK (one ack-eliciting packet, which the relay must take, parse and acknowledge) per that much
// downlink, so a larger value costs the relay less CPU per GB and keeps more unacknowledged bytes in its resume
// buffer (at most the larger of the value and what arrives in one supervise tick, 250 ms).
func flowAckEvery() uint64 {
	v, ok := exp.Value("ack-every")
	if !ok {
		return ackEvery
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 64 && n <= 16384 {
		return uint64(n) << 10
	}
	return ackEvery
}

var errFlowFailed = errors.New("romeclient: flow reset")

// flow is one TCP flow.
type flow struct {
	s         *Session
	resumeGen uint64 // f.mu; each reattach's resume (R3: a stale one never installs itself)
	id        uint64
	target    string
	buf       resumeBuffer

	wmu sync.Mutex // writes to the current stream: Write and a resume's resend
	mu  sync.Mutex
	cnd *sync.Cond

	str      Stream
	att      *attachment
	writable bool // Write may write to str
	readable bool // Read may read str (its 200 arrived)
	recv     uint64
	ackedOut uint64
	wrote    uint64 // uplink offset written to str
	sent     uint64 // uplink bytes taken from the device
	upEOF    bool
	downEOF  bool
	failed   error
	finished bool
	answered bool // a 200 arrived on one of the flow's streams (recover-fresh)
	// R18 experiments (pipeline.go). hello: how many of the uplink's first bytes are a TLS ClientHello (0: none, or
	// nothing sent yet). restartStr: the stream of a restart, whose 200 makes the flow readable as its first stream's does.
	hello      int
	restartStr Stream
}

// OpenTCP opens a resumable TCP flow to address ("ip:port"; spec §6.1). The request goes out at once; with DialFirst
// OpenTCP returns after the 200 (and an error for any refusal, which the netstack turns into a reset), otherwise at
// once, and the device's first bytes follow the request as optimistic data (spec §6.2).
func (s *Session) OpenTCP(ctx context.Context, address string) (net.Conn, error) {
	a, err := s.current(ctx, 0)
	if err != nil {
		return nil, err
	}
	id := a.NextFlowID()
	if id == 0 {
		return nil, errFlowIDsSpent
	}
	// att from the start: an install of a itself (it was offered, pipeline.go) must find the flow on it.
	f := &flow{s: s, id: id, target: address, buf: newResumeBuffer(s), att: a}
	f.cnd = sync.NewCond(&f.mu)
	s.mu.Lock()
	s.flows[f.id] = f
	s.mu.Unlock()
	s.kickSupervise()
	h := f.header()
	if a.wantNew && !a.isReady() {
		// The server authorizes the connection on whichever request it handles first, and streams are handled side
		// by side: a flow request that follows the session request closely (pipeline.go) says what that one says, or
		// the server could resume the ticket's session where a new one was asked for.
		h.Set(rome.HeaderResume, "?0")
	}
	// A new flow's first request: the only one whose start carrier Q may send twice (core/rome/flowcopy).
	str, err := a.c.Open(context.WithValue(ctx, newFlowKey{}, true), request(address, a.auth, h))
	if err != nil {
		s.removeFlow(f.id)
		return nil, err
	}
	f.mu.Lock()
	if f.failed != nil || f.resumeGen != 0 {
		// A newer attachment was installed meanwhile: the flow was lost, or a restart or resume owns it now.
		err := f.failed
		f.mu.Unlock()
		str.Reset()
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	f.str, f.att, f.writable = str, a, true
	f.mu.Unlock()
	if s.cfg.DialFirst {
		if err := f.activate(ctx, str, a); err != nil {
			return nil, err
		}
		return f, nil
	}
	go f.activateAsync(str, a)
	return f, nil
}

func (f *flow) activateAsync(str Stream, a *attachment) {
	ctx, cancel := context.WithTimeout(f.s.ctx, 30*time.Second)
	defer cancel()
	_ = f.activate(ctx, str, a)
}

// activate waits for a flow's response; a refusal fails the flow (the device's connection is reset).
func (f *flow) activate(ctx context.Context, str Stream, a *attachment) error {
	rsp, err := str.Response(ctx)
	if !a.waitReady(ctx) {
		// The attachment was offered and then given up, not installed (pipeline.go): whatever was answered on it
		// counts for nothing. The next attachment restarts the flow when that is safe; otherwise it is lost.
		f.mu.Lock()
		park := f.restartableLocked() && !f.s.cfg.DialFirst && ctx.Err() == nil
		f.mu.Unlock()
		if park {
			return nil
		}
		if err == nil {
			err = errDetached
		}
		f.lose(err)
		return err
	}
	if err == nil && rsp.StatusCode != http.StatusOK {
		// A refusal on a live connection: the device's connection is reset at once (no connLostGrace wait).
		err = fmt.Errorf("romeclient: flow refused: HTTP %d %s", rsp.StatusCode, rsp.Header.Get("Proxy-Status"))
		f.fail(err)
		return err
	}
	if err != nil {
		if a.dying() {
			if f.buf.Resumable() {
				return nil // the resume decides
			}
			f.lose(err)
			return err
		}
		f.fail(err)
		return err
	}
	f.mu.Lock()
	f.answered = true
	// Only the flow's first stream, before any reattach: a reattach leaves f.str in place until its resume installs
	// a new one, so f.str == str alone would make the old stream readable again (review C).
	if f.str == str && (f.resumeGen == 0 || f.restartStr == str) && f.failed == nil {
		f.readable = true
	}
	f.mu.Unlock()
	f.cnd.Broadcast()
	return nil
}

// reattach moves the flow to a new attachment (spec §6.5): re-requested from what this side received, the uplink
// resent from what the server reports. Without a resumed session, or once the flow is not resumable, it is reset.
func (f *flow) reattach(a *attachment, resumed bool) {
	f.mu.Lock()
	if f.failed != nil || f.finished || f.att == a {
		f.mu.Unlock()
		return // ended, or requested on a itself while it was offered (pipeline.go)
	}
	if f.att != nil && !f.att.isReady() {
		// Requested on an offered attachment that was given up: the server never had the flow as this session's.
		if !f.restartableLocked() {
			f.mu.Unlock()
			f.lose(errors.New("romeclient: flow sent on a refused connection"))
			return
		}
		f.writable, f.readable = false, false
		f.resumeGen++
		gen := f.resumeGen
		f.mu.Unlock()
		go f.restart(a, gen)
		return
	}
	if !resumed || !f.buf.Resumable() {
		f.mu.Unlock()
		f.lose(errors.New("romeclient: flow not resumable"))
		return
	}
	recv := f.recv
	f.writable, f.readable = false, false
	f.resumeGen++
	gen := f.resumeGen
	f.mu.Unlock()
	go f.resume(a, recv, gen)
}

// staleResume reports whether a resume on a can no longer install itself: a newer reattach started, or a died (R3).
// Its errors then leave the flow to the newer (or next) resume instead of failing it.
// staleResume reports whether a failed resume belongs to the past: a newer resume owns the flow, or a's connection
// is dying. A Response error can come just before a.dead closes, so a current resume waits for the connection's
// verdict (dying, ≤ connLostGrace) before the flow is lost: the next reattach may still resume it (R3 NIT).
func (f *flow) staleResume(a *attachment, gen uint64) bool {
	f.mu.Lock()
	stale := f.resumeGen != gen
	f.mu.Unlock()
	return stale || a.dying()
}

func (f *flow) resume(a *attachment, recv uint64, gen uint64) {
	ctx, cancel := context.WithTimeout(f.s.ctx, 15*time.Second)
	defer cancel()
	h := http.Header{rome.HeaderFlow: {rome.FlowHeader{ID: f.id, Offset: recv, Resume: true}.String()}}
	str, err := a.c.Open(ctx, request(f.target, a.auth, h))
	if err != nil {
		if !f.staleResume(a, gen) {
			f.lose(err)
		}
		return
	}
	rsp, err := str.Response(ctx)
	if err == nil && rsp.StatusCode == http.StatusGone && f.unanswered() {
		// recover-fresh (recover.go): the relay never saw this flow's request. It goes again as a new flow.
		str.Reset()
		f.reopenFresh(ctx, a, gen)
		return
	}
	if err == nil && rsp.StatusCode != http.StatusOK {
		err = fmt.Errorf("romeclient: resume refused: HTTP %d", rsp.StatusCode)
	}
	var fh rome.FlowHeader
	if err == nil {
		fh, err = rome.ParseFlowHeader(rsp.Header.Get(rome.HeaderFlow))
		if err == nil && !fh.Resume {
			err = errors.New("romeclient: resume without an offset")
		}
	}
	if err != nil {
		str.Reset()
		if !f.staleResume(a, gen) {
			f.lose(err)
		}
		return
	}
	f.wmu.Lock()
	resend, ok := f.buf.From(fh.Offset)
	f.mu.Lock()
	if f.resumeGen != gen || a.isDead() || f.failed != nil || f.finished {
		// A newer resume owns the flow, this attachment died, or the flow ended meanwhile (review N): drop this
		// one quietly (R3).
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		return
	}
	if !ok || fh.Offset > f.sent {
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		f.lose(errors.New("romeclient: resume offset outside the kept uplink"))
		return
	}
	f.str, f.att = str, a
	upEOF := f.upEOF
	f.mu.Unlock()
	if len(resend) > 0 {
		if _, err := str.Write(resend); err != nil {
			f.wmu.Unlock()
			// The connection died as well (the next attachment resumes again), or the stream alone failed on a
			// live one: then the flow is lost rather than left neither writable nor failed (review J).
			if !f.staleResume(a, gen) {
				str.Reset()
				f.lose(err)
			}
			return
		}
	}
	f.mu.Lock()
	if f.resumeGen != gen || f.failed != nil || f.str != str {
		// Superseded while resending (a newer reattach) or failed: the newer resume, if any, marks the flow; this
		// stream must not make it readable twice (review C).
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		return
	}
	f.wrote = fh.Offset + uint64(len(resend))
	f.writable, f.readable, f.answered = true, true, true
	f.mu.Unlock()
	if upEOF {
		_ = str.CloseWrite()
	}
	f.wmu.Unlock()
	f.cnd.Broadcast()
	f.s.countFlow(true)
}

// unanswered reports whether recover-fresh may request the flow again: it is on, and no stream of the flow was ever
// answered, so nothing of the flow's downlink exists.
func (f *flow) unanswered() bool {
	if !exp.On(expFresh) {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.answered && f.recv == 0
}

// reopenFresh requests the flow again on a as a new flow with the same ID (recover-fresh), after the relay refused its
// resume with 410: the first request never arrived. The kept uplink follows the request at once, as optimistic data
// follows a first request (spec §6.2). A relay that did see the ID (the request arrived and its flow ended since)
// refuses the reuse (spec §6.1), so a destination never gets the uplink twice; the flow is then lost, as it is when
// the uplink was not kept whole.
func (f *flow) reopenFresh(ctx context.Context, a *attachment, gen uint64) {
	h := f.header()
	// A fresh request, to the relay a new flow: armed like a first one (core/rome/flowcopy).
	str, err := a.c.Open(context.WithValue(ctx, newFlowKey{}, true), request(f.target, a.auth, h))
	if err != nil {
		if !f.staleResume(a, gen) {
			f.lose(err)
		}
		return
	}
	f.wmu.Lock()
	resend, ok := f.buf.From(0)
	f.mu.Lock()
	if f.resumeGen != gen || a.isDead() || f.failed != nil || f.finished {
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		return
	}
	if !ok {
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		f.lose(errors.New("romeclient: resume refused: HTTP 410"))
		return
	}
	f.str, f.att = str, a
	upEOF := f.upEOF
	f.mu.Unlock()
	if len(resend) > 0 {
		if _, err := str.Write(resend); err != nil {
			f.wmu.Unlock()
			if !f.staleResume(a, gen) {
				str.Reset()
				f.lose(err)
			}
			return
		}
	}
	f.mu.Lock()
	if f.resumeGen != gen || f.failed != nil || f.str != str {
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		return
	}
	f.wrote = uint64(len(resend))
	f.writable = true
	f.mu.Unlock()
	if upEOF {
		_ = str.CloseWrite()
	}
	f.wmu.Unlock()
	f.cnd.Broadcast()
	rsp, err := str.Response(ctx)
	if err == nil && rsp.StatusCode != http.StatusOK {
		f.lose(fmt.Errorf("romeclient: flow refused: HTTP %d %s", rsp.StatusCode, rsp.Header.Get("Proxy-Status")))
		return
	}
	if err != nil {
		if !f.staleResume(a, gen) {
			f.lose(err)
		}
		return
	}
	f.mu.Lock()
	ours := f.str == str && f.resumeGen == gen && f.failed == nil
	if ours {
		f.readable, f.answered = true, true
	}
	f.mu.Unlock()
	f.cnd.Broadcast()
	if ours {
		f.s.countFlow(true)
	}
}

// Write is the uplink: the device's bytes, kept for resumption and written to the current stream.
func (f *flow) Write(b []byte) (int, error) {
	f.mu.Lock()
	if f.failed != nil {
		err := f.failed
		f.mu.Unlock()
		return 0, err
	}
	start := f.buf.Sent(b)
	f.sent = start + uint64(len(b))
	if start == 0 {
		f.hello = rome.ClientHelloLen(b)
	}
	f.mu.Unlock()
	end := start + uint64(len(b))
	for {
		f.wmu.Lock()
		f.mu.Lock()
		str, ok, wrote, failed, a := f.str, f.writable, f.wrote, f.failed, f.att
		limit := f.earlyLimitLocked()
		f.mu.Unlock()
		if failed != nil {
			f.wmu.Unlock()
			return 0, failed
		}
		if !ok {
			f.wmu.Unlock()
			f.waitStream(nil, true)
			continue
		}
		if wrote >= end { // a resume already resent these bytes
			f.wmu.Unlock()
			return len(b), nil
		}
		skip := uint64(0)
		if wrote > start {
			skip = wrote - start
		}
		if a.holding() && end > limit {
			// A 0-RTT flight (pipeline.go): only the bytes up to limit go before the attachment is installed.
			var err error
			if at := max(wrote, start); limit > at {
				if _, err = str.Write(b[at-start : limit-start]); err == nil {
					f.mu.Lock()
					f.wrote = limit
					f.mu.Unlock()
				}
			}
			f.wmu.Unlock()
			if err == nil && !a.waitReady(f.s.ctx) {
				err = errDetached
			}
			if err == nil {
				continue
			}
			// The attachment was given up or died: the next one restarts the flow, or it is lost.
			f.mu.Lock()
			park := f.restartableLocked()
			f.mu.Unlock()
			if !park {
				f.lose(err)
				return 0, err
			}
			f.waitStream(str, true)
			continue
		}
		_, err := str.Write(b[skip:])
		if err == nil {
			f.mu.Lock()
			f.wrote = end
			f.mu.Unlock()
			f.wmu.Unlock()
			return len(b), nil
		}
		f.wmu.Unlock()
		if !a.dying() {
			f.fail(err)
			return 0, err
		}
		if !f.buf.Resumable() {
			f.lose(err)
			return 0, err
		}
		f.waitStream(str, true)
	}
}

// waitStream waits until the flow has a usable stream other than old (writable or readable), or failed.
func (f *flow) waitStream(old Stream, write bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.failed == nil && !f.finished {
		usable := f.readable
		if write {
			usable = f.writable
		}
		if usable && f.str != old {
			return
		}
		f.cnd.Wait()
	}
}

// Read is the downlink. Bytes are counted before they are returned and only while they come from the flow's current
// stream: a resume asks the server to carry on from recv, so nothing read from an old stream after that is delivered.
func (f *flow) Read(b []byte) (int, error) {
	var last Stream
	for {
		f.waitStream(last, false)
		f.mu.Lock()
		if f.failed != nil {
			err := f.failed
			f.mu.Unlock()
			return 0, err
		}
		if f.downEOF || f.finished {
			f.mu.Unlock()
			return 0, io.EOF
		}
		str, a := f.str, f.att
		f.mu.Unlock()
		n, err := str.Read(b)
		if n > 0 {
			f.mu.Lock()
			stale := !f.readable || f.str != str
			var due uint64
			if !stale {
				f.recv += uint64(n)
				if f.recv-f.ackedOut >= flowAckEvery() {
					due = f.recv // acknowledged once queued (fix-check B): a full queue leaves it due
				}
			}
			f.mu.Unlock()
			if stale {
				last = str
				continue
			}
			if due > 0 && a.post(rome.AppendFlowAcks(nil, []rome.FlowAck{{FlowID: f.id, Received: due}})) {
				f.ackQueued(due)
			}
			return n, nil
		}
		if errors.Is(err, io.EOF) {
			f.mu.Lock()
			if f.failed != nil { // the reset closed the stream
				err := f.failed
				f.mu.Unlock()
				return 0, err
			}
			f.downEOF = true
			f.mu.Unlock()
			f.finishIfDone()
			return 0, io.EOF
		}
		if err != nil {
			if a.dying() {
				if f.buf.Resumable() {
					last = str // wait for the resume
					continue
				}
				f.lose(err)
				return 0, err
			}
			f.fail(err)
			return 0, err
		}
	}
}

// CloseWrite is the device's FIN: the request body ends (spec §6.4).
func (f *flow) CloseWrite() error {
	f.wmu.Lock()
	f.mu.Lock()
	f.upEOF = true
	str, ok := f.str, f.writable
	f.mu.Unlock()
	var err error
	if ok {
		err = str.CloseWrite()
	}
	f.wmu.Unlock()
	f.finishIfDone()
	return err
}

// Close ends the flow: finished when both directions ended, reset otherwise.
func (f *flow) Close() error {
	f.mu.Lock()
	done := f.upEOF && f.downEOF
	f.mu.Unlock()
	if done {
		f.finishIfDone()
		return nil
	}
	f.fail(errFlowFailed)
	return nil
}

// acked drops uplink bytes the server has received (ROME_FLOW_ACK).
func (f *flow) acked(received uint64) {
	f.buf.Acked(received)
	f.finishIfDone() // a flow whose directions ended waits for this (review O)
}

func (f *flow) active() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed == nil && !f.finished
}

// ackDue returns the downlink count to acknowledge when it grew (the session's 250 ms acknowledgement); ackQueued
// records it once its capsule is queued.
func (f *flow) ackDue() (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recv <= f.ackedOut || f.failed != nil {
		return 0, false
	}
	return f.recv, true
}

func (f *flow) ackQueued(n uint64) {
	f.mu.Lock()
	f.ackedOut = max(f.ackedOut, n)
	f.mu.Unlock()
}

// finishIfDone forgets a flow whose both directions ended, after its last ROME_FLOW_ACK (spec §6.5).
func (f *flow) finishIfDone() {
	f.mu.Lock()
	// The uplink's tail must be acknowledged too (review O): a cut right after the server's FIN would otherwise lose it
	// and our FIN, with nothing left to resume them from.
	done := f.upEOF && f.downEOF && f.failed == nil && !f.finished && f.buf.Unacked() == 0
	var final uint64
	var a *attachment
	if done {
		f.finished = true
		if f.recv > f.ackedOut {
			final, a, f.ackedOut = f.recv, f.att, f.recv
		}
	}
	f.mu.Unlock()
	if !done {
		return
	}
	if a != nil {
		a.post(rome.AppendFlowAcks(nil, []rome.FlowAck{{FlowID: f.id, Received: final}}))
	}
	f.cnd.Broadcast()
	f.buf.Release()
	f.s.removeFlow(f.id)
}

// fail resets the flow: its stream is reset and the device's connection with it. It reports whether this call
// failed the flow (false when it had already failed or finished).
func (f *flow) fail(err error) bool {
	f.mu.Lock()
	if f.failed != nil || f.finished {
		f.mu.Unlock()
		return false
	}
	f.failed = err
	str := f.str
	f.mu.Unlock()
	f.cnd.Broadcast()
	if str != nil {
		str.Reset()
	}
	f.buf.Release()
	f.s.removeFlow(f.id)
	return true
}

// connLostGrace bounds how long a stream error waits for its connection's verdict: a dying connection errors its
// streams and closes concurrently, so the error can come first.
const connLostGrace = 500 * time.Millisecond

// dying reports whether a's connection is lost, waiting up to connLostGrace after a stream error: an error on a
// live connection is the flow's own (a reset), one on a dying connection is the connection's (resume).
func (a *attachment) dying() bool {
	if a.isDead() {
		return true
	}
	t := time.NewTimer(connLostGrace)
	defer t.Stop()
	select {
	case <-a.dead:
		return true
	case <-a.c.Done():
		return true
	case <-t.C:
		return false
	}
}

// lose fails a flow its lost connection took with it (not resumable) and counts it lost once, whichever path saw
// the loss first: the stream's read or write error, the response, or the reattach.
// abort ends the flow because the session ended.
func (f *flow) abort(err error) { f.fail(err) }

func (f *flow) lose(err error) {
	if f.fail(err) {
		f.s.countFlow(false)
	}
}

// net.Conn's remaining methods: core/tunnel copies with Read/Write and ends with CloseWrite/Close; no deadlines.
func (f *flow) LocalAddr() net.Addr              { return flowAddr("rome") }
func (f *flow) RemoteAddr() net.Addr             { return flowAddr(f.target) }
func (f *flow) SetDeadline(time.Time) error      { return nil }
func (f *flow) SetReadDeadline(time.Time) error  { return nil }
func (f *flow) SetWriteDeadline(time.Time) error { return nil }

type flowAddr string

func (a flowAddr) Network() string { return "rome" }
func (a flowAddr) String() string  { return string(a) }

var _ net.Conn = (*flow)(nil)

// removeFlow forgets a finished or failed flow.
func (s *Session) removeFlow(id uint64) {
	s.mu.Lock()
	delete(s.flows, id)
	s.mu.Unlock()
}

// countFlow counts a TCP flow carried across a reconnect, or reset because it could not be.
func (s *Session) countFlow(resumed bool) {
	s.mu.Lock()
	if resumed {
		s.stats.FlowsResumed++
	} else {
		s.stats.FlowsLost++
	}
	s.mu.Unlock()
}

// sendAcks sends the flows' grown downlink counts (spec §6.5: 250 ms after unacknowledged growth).
func (s *Session) sendAcks(a *attachment) {
	s.mu.Lock()
	var acks []rome.FlowAck
	var flows []*flow
	for id, h := range s.flows {
		if f, ok := h.(*flow); ok {
			if n, due := f.ackDue(); due {
				acks = append(acks, rome.FlowAck{FlowID: id, Received: n})
				flows = append(flows, f)
			}
		}
	}
	s.mu.Unlock()
	// Never blocks supervise (review B); a full queue leaves the acks due for the next round (fix-check B).
	if len(acks) > 0 && a.post(rome.AppendFlowAcks(nil, acks)) {
		for i, f := range flows {
			f.ackQueued(acks[i].Received)
		}
	}
}
