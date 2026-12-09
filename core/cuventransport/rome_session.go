package cuventransport

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/internal/pmtufit"
	"github.com/yujielab/cuven-vpn/core/rome"
)

const (
	romeUDPPendingMax   = 8
	romeUDPPendingBytes = 64 << 10
	// On carrier Q a flow's first HTTP Datagrams can be read before its ROME_UDP_OPEN (datagrams and the session
	// stream are read apart): a session holds datagrams for up to romeUDPEarlyFlows unused flow IDs, within
	// romeUDPPendingMax per flow and romeUDPPendingBytes in all, for romeUDPEarlyWait, so §7.1's promise holds.
	romeUDPEarlyFlows      = 8
	romeUDPEarlyWait       = 2 * time.Second
	romeUDPIdle            = 60 * time.Second
	romeUDPIdleDNS         = 10 * time.Second
	romeUDPSweep           = 5 * time.Second
	romePongPaddingBalance = 64

	// Padding (ROME-v1 §10.5). From level 1, every control write ends with a ROME_PADDING capsule of 0 to
	// romeCapsulePadMax bytes; the first write of a session (settings and ticket, the same size for every session)
	// gets 0 to romeFirstPadMax bytes at every level. At level 2 the session also sends ROME_PADDING of
	// romeIdlePadMin to romeIdlePadMax bytes in idle gaps (romeIdleGap without a downlink write), while all padding
	// stays within romeIdlePadBudget of the session's real downlink bytes.
	romeCapsulePadMax = 64
	romeFirstPadMax   = 255
	romeIdleGap       = 200 * time.Millisecond
	romeIdlePadMin    = 64
	romeIdlePadMax    = 1024
	romeIdlePadBudget = 0.12
)

// romeIdlePadEvery is the range of the random wait between idle-padding checks (RomeOptions.idlePadEvery in tests).
var romeIdlePadEvery = [2]time.Duration{250 * time.Millisecond, 1250 * time.Millisecond}

var errRomeDetached = errors.New("Rome session has no connection")

// romeSession is one Rome session (ROME-v1 §5): a user, the connection it lives on, its control stream once the
// session request arrived, and its flows. With resumption on, a session whose connection is lost waits out the grace
// for a new connection (§8.2), keeping its flows.
type romeSession struct {
	id   [16]byte
	srv  *RomeServer
	user *romeUser
	done chan struct{}

	closeOnce  sync.Once
	isAttached atomic.Bool   // The current connection's session request arrived.
	padding    atomic.Uint64 // The client's PADDING setting.
	ackNow     chan struct{}

	// Downlink accounting for padding: real bytes (flows and control capsules) and padding bytes sent to the
	// client, and when real bytes were last sent (unix nanoseconds).
	realBytes   atomic.Uint64
	padBytes    atomic.Uint64
	lastSend    atomic.Int64
	idlePadOnce sync.Once

	mu          sync.Mutex
	conn        *romeConn
	control     *romeControl
	attachTimer *time.Timer
	detached    bool
	detachCh    chan struct{} // Closed when the current connection is lost.
	graceTimer  *time.Timer
	detachedAt  time.Time   // When the grace began.
	sweepTimer  *time.Timer // After a resume: closes the TCP flows not re-requested (§8.2).
	flows       int         // Open flows, TCP and UDP.
	lingering   int         // Finished TCP flows kept for their last acknowledgement (releaseSlot).
	ids         romeIDs     // Flow IDs used in the session (never reused, §6.1).
	udp         map[uint64]*romeUDP
	early       map[uint64]*romeEarlyUDP // Datagrams read before their flow's ROME_UDP_OPEN (romeUDPEarlyWait).
	earlyBytes  int
	tcp         map[uint64]*romeTCPFlow // Resumable TCP flows.
	cc          ccState
	ccMu        sync.Mutex // serializes the connection's sender changes (applySender, requestCC, turboBreaker)
	ccOutMu     sync.Mutex // keeps CC messages in the order of their changes (requestCC, turboBreaker); before ccMu
	// restoreTimer is the pending change back to the default sender after turbo (restoreDefault); guarded by ccMu.
	restoreTimer *time.Timer
	budget       *romeBudget // resume buffers of the session's flows
}

func newRomeSession(srv *RomeServer, user *romeUser, rc *romeConn) *romeSession {
	s := &romeSession{srv: srv, user: user, conn: rc, done: make(chan struct{}), ackNow: make(chan struct{}, 1),
		detachCh: make(chan struct{}), udp: map[uint64]*romeUDP{}, tcp: map[uint64]*romeTCPFlow{},
		budget: &romeBudget{limit: int64(srv.opts.ResumeSessionBuffer)}}
	s.startAttachTimer()
	return s
}

func (s *romeSession) closed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *romeSession) attached() bool { return s.isAttached.Load() }

// startAttachTimer ends the session unless a session request arrives on its connection in time (§5.4).
func (s *romeSession) startAttachTimer() {
	s.isAttached.Store(false)
	timer := time.AfterFunc(romeSessionWait, func() {
		if !s.attached() {
			s.close()
		}
	})
	s.mu.Lock()
	if s.attachTimer != nil {
		s.attachTimer.Stop()
	}
	s.attachTimer = timer
	s.mu.Unlock()
}

// detachedSignal returns a channel closed when the current connection is lost.
func (s *romeSession) detachedSignal() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.detachCh
}

// connection returns the session's current connection, or nil while detached.
func (s *romeSession) connection() *romeConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.detached {
		return nil
	}
	return s.conn
}

// close ends the session: its flows close, the server forgets it and its connection closes.
func (s *romeSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.mu.Lock()
		if s.attachTimer != nil {
			s.attachTimer.Stop()
		}
		if s.graceTimer != nil {
			s.graceTimer.Stop()
		}
		if s.sweepTimer != nil {
			s.sweepTimer.Stop()
		}
		udp, tcp := s.udp, s.tcp
		s.udp, s.tcp = map[uint64]*romeUDP{}, map[uint64]*romeTCPFlow{}
		conn := s.conn
		s.mu.Unlock()
		for _, f := range udp {
			f.close()
		}
		for _, f := range tcp {
			f.abort()
		}
		s.srv.forget(s)
		conn.close()
	})
}

// controlEnded handles the end of the control stream ctrl on rc: a clean end (the client's FIN at a capsule boundary)
// or a server without resumption ends the session; a lost connection detaches it for the grace.
func (s *romeSession) controlEnded(rc *romeConn, ctrl *romeControl, err error) {
	s.mu.Lock()
	if s.control == ctrl {
		s.control = nil
	}
	current := s.conn == rc
	s.mu.Unlock()
	if !current || s.closed() {
		return // the session moved to another connection, or ended
	}
	if err == io.EOF || s.srv.opts.ResumeGrace == 0 {
		s.close()
		return
	}
	s.detach(rc)
}

// detach marks the session's connection rc lost and starts the grace (§8.2).
func (s *romeSession) detach(rc *romeConn) {
	s.mu.Lock()
	if s.closed() || s.detached || s.conn != rc {
		s.mu.Unlock()
		return
	}
	s.detached = true
	s.detachedAt = time.Now()
	s.control = nil
	close(s.detachCh)
	s.graceTimer = time.AfterFunc(s.srv.opts.ResumeGrace, func() {
		s.mu.Lock()
		expired := s.detached
		s.mu.Unlock()
		if expired {
			s.close()
		}
	})
	s.mu.Unlock()
	rc.close()
}

// resume moves the session to rc (§8.2): from a lost connection, or from a live one (which gets ROME_GOAWAY reason 3
// and closes). The session request must then arrive on rc.
func (s *romeSession) resume(rc *romeConn) bool {
	s.mu.Lock()
	if s.closed() {
		s.mu.Unlock()
		return false
	}
	old, oldControl := s.conn, s.control
	rest := s.srv.opts.ResumeGrace
	if s.detached {
		s.detached = false
		s.detachCh = make(chan struct{})
		if s.graceTimer != nil {
			s.graceTimer.Stop()
		}
		rest -= time.Since(s.detachedAt)
	}
	s.conn, s.control = rc, nil
	// The client re-requests the flows it wants within the rest of the grace, and at least romeResumeMinWait; the
	// others close then (§8.2).
	if s.sweepTimer != nil {
		s.sweepTimer.Stop()
	}
	held := make([]*romeTCPFlow, 0, len(s.tcp)) // flows opened after this resume are not the client's to re-request
	for _, f := range s.tcp {
		held = append(held, f)
	}
	s.sweepTimer = time.AfterFunc(max(rest, s.srv.opts.resumeMinWait), func() { s.sweepUnresumed(held) })
	s.mu.Unlock()
	if old != rc {
		// Not on this goroutine: the old connection may be dead without the server knowing (a path that just stopped),
		// and on carrier T a write to it then blocks for as long as TCP keeps trying, with the session request on the
		// new connection waiting behind it, past the client's patience and the grace.
		go func() {
			if oldControl != nil {
				sent := make(chan struct{})
				go func() {
					_ = oldControl.send(rome.AppendGoAway(nil, rome.GoAwayReplaced, 0))
					close(sent)
				}()
				select {
				case <-sent:
				case <-time.After(romeReplacedWait()): // romeGoAwayWait, unless recover-swift-relay (rome_recover.go)
				}
			}
			old.close() // also ends a write still blocked on it
		}()
	}
	s.startAttachTimer()
	return true
}

// romeGoAwayWait is how long a replaced connection gets to take its ROME_GOAWAY before it is closed.
const romeGoAwayWait = time.Second

// romeResumeMinWait is the least time a resumed session waits for the client to re-request its flows.
const romeResumeMinWait = 5 * time.Second

// sweepUnresumed closes the resumable TCP flows held at the resume that the client did not re-request within the rest
// of the grace (§8.2): a finished flow is forgotten, an open one reset. A flow on the session's current connection, or
// with a request attaching it, stays; once swept, a flow refuses to attach. UDP flows end by their idle timeout.
func (s *romeSession) sweepUnresumed(held []*romeTCPFlow) {
	s.mu.Lock()
	conn, detached := s.conn, s.detached
	s.mu.Unlock()
	if detached || s.closed() {
		return // lost again: the new grace decides
	}
	for _, f := range held {
		f.mu.Lock()
		stale := !f.done && f.attaching == 0 && (f.out == nil || f.out.conn != conn)
		if stale {
			f.swept = true
		}
		finished := f.lingering
		f.mu.Unlock()
		switch {
		case !stale:
		case finished:
			f.end(false)
		default:
			f.abort()
		}
	}
}

// sendControl sends capsules on the control stream; it fails while there is none. From padding level 1 a
// ROME_PADDING capsule of random length follows them.
func (s *romeSession) sendControl(b []byte) error {
	c := s.controlStream()
	if c == nil {
		return errRomeDetached
	}
	sent := len(b)
	if s.padding.Load() > 0 {
		b = appendPaddingCapsule(b, rand.IntN(romeCapsulePadMax+1))
		s.padBytes.Add(uint64(len(b) - sent))
	}
	s.noteSent(sent)
	return c.send(b)
}

// appendPaddingCapsule appends a ROME_PADDING capsule with n zero bytes.
func appendPaddingCapsule(b []byte, n int) []byte {
	return rome.AppendCapsule(b, rome.CapsulePadding, make([]byte, n))
}

// downlink waits until the user's rate limit lets n bytes go to the client and counts them; false means the session
// ended. Every flow's downlink passes here.
func (s *romeSession) downlink(n int) bool {
	if !s.user.limiter.wait(n, s.done) {
		return false
	}
	s.noteSent(n)
	return true
}

// noteSent counts n real bytes sent to the client now.
func (s *romeSession) noteSent(n int) {
	s.realBytes.Add(uint64(n))
	s.lastSend.Store(time.Now().UnixNano())
}

// idlePadding sends ROME_PADDING in idle gaps while the client asks for padding level 2 (§10.5), within the budget.
func (s *romeSession) idlePadding() {
	for {
		every := s.srv.opts.idlePadEvery
		wait := every[0] + rand.N(every[1]-every[0]+1)
		timer := time.NewTimer(wait)
		select {
		case <-s.done:
			timer.Stop()
			return
		case <-timer.C:
		}
		if s.padding.Load() < 2 || !s.attached() || time.Since(time.Unix(0, s.lastSend.Load())) < romeIdleGap {
			continue
		}
		n := romeIdlePadMin + rand.IntN(romeIdlePadMax-romeIdlePadMin+1)
		b := appendPaddingCapsule(make([]byte, 0, n+4), n)
		if float64(s.padBytes.Load()+uint64(len(b))) > romeIdlePadBudget*float64(s.realBytes.Load()) {
			continue
		}
		c := s.controlStream()
		if c == nil || c.send(b) != nil {
			continue
		}
		s.padBytes.Add(uint64(len(b)))
	}
}

// sendUDP sends a UDP payload to the client; it fails while there is no control stream.
func (s *romeSession) sendUDP(id uint64, payload []byte, fit *pmtufit.Fit) error {
	c := s.controlStream()
	if c == nil {
		return errRomeDetached
	}
	return c.sendUDP(id, payload, fit)
}

func (s *romeSession) controlStream() *romeControl {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.control
}

// acquireFlow reserves id (when set), then counts a new flow against the session's limit. It returns a Proxy-Status
// error type when the flow may not open.
func (s *romeSession) acquireFlow(id uint64) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acquireFlowLocked(id)
}

// acquireFlowLocked is acquireFlow with s.mu held.
func (s *romeSession) acquireFlowLocked(id uint64) string {
	// The ID is used even when the flow limit refuses it (§6.1), so a refusal leaves no gap in the ranges.
	if errType := s.useIDLocked(id); errType != "" {
		return errType
	}
	if s.flows >= s.user.flows {
		return rome.ErrLimit
	}
	s.flows++
	return ""
}

// useID records id (when set) as used by a request that names it but fails before acquireFlow (a malformed
// authority), so that request leaves no gap either.
func (s *romeSession) useID(id uint64) {
	s.mu.Lock()
	_ = s.useIDLocked(id)
	s.mu.Unlock()
}

// useIDLocked records id (when set) as used; a reused one is ErrRequest. s.mu is held.
func (s *romeSession) useIDLocked(id uint64) string {
	if id == 0 {
		return ""
	}
	if s.ids.has(id) {
		return rome.ErrRequest
	}
	s.ids.add(id)
	return ""
}

func (s *romeSession) releaseFlow() {
	s.mu.Lock()
	s.flows--
	s.mu.Unlock()
}

// romeControl writes the session stream: capsules, and on carrier Q HTTP Datagrams. Every write, and the stream's
// close, holds mu: the stream may not be written while it closes, and not at all once serveSession returned.
type romeControl struct {
	mu       sync.Mutex
	closed   bool
	write    func([]byte) error
	datagram func([]byte) error // nil on carrier T
	// exp:udpfec (rome_udpfec.go): the stream's FECSession (nil when not offered) and whether the client took it up.
	fec     *FECSession
	fecSend atomic.Bool
	fecRoom func() int
	fecTx   RomeFECSender
	fecRx   RomeFECJoiner
	fecGate *RomeFECGate // nil: always on

	// room is the largest HTTP Datagram payload the path takes now (carrier Q with datagrams; nil otherwise).
	room func() int

	// exp:capband's batch (rome_goodput.go): whole capsules held for at most capBandHold, so the stream sends them
	// in full packets rather than one capsule per FullPad-padded packet.
	batch      []byte
	batchTimer *time.Timer
}

// sendBatched queues one whole capsule in the batch and writes the batch once it holds capBandBatch bytes, or
// capBandHold after its first capsule.
func (c *romeControl) sendBatched(capsule []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errRomeDetached
	}
	c.batch = append(c.batch, capsule...)
	if len(c.batch) >= capBandBatch {
		return c.flushBatchLocked()
	}
	if c.batchTimer == nil {
		c.batchTimer = time.AfterFunc(capBandHold, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if !c.closed {
				_ = c.flushBatchLocked()
			}
		})
	} else if len(c.batch) == len(capsule) {
		c.batchTimer.Reset(capBandHold)
	}
	return nil
}

// flushBatchLocked writes the batch; c.mu is held.
func (c *romeControl) flushBatchLocked() error {
	if len(c.batch) == 0 {
		return nil
	}
	err := c.write(c.batch)
	c.batch = c.batch[:0]
	return err
}

func (c *romeControl) send(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errRomeDetached
	}
	return c.write(b)
}

// shut stops all writes, then runs fn (which closes the stream) under the same lock.
func (c *romeControl) shut(fn func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if fn != nil {
		fn()
	}
}

// sendUDP sends a UDP payload of a flow: an HTTP Datagram, or a DATAGRAM capsule when that does not fit or on
// carrier T (§7.2).
// RomeUDPOverRoom counts the relay's UDP payloads sent in DATAGRAM capsules on carrier Q because they did not fit an
// HTTP Datagram, and RomeFitDrops the inner path MTU probes exp:fit dropped (process-wide).
var RomeUDPOverRoom, RomeFitDrops atomic.Uint64

// RomeCapBand counts payloads exp:capband sent in capsules instead of padded datagrams (process-wide).
var RomeCapBand atomic.Uint64

func (c *romeControl) sendUDP(id uint64, payload []byte, fit *pmtufit.Fit) error {
	if c.sendFEC(id, payload) {
		return nil
	}
	// exp:fit (rome_goodput.go): a probe of the flow's inner QUIC connection that would not fit one datagram is
	// dropped, as a path of that MTU drops it. Not while udpfec sends (sendFEC above): FEC recovers split payloads
	// sooner (rome-goodput §9.3).
	if fit != nil && c.room != nil && fit.Drop(payload, c.room()-quicvarint.Len(id)) {
		RomeFitDrops.Add(1)
		return nil
	}
	b := rome.AppendDatagramPayload(make([]byte, 0, 8+len(payload)), id, payload)
	if c.datagram != nil && c.room != nil && romeCapBand() && romeInPadBand(len(b), c.room()) {
		RomeCapBand.Add(1)
		return c.sendBatched(rome.AppendCapsule(make([]byte, 0, 16+len(b)), rome.CapsuleDatagram, b))
	}
	if c.datagram != nil {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return errRomeDetached
		}
		err := c.datagram(b)
		c.mu.Unlock()
		if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); err == nil || !tooLarge {
			return err
		}
	}
	if c.datagram != nil {
		RomeUDPOverRoom.Add(1)
	}
	return c.send(rome.AppendCapsule(make([]byte, 0, 16+len(b)), rome.CapsuleDatagram, b))
}

// serveSession serves the session request: it attaches the control stream, sends the settings and a ticket, and
// reads the client's capsules until the stream ends.
func (s *RomeServer) serveSession(w http.ResponseWriter, r *http.Request, rc *romeConn) {
	sess := rc.session
	ctrl := &romeControl{}
	var reader io.Reader
	var str *http3.Stream
	switch rc.carrier {
	case romeQ:
		str = w.(http3.HTTPStreamer).HTTPStream()
		reader = str
		ctrl.write = func(b []byte) error { _, err := str.Write(b); return err }
		// A connection without DATAGRAM both ways (the peer offered none, or this relay offered none: a
		// -quic-datagram-mark relay to an unmarked hello, fork patch 32) gets UDP in DATAGRAM capsules on the session
		// stream, as on carrier T (ROME-v1 allows either).
		if rc.quic == nil || rc.quic.MaxDatagramPayload() > 0 && rc.quic.DatagramsEnabledLocally() {
			ctrl.datagram = str.SendDatagram
			if rc.quic != nil {
				conn, quarter := rc.quic, quicvarint.Len(uint64(str.StreamID())/4)
				ctrl.room = func() int { return conn.MaxDatagramPayload() - quarter }
				ctrl.startFEC(conn, func() int { return conn.MaxDatagramPayload() - quarter })
			}
		}
	default:
		controller := http.NewResponseController(w)
		if controller.SetReadDeadline(time.Time{}) != nil || controller.SetWriteDeadline(time.Time{}) != nil {
			sess.close()
			return
		}
		reader = r.Body
		ctrl.write = func(b []byte) error {
			if _, err := w.Write(b); err != nil {
				return err
			}
			return controller.Flush()
		}
	}
	// Every write to the stream holds ctrl.mu, the response header too: once ctrl is published, another goroutine
	// (acknowledge, a flow) may send on it while this one still writes the header.
	ctrl.mu.Lock()
	sess.mu.Lock()
	duplicate := sess.control != nil || sess.conn != rc
	if !duplicate {
		sess.control = ctrl
	}
	sess.mu.Unlock()
	if duplicate {
		ctrl.mu.Unlock()
		w.Header().Set("Proxy-Status", rome.ProxyStatus(rome.ErrRequest))
		w.WriteHeader(http.StatusBadRequest)
		if str != nil {
			_ = http.NewResponseController(w).Flush()
			str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
			_ = str.Close()
		}
		return
	}
	sess.isAttached.Store(true)
	var err error = io.ErrUnexpectedEOF
	defer func() {
		if str != nil {
			str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		}
		ctrl.shut(func() {
			if str != nil {
				_ = str.Close()
			}
		})
		ctrl.stopFEC()
		sess.controlEnded(rc, ctrl, err)
	}()
	w.Header().Set(rome.HeaderPad, rome.RandomPad(64))
	if rc.resumed {
		w.Header().Set(rome.HeaderResumed, "?1")
	}
	w.WriteHeader(http.StatusOK)
	ferr := http.NewResponseController(w).Flush()
	ctrl.mu.Unlock()
	if ferr != nil {
		return
	}
	ticket, terr := s.issueTicket(sess)
	if terr != nil {
		return
	}
	// The settings and the ticket have the same size in every session: a ROME_PADDING capsule of random length
	// follows them whatever the padding level (§10.5).
	first := append(rome.AppendSettings(nil, s.settings(sess.user)), ticket...)
	sess.noteSent(len(first))
	before := len(first)
	first = appendPaddingCapsule(first, rand.IntN(romeFirstPadMax+1))
	sess.padBytes.Add(uint64(len(first) - before))
	werr := ctrl.send(first)
	clear(first)
	clear(ticket)
	if werr != nil {
		return
	}
	ctx, cancel := romeContext(r.Context(), sess)
	defer cancel()
	if str != nil {
		go sess.receiveDatagrams(ctx, str, ctrl)
	}
	go sess.sweepUDP(ctx)
	if s.opts.ResumeGrace > 0 {
		go sess.acknowledge(ctx.Done())
	}
	err = sess.readControl(reader)
}

// receiveDatagrams hands the client's HTTP Datagrams to their UDP flows.
func (s *romeSession) receiveDatagrams(ctx context.Context, str *http3.Stream, ctrl *romeControl) {
	for {
		b, err := str.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if id, payload, err := rome.ParseDatagramPayload(b); err == nil {
			if id == rome.FECFlowID {
				s.fecDatagram(ctrl, payload)
				continue
			}
			s.udpFromClient(id, payload)
		}
	}
}

// readControl reads the client's capsules until the stream ends or a known capsule is malformed. It returns io.EOF
// at a clean end.
func (s *romeSession) readControl(r io.Reader) error {
	capsules := rome.NewCapsuleReader(r)
	for {
		typ, value, err := capsules.Next()
		if err != nil {
			return err
		}
		switch typ {
		case rome.CapsuleDatagram:
			id, payload, err := rome.ParseDatagramPayload(value)
			if err != nil {
				return err
			}
			s.udpFromClient(id, payload)
		case rome.CapsuleSettings:
			set, err := rome.ParseSettings(value)
			if err != nil {
				return err
			}
			s.padding.Store(min(set.Get(rome.SettingPadding, 0), 2))
			s.controlStream().takeFEC(set)
			if s.padding.Load() == 2 {
				s.idlePadOnce.Do(func() { go s.idlePadding() })
			}
		case rome.CapsulePing:
			id, err := rome.ParsePing(value)
			if err != nil {
				return err
			}
			var pad []byte
			if s.padding.Load() > 0 {
				pad = []byte(rome.RandomPad(romePongPaddingBalance))
			}
			if err := s.sendControl(rome.AppendPing(nil, rome.CapsulePong, id, pad)); err != nil {
				return err
			}
		case rome.CapsuleCC:
			c, err := rome.ParseCC(value)
			if err != nil {
				return err
			}
			s.requestCC(c)
		case rome.CapsuleUDPOpen:
			o, err := rome.ParseUDPOpen(value)
			if err != nil {
				return err
			}
			s.openUDP(o)
		case rome.CapsuleUDPClose:
			id, err := rome.ParseUDPClose(value)
			if err != nil {
				return err
			}
			s.closeUDP(id, false)
		case rome.CapsuleFlowAck:
			acks, err := rome.ParseFlowAcks(value)
			if err != nil {
				return err
			}
			for _, a := range acks {
				s.mu.Lock()
				f := s.tcp[a.FlowID]
				s.mu.Unlock()
				if f != nil {
					f.ack(a.Received)
				}
			}
		default:
			// ROME_PONG, ROME_PADDING, reserved and unknown capsules are ignored (RFC 9297).
		}
	}
}

// romeUDP is one UDP flow.
type romeUDP struct {
	id   uint64
	dns  bool
	last atomic.Int64 // Unix nanoseconds of the last datagram either way.
	sent atomic.Bool  // The destination has answered (DNS flows idle out sooner after that).

	mu           sync.Mutex
	conn         *net.UDPConn // nil while opening
	pending      [][]byte
	pendingBytes int
	closed       bool
}

func (f *romeUDP) touch() { f.last.Store(time.Now().UnixNano()) }

func (f *romeUDP) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.pending = nil
	if f.conn != nil {
		_ = f.conn.Close()
	}
}

// openUDP opens a UDP flow (§7.1), or resumes one: it answers ROME_UDP_STATUS once the socket is open or the open
// failed, and keeps the client's first datagrams until then.
func (s *romeSession) openUDP(o rome.UDPOpen) {
	status := func(code int, errType string) {
		_ = s.sendControl(rome.AppendUDPStatus(nil, rome.UDPStatus{FlowID: o.FlowID, Status: uint64(code),
			Error: romeUDPError(errType)}))
	}
	if o.Flags&rome.UDPResume != 0 {
		s.mu.Lock()
		s.takeEarlyLocked(o.FlowID) // a resumed flow's datagrams before it: dropped (UDP is lossy)
		f := s.udp[o.FlowID]
		s.mu.Unlock()
		if f == nil {
			status(http.StatusGone, rome.ErrTerminated)
			return
		}
		f.touch()
		status(http.StatusOK, "") // the socket and its source port were kept
		return
	}
	a, err := rome.ParseAuthority(o.Authority)
	if err != nil {
		s.useID(o.FlowID) // named, so used (§6.1)
		status(http.StatusBadRequest, rome.ErrRequest)
		return
	}
	// The ID is reserved, the datagrams held for it taken and the flow registered under one lock: a datagram that
	// arrives in between would otherwise be dropped as an ended flow's (its ID is used) or held where nothing takes
	// it again (hs's E1: the first echo lost in about 1 run in 7).
	f := &romeUDP{id: o.FlowID, dns: a.Port == 53}
	f.touch()
	s.mu.Lock()
	if errType := s.acquireFlowLocked(o.FlowID); errType != "" {
		s.mu.Unlock()
		status(romeStatus(errType), errType)
		return
	}
	if s.closed() {
		s.flows--
		s.mu.Unlock()
		return
	}
	for _, p := range s.takeEarlyLocked(o.FlowID) {
		f.pending = append(f.pending, p)
		f.pendingBytes += len(p)
	}
	s.udp[o.FlowID] = f
	s.mu.Unlock()
	go func() {
		ctx, cancel := romeContext(context.Background(), s)
		conn, errType := s.srv.egress.dialUDP(ctx, a)
		cancel()
		if errType != "" {
			s.removeUDP(f)
			status(romeStatus(errType), errType)
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			conn.Close()
			return
		}
		f.conn = conn
		pending := f.pending
		f.pending = nil
		f.mu.Unlock()
		status(http.StatusOK, "")
		for _, p := range pending {
			_, _ = conn.Write(p)
		}
		s.readUDP(f, conn)
	}()
}

// readUDP sends the destination's datagrams to the client until the flow closes; while the session has no
// connection it drains them (UDP is lossy; the socket and its source port stay for the resume).
func (s *romeSession) readUDP(f *romeUDP, conn *net.UDPConn) {
	buf := make([]byte, 65535)
	var fit *pmtufit.Fit
	if romeFit() {
		fit = new(pmtufit.Fit)
	}
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if s.removeUDP(f) {
				_ = s.sendControl(rome.AppendUDPClose(nil, f.id))
			}
			return
		}
		f.touch()
		f.sent.Store(true)
		if !s.downlink(n) {
			return
		}
		if s.sendUDP(f.id, buf[:n], fit) != nil && s.closed() {
			return
		}
	}
}

// udpFromClient writes a client datagram to its flow, or keeps it while the flow opens.
func (s *romeSession) udpFromClient(id uint64, payload []byte) {
	s.mu.Lock()
	f := s.udp[id]
	if f == nil {
		s.holdEarlyLocked(id, payload)
	}
	s.mu.Unlock()
	if f == nil {
		return
	}
	f.touch()
	f.mu.Lock()
	conn := f.conn
	if conn == nil {
		if !f.closed && len(f.pending) < romeUDPPendingMax && f.pendingBytes+len(payload) <= romeUDPPendingBytes {
			f.pending = append(f.pending, append([]byte(nil), payload...))
			f.pendingBytes += len(payload)
		}
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	_, _ = conn.Write(payload)
}

// removeUDP removes a flow from the session and closes it; it reports whether the flow was still there.
func (s *romeSession) removeUDP(f *romeUDP) bool {
	s.mu.Lock()
	present := s.udp[f.id] == f
	if present {
		delete(s.udp, f.id)
		s.flows--
	}
	s.mu.Unlock()
	f.close()
	return present
}

// closeUDP closes a flow by ID; notify sends ROME_UDP_CLOSE.
func (s *romeSession) closeUDP(id uint64, notify bool) {
	s.mu.Lock()
	f := s.udp[id]
	s.mu.Unlock()
	if f != nil && s.removeUDP(f) && notify {
		_ = s.sendControl(rome.AppendUDPClose(nil, id))
	}
}

// sweepUDP closes idle UDP flows (§7.3).
func (s *romeSession) sweepUDP(ctx context.Context) {
	ticker := time.NewTicker(romeUDPSweep)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.mu.Lock()
			var idle []uint64
			for id, f := range s.udp {
				limit := romeUDPIdle
				if f.dns && f.sent.Load() {
					limit = romeUDPIdleDNS
				}
				if now.Sub(time.Unix(0, f.last.Load())) >= limit {
					idle = append(idle, id)
				}
			}
			s.mu.Unlock()
			for _, id := range idle {
				s.closeUDP(id, true)
			}
		}
	}
}

// romeEarlyUDP is the datagrams of a flow ID whose ROME_UDP_OPEN has not been read yet.
type romeEarlyUDP struct {
	at       time.Time
	payloads [][]byte
	bytes    int
}

// holdEarlyLocked keeps a datagram for a flow ID the session has not used yet, within the early bounds; s.mu is held.
func (s *romeSession) holdEarlyLocked(id uint64, payload []byte) {
	if id == 0 || s.ids.has(id) {
		return // a flow that was opened and has ended, or a TCP flow: dropped (§7.2)
	}
	now := time.Now()
	for k, e := range s.early {
		if now.Sub(e.at) > romeUDPEarlyWait {
			s.earlyBytes -= e.bytes
			delete(s.early, k)
		}
	}
	e := s.early[id]
	if e == nil {
		if len(s.early) >= romeUDPEarlyFlows {
			return
		}
		if s.early == nil {
			s.early = map[uint64]*romeEarlyUDP{}
		}
		e = &romeEarlyUDP{at: now}
		s.early[id] = e
	}
	if len(e.payloads) >= romeUDPPendingMax || s.earlyBytes+len(payload) > romeUDPPendingBytes {
		return
	}
	e.payloads = append(e.payloads, append([]byte(nil), payload...))
	e.bytes += len(payload)
	s.earlyBytes += len(payload)
}

// takeEarlyLocked removes and returns the datagrams held for id; s.mu is held.
func (s *romeSession) takeEarlyLocked(id uint64) [][]byte {
	e := s.early[id]
	if e == nil {
		return nil
	}
	delete(s.early, id)
	s.earlyBytes -= e.bytes
	if time.Since(e.at) > romeUDPEarlyWait {
		return nil
	}
	return e.payloads
}

// connectionDone is closed when the session's current carrier Q connection ends; nil (never ready) on carrier T or
// while detached.
func (s *romeSession) connectionDone() <-chan struct{} {
	s.mu.Lock()
	rc := s.conn
	s.mu.Unlock()
	if rc == nil || rc.quic == nil {
		return nil
	}
	return rc.quic.Context().Done()
}
