package cuventransport

import (
	"context"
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
)

const (
	romeUDPPendingMax      = 8
	romeUDPPendingBytes    = 64 << 10
	romeUDPIdle            = 60 * time.Second
	romeUDPIdleDNS         = 10 * time.Second
	romeUDPSweep           = 5 * time.Second
	romePongPaddingBalance = 64
)

// romeSession is one Rome session (ROME-v1 §5): a user, the connection it lives on, its control stream once the
// session request arrived, and its flows.
type romeSession struct {
	id   [16]byte
	srv  *RomeServer
	user *romeUser
	conn *romeConn
	done chan struct{}

	closeOnce   sync.Once
	attachTimer *time.Timer
	isAttached  atomic.Bool
	padding     atomic.Uint64 // The client's PADDING setting.

	mu      sync.Mutex
	control *romeControl
	flows   int             // Open flows, TCP and UDP.
	ids     map[uint64]bool // Flow IDs used in the session.
	udp     map[uint64]*romeUDP
	cc      ccState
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

// close ends the session: its flows close, the server forgets it and its connection closes.
func (s *romeSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		if s.attachTimer != nil {
			s.attachTimer.Stop()
		}
		s.mu.Lock()
		udp := s.udp
		s.udp = map[uint64]*romeUDP{}
		s.mu.Unlock()
		for _, f := range udp {
			f.close()
		}
		s.srv.forget(s)
		s.conn.close()
	})
}

// goAway sends ROME_GOAWAY when the control stream is attached.
func (s *romeSession) goAway(reason uint64) {
	if c := s.controlStream(); c != nil {
		_ = c.send(rome.AppendGoAway(nil, reason, 0))
	}
}

func (s *romeSession) controlStream() *romeControl {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.control
}

// acquireFlow counts a new flow against the session's limit and, with id, reserves the ID. It returns a Proxy-Status
// error type when the flow may not open.
func (s *romeSession) acquireFlow(id uint64) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != 0 {
		if s.ids[id] {
			return rome.ErrRequest
		}
	}
	if s.flows >= s.user.flows {
		return rome.ErrLimit
	}
	if id != 0 {
		s.ids[id] = true
	}
	s.flows++
	return ""
}

func (s *romeSession) releaseFlow() {
	s.mu.Lock()
	s.flows--
	s.mu.Unlock()
}

// romeControl writes the session stream: capsules, and on carrier Q HTTP Datagrams.
type romeControl struct {
	mu       sync.Mutex
	write    func([]byte) error
	datagram func([]byte) error // nil on carrier T
}

func (c *romeControl) send(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.write(b)
}

// sendUDP sends a UDP payload of a flow: an HTTP Datagram, or a DATAGRAM capsule when that does not fit or on
// carrier T (§7.2).
func (c *romeControl) sendUDP(id uint64, payload []byte) error {
	b := rome.AppendDatagramPayload(make([]byte, 0, 8+len(payload)), id, payload)
	if c.datagram != nil {
		err := c.datagram(b)
		var tooLarge *quic.DatagramTooLargeError
		if err == nil || !errors.As(err, &tooLarge) {
			return err
		}
	}
	return c.send(rome.AppendCapsule(make([]byte, 0, 16+len(b)), rome.CapsuleDatagram, b))
}

// serveSession serves the session request: it attaches the control stream, sends the settings and a ticket, and
// reads the client's capsules until the session ends.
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
		ctrl.datagram = str.SendDatagram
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
	sess.mu.Lock()
	duplicate := sess.control != nil
	if !duplicate {
		sess.control = ctrl
	}
	sess.mu.Unlock()
	if duplicate {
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
	defer sess.close()
	if str != nil {
		defer func() {
			str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
			_ = str.Close()
		}()
	}
	w.Header().Set(rome.HeaderPad, rome.RandomPad(64))
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		return
	}
	ticket, err := s.issueTicket(sess)
	if err != nil {
		return
	}
	if ctrl.send(append(rome.AppendSettings(nil, s.settings(sess.user)), ticket...)) != nil {
		return
	}
	clear(ticket)
	ctx, cancel := romeContext(r.Context(), sess)
	defer cancel()
	if str != nil {
		go sess.receiveDatagrams(ctx, str)
	}
	go sess.sweepUDP(ctx)
	if rc.carrier == romeT {
		// The body read below only returns at the client's end of stream; the session's end must interrupt it.
		go func() {
			<-ctx.Done()
			sess.close()
		}()
	}
	sess.readControl(reader)
}

// receiveDatagrams hands the client's HTTP Datagrams to their UDP flows.
func (s *romeSession) receiveDatagrams(ctx context.Context, str *http3.Stream) {
	for {
		b, err := str.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if id, payload, err := rome.ParseDatagramPayload(b); err == nil {
			s.udpFromClient(id, payload)
		}
	}
}

// readControl reads the client's capsules until the stream ends or a known capsule is malformed.
func (s *romeSession) readControl(r io.Reader) {
	capsules := rome.NewCapsuleReader(r)
	for {
		typ, value, err := capsules.Next()
		if err != nil {
			return
		}
		switch typ {
		case rome.CapsuleDatagram:
			id, payload, err := rome.ParseDatagramPayload(value)
			if err != nil {
				return
			}
			s.udpFromClient(id, payload)
		case rome.CapsuleSettings:
			set, err := rome.ParseSettings(value)
			if err != nil {
				return
			}
			s.padding.Store(min(set.Get(rome.SettingPadding, 0), 2))
		case rome.CapsulePing:
			id, err := rome.ParsePing(value)
			if err != nil {
				return
			}
			var pad []byte
			if s.padding.Load() > 0 {
				pad = []byte(rome.RandomPad(romePongPaddingBalance))
			}
			if s.controlStream().send(rome.AppendPing(nil, rome.CapsulePong, id, pad)) != nil {
				return
			}
		case rome.CapsuleCC:
			c, err := rome.ParseCC(value)
			if err != nil {
				return
			}
			s.requestCC(c)
		case rome.CapsuleUDPOpen:
			o, err := rome.ParseUDPOpen(value)
			if err != nil {
				return
			}
			s.openUDP(o)
		case rome.CapsuleUDPClose:
			id, err := rome.ParseUDPClose(value)
			if err != nil {
				return
			}
			s.closeUDP(id, false)
		case rome.CapsuleFlowAck:
			if _, err := rome.ParseFlowAcks(value); err != nil {
				return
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

// openUDP opens a UDP flow (§7.1): it answers ROME_UDP_STATUS once the socket is open or the open failed, and keeps
// the client's first datagrams until then.
func (s *romeSession) openUDP(o rome.UDPOpen) {
	status := func(code int, errType string) {
		_ = s.controlStream().send(rome.AppendUDPStatus(nil, rome.UDPStatus{FlowID: o.FlowID, Status: uint64(code),
			Error: romeUDPError(errType)}))
	}
	if o.Flags&rome.UDPResume != 0 {
		status(http.StatusGone, rome.ErrTerminated) // resumption lands with §8.2
		return
	}
	a, err := rome.ParseAuthority(o.Authority)
	if err != nil {
		status(http.StatusBadRequest, rome.ErrRequest)
		return
	}
	if errType := s.acquireFlow(o.FlowID); errType != "" {
		status(romeStatus(errType), errType)
		return
	}
	f := &romeUDP{id: o.FlowID, dns: a.Port == 53}
	f.touch()
	s.mu.Lock()
	if s.closed() {
		s.mu.Unlock()
		s.releaseFlow()
		return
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

// readUDP sends the destination's datagrams to the client until the flow closes.
func (s *romeSession) readUDP(f *romeUDP, conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if s.removeUDP(f) {
				_ = s.controlStream().send(rome.AppendUDPClose(nil, f.id))
			}
			return
		}
		f.touch()
		f.sent.Store(true)
		if !s.user.limiter.wait(n, s.done) {
			return
		}
		if s.controlStream().sendUDP(f.id, buf[:n]) != nil {
			return
		}
	}
}

// udpFromClient writes a client datagram to its flow, or keeps it while the flow opens.
func (s *romeSession) udpFromClient(id uint64, payload []byte) {
	s.mu.Lock()
	f := s.udp[id]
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
		_ = s.controlStream().send(rome.AppendUDPClose(nil, id))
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
