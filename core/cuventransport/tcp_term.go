package cuventransport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// TCP termination in 标准模式 (docs/roadmap/TCP-TERM.md, DECISIONS #7; 实验性, off unless the relay offers NEG trm
// with -tcp-termination): an authorized carrier session that was granted trm may open CONNECT streams on its own
// connection, each one TCP connection the relay dials to the destination and splices. UDP and everything else stay
// WireGuard. CONNECT streams carry no envelopes, so ENVELOPE-V4's TCP key context is unaffected. Nothing is logged or
// persisted; the counters hold totals only.

const (
	// tcpTermSessionStreams bounds a session's concurrent streams (the client's flow limit is 96).
	tcpTermSessionStreams = 128
	// tcpTermStreamCost is the least one stream costs the global cap: its copy buffers, at least 32 KiB each way
	// (newTCPTermination counts 2 × TCPTermCopyBuffer when that is larger).
	tcpTermStreamCost = 64 << 10
	// tcpTermIdle closes a stream with no byte either way for this long.
	tcpTermIdle = 2 * time.Hour
	// tcpTermDialTimeout bounds the relay's connect to the destination.
	tcpTermDialTimeout = 10 * time.Second
)

var (
	errTCPTermIdle = errors.New("idle")
	// errTCPTermShare closes a stream whose place a session below its share of the global cap took (admit).
	errTCPTermShare = errors.New("share")
)

// TCPTermRaiseStreams is the concurrent stream limit an authorized trm session's connection is raised to (quic-go
// patch 27, at most tcpTermSessionStreams; TCP-TERM.md), set by the relay's -tcp-termination-streams. 0 leaves the
// listener's MaxIncomingStreams (16), as every build up to 0.2.1 did by omission.
var TCPTermRaiseStreams = func() *atomic.Int64 { var n atomic.Int64; n.Store(tcpTermSessionStreams); return &n }()

// TCPTermDestinationCC is the congestion control of the relay's TCP connections to destinations (r17, -tcp-termination-cc):
// "bbr" by default, as the TCP carrier's listener uses, so the relay's leg to a far destination keeps its rate under
// loss; "" keeps the system default. Set before the relay starts.
var TCPTermDestinationCC = "bbr"

// TCPTermCopyBuffer is each direction's copy buffer (r17, -tcp-termination-buffer): 64 KiB by default (32 KiB before),
// so one read from a fast destination fills larger QUIC stream writes with half the system calls. Set before the
// relay starts; the pool takes the value at first use. Atomic: a test may change it while another test's handlers
// still allocate buffers.
var TCPTermCopyBuffer = func() *atomic.Int64 { var n atomic.Int64; n.Store(64 << 10); return &n }()

// TCPTermReadAhead (Solomon CPU, -tcp-termination-readahead; off by default) reads each CONNECT stream's upload
// through quic-go patch 44 (http3.Stream.SetReadAhead), as Rome's readahead-relay does for its flows: the client
// writes about one TCP segment per DATA frame, so without it the relay parses one frame and writes to the
// destination once per received packet. With it one Read returns every DATA frame already buffered. The bytes on the
// wire do not change.
var TCPTermReadAhead atomic.Bool

// tcpTermDialer is the dialer toward destinations: no MPTCP (C32, as an ordinary client), TCP keepalive, and
// TCPTermDestinationCC set before the SYN.
func tcpTermDialer() *net.Dialer {
	dialer := &net.Dialer{Timeout: tcpTermDialTimeout, KeepAlive: 30 * time.Second, Control: tcpTermDialControl}
	dialer.SetMultipathTCP(false)
	return dialer
}

// tcpTermination is the relay-wide state: the global stream cap, the egress policy and the dialer.
type tcpTermination struct {
	limit int64
	// mu guards active, holders and every session's streams and closed: admission at the global cap weighs one
	// session's streams against the others' (admit).
	mu     sync.Mutex
	active atomic.Int64 // changed with mu held
	// holders are the sessions holding at least one stream.
	holders map[*tcpTermSession]struct{}
	egress  *egressPolicy
	dial    func(ctx context.Context, address string) (net.Conn, error)
	// bound is set when dials leave from an exit address (RelayConfig.ExitAddresses): local == remote then no
	// longer reveals an own destination, so the host's addresses are read again after each dial.
	bound bool
	now   func() time.Time
	// counters are the operator counters (nil when off).
	counters *RelayCounters
}

// newTCPTermination returns the relay-wide state for maxPeers sessions: the global cap is min(maxPeers × 128,
// carrierWindowBudget() / 64 KiB) streams (R1: from host memory).
func newTCPTermination(maxPeers int, budget int64, egress *egressPolicy, counters *RelayCounters) *tcpTermination {
	limit := min(int64(maxPeers)*tcpTermSessionStreams, budget/max(tcpTermStreamCost, 2*TCPTermCopyBuffer.Load()))
	dialer := tcpTermDialer()
	return &tcpTermination{
		limit: max(limit, 1), holders: map[*tcpTermSession]struct{}{}, egress: egress, counters: counters, now: time.Now,
		dial: func(ctx context.Context, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		},
	}
}

// exitDialer dials destinations from the exit address of the destination's family, when one is set.
func exitDialer(exits []netip.Addr) func(ctx context.Context, address string) (net.Conn, error) {
	return func(ctx context.Context, address string) (net.Conn, error) {
		dialer := tcpTermDialer()
		if destination, err := netip.ParseAddrPort(address); err == nil {
			for _, exit := range exits {
				if exit.Unmap().Is4() == destination.Addr().Unmap().Is4() {
					dialer.LocalAddr = &net.TCPAddr{IP: exit.Unmap().AsSlice()}
				}
			}
		}
		return dialer.DialContext(ctx, "tcp", address)
	}
}

// tcpTermSession is one carrier session's set of streams; the carrier session owns it and closes it when it ends.
type tcpTermSession struct {
	term *tcpTermination
	// authorization is what the session's CONNECT streams must carry: the session's exporter-bound bearer. An
	// early (0-RTT) session was admitted by the early form, which a CONNECT stream never carries: its bearer is set
	// once the handshake is confirmed (setAuthorization), and authorized is closed from then on.
	authorization string
	authorized    chan struct{}
	ctx           context.Context
	mu            sync.Mutex // guards authorization
	// streams and closed are guarded by term.mu.
	streams map[*termStream]struct{}
	closed  bool
	// udp is set when the session was granted utm (UDP-TERM, udp_term.go).
	udp atomic.Pointer[udpTermGrant]
	// repeat is set when the session was granted dup (LOSSY-E): each CONNECT stream's first TCPTermRepeat bytes are sent
	// once more, FlowDupSpacing after they left (quic-go patch 38), as the flow-start WireGuard messages are.
	repeat atomic.Bool
}

// TCPTermRepeat is how much of a TCP-TERM stream's start is sent twice under dup, each way: the CONNECT request
// with the first bytes of the app's data, and the 200 with the first bytes of the destination's answer. Its 1200 B
// are one packet's worth: the flight a warm connect waits on, whose loss would otherwise cost a loss-detection
// round trip or a PTO. 0 turns the copy off (the in-process A/B, wg TestWarmLossLab).
var TCPTermRepeat = func() *atomic.Int64 { var n atomic.Int64; n.Store(1200); return &n }()

// TCPTermRepeatCopies is how many copies each of those bytes gets, each 8–15 ms after the one before: 2 (in process,
// 80 ms, 10 % loss, n=400 paired: 92 → 88 ms, tails over 1.5 RTT 16 → 3; 3 % loss unchanged).
var TCPTermRepeatCopies = func() *atomic.Int64 { var n atomic.Int64; n.Store(2); return &n }()

// TCPTermRepeatBusy skips a copy when the connection sent more than this many bytes between the first copy and the
// copy's time (8–15 ms): about 6 full packets, far more than a lone flight's, and less than a link-bound page load
// sends in that window at a few Mbit/s, which pays for every repeated byte and detects its losses from the packets
// that follow anyway.
const TCPTermRepeatBusy = 8 << 10

type termStream struct {
	last   atomic.Int64 // Unix nanoseconds of the last byte either way
	cancel context.CancelCauseFunc
}

func (t *tcpTermination) newSession(ctx context.Context, authorization string) *tcpTermSession {
	s := t.newPendingSession(ctx)
	s.setAuthorization(authorization)
	return s
}

// newPendingSession is a session whose authorization is not known yet (an early session before its handshake is
// confirmed): its CONNECT streams wait for setAuthorization (awaitAuthorization).
func (t *tcpTermination) newPendingSession(ctx context.Context) *tcpTermSession {
	return &tcpTermSession{term: t, authorized: make(chan struct{}), ctx: ctx, streams: map[*termStream]struct{}{}}
}

// setAuthorization gives a pending session its bearer, once.
func (s *tcpTermSession) setAuthorization(authorization string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.authorized:
	default:
		s.authorization = authorization
		close(s.authorized)
	}
}

// authorizeWhenConfirmed gives an early session its bearer once confirmed (the handshake) is closed: bearer's result,
// or "" when it fails. "" authorizes no CONNECT stream (https3Relay.serveConnectTCP answers them 503), and the
// session's streams stop waiting tcpTermAuthorizationWait each for a bearer that would never come. It gives up when
// ctx ends first.
func (s *tcpTermSession) authorizeWhenConfirmed(ctx context.Context, confirmed <-chan struct{},
	bearer func() (string, error)) {
	select {
	case <-confirmed:
	case <-ctx.Done():
		return
	}
	authorization, err := bearer()
	if err != nil {
		authorization = ""
	}
	s.setAuthorization(authorization)
}

// tcpTermAuthorizationWait bounds a CONNECT stream's wait for an early session's bearer: the stream is 1-RTT data,
// so the handshake is complete when it arrives and the wait is the bearer's computation.
const tcpTermAuthorizationWait = 2 * time.Second

// awaitAuthorization returns the session's bearer; ok is false when it is still unknown after
// tcpTermAuthorizationWait or the session or request ended first.
func (s *tcpTermSession) awaitAuthorization(ctx context.Context) (authorization string, ok bool) {
	select {
	case <-s.authorized:
	default:
		timer := time.NewTimer(tcpTermAuthorizationWait)
		defer timer.Stop()
		select {
		case <-s.authorized:
		case <-timer.C:
			return "", false
		case <-ctx.Done():
			return "", false
		case <-s.ctx.Done():
			return "", false
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authorization, true
}

// close ends every stream of the session; each frees its place as its handler returns (leave).
func (s *tcpTermSession) close() {
	s.term.mu.Lock()
	defer s.term.mu.Unlock()
	s.closed = true
	for st := range s.streams {
		st.cancel(context.Canceled)
	}
}

// admit takes a place for a new stream. It reports false (503: the device sends the SYN through WireGuard) for a
// closed session, or at the global cap for a session already holding its share of it.
//   - A session whose 128 places are taken closes its longest-idle stream for the newcomer (R1).
//   - At the global cap, a session holding fewer streams than its share takes the place of the longest-idle stream
//     of the session holding the most, which holds more than its share. The share is the cap divided among the
//     sessions holding streams, this one included. Below the cap a session may hold more than its share, but a
//     few busy devices can no longer keep every place from another device's new connections.
func (s *tcpTermSession) admit(st *termStream) bool {
	t := s.term
	t.mu.Lock()
	defer t.mu.Unlock()
	if s.closed {
		return false
	}
	if len(s.streams) >= tcpTermSessionStreams {
		s.dropIdlest(errTCPTermIdle)
	} else if t.active.Load() >= t.limit {
		most := t.aboveShare(s)
		if most == nil {
			return false
		}
		most.dropIdlest(errTCPTermShare)
	}
	s.streams[st] = struct{}{}
	t.holders[s] = struct{}{}
	t.active.Add(1)
	t.counters.raise(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTCPSessionPeak }, uint64(len(s.streams)))
	return true
}

// aboveShare returns the session holding the most streams when s holds fewer than its share of the global cap and
// that session more; nil otherwise. The share is the cap divided among the sessions holding streams, s included, and
// at least 1. With t.mu held.
func (t *tcpTermination) aboveShare(s *tcpTermSession) *tcpTermSession {
	sessions := int64(len(t.holders))
	if _, ok := t.holders[s]; !ok {
		sessions++
	}
	share := max(t.limit/sessions, 1)
	if int64(len(s.streams)) >= share {
		return nil
	}
	var most *tcpTermSession
	for o := range t.holders {
		if most == nil || len(o.streams) > len(most.streams) {
			most = o
		}
	}
	if most == nil || int64(len(most.streams)) <= share {
		return nil
	}
	return most
}

// dropIdlest closes the session's longest-idle stream with cause and frees its place. The session holds at least
// one stream; t.mu is held.
func (s *tcpTermSession) dropIdlest(cause error) {
	var idlest *termStream
	for o := range s.streams {
		if idlest == nil || o.last.Load() < idlest.last.Load() {
			idlest = o
		}
	}
	idlest.cancel(cause)
	s.remove(idlest)
}

// remove frees st's place. With s.term.mu held.
func (s *tcpTermSession) remove(st *termStream) {
	delete(s.streams, st)
	s.term.active.Add(-1)
	if len(s.streams) == 0 {
		delete(s.term.holders, s)
	}
}

// leave frees st's place unless admit already gave it to another stream.
func (s *tcpTermSession) leave(st *termStream) {
	s.term.mu.Lock()
	defer s.term.mu.Unlock()
	if _, ok := s.streams[st]; ok {
		s.remove(st)
	}
}

// isConnectTCP reports whether r is a plain CONNECT (RFC 9114 §4.4), not an extended one.
func isConnectTCP(r *http.Request) bool {
	return r.Method == http.MethodConnect && r.Header.Get(":protocol") == "" && r.Proto == "HTTP/3.0"
}

// serveConnectTCP handles a CONNECT stream of a session granted trm on the same connection and reports whether it
// did; anything else (no such session, a wrong authorization) is left to the decoy. 403: the egress policy (the
// device answers its app with an RST); 503: a limit (the device sends the SYN through WireGuard); 502: the
// destination refused or did not answer.
func (s *tcpTermSession) serveConnectTCP(w http.ResponseWriter, r *http.Request, stream *http3.Stream) {
	t := s.term
	destination, err := netip.ParseAddrPort(r.Host)
	if err != nil || !t.egress.allowed(destination) {
		t.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTCPRefused })
		refuseConnect(w, http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithCancelCause(s.ctx)
	defer cancel(nil)
	st := &termStream{cancel: cancel}
	st.last.Store(t.now().UnixNano())
	if !s.admit(st) {
		t.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTCPRefused })
		refuseConnect(w, http.StatusServiceUnavailable)
		return
	}
	defer s.leave(st)
	dialCtx, dialCancel := context.WithTimeout(ctx, tcpTermDialTimeout)
	dest, err := t.dial(dialCtx, destination.String())
	dialCancel()
	if err != nil {
		t.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTCPDialFailed })
		refuseConnect(w, http.StatusBadGateway)
		return
	}
	defer dest.Close()
	if t.reachedSelf(dest) && !t.egress.exempt(destination.Addr()) {
		// An own address that appeared between the egress policy's refreshes (docker0, a new IP, DHCP): the kernel
		// answered from the destination address itself (R1).
		t.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTCPRefused })
		refuseConnect(w, http.StatusForbidden)
		return
	}
	t.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTCPStreams })
	if n := TCPTermRepeat.Load(); n > 0 && s.repeat.Load() {
		if q := stream.QUICStream(); q != nil {
			q.SetRepeat(int(n), FlowDupSpacing, TCPTermRepeatBusy)
			q.SetRepeatCopies(int(TCPTermRepeatCopies.Load()))
		}
	}
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		return
	}
	// The upload never waits on auto-tuning: the stream's receive window is raised as the carrier stream's is
	// (patch 22, carrierRaiseStream). Shape saw a rare upload held at the persona's starting window (3.3 Mbit/s at
	// 80 ms, zero-window persists at the app). The connection's window, raised once for the carrier within the
	// window budget, still bounds what all streams hold together.
	raiseConnectWindow(w)
	if TCPTermReadAhead.Load() {
		stream.SetReadAhead() // at the body's first frame boundary, before splice reads it
	}
	splice(ctx, cancel, st, stream, dest, t.now)
}

// reachedSelf reports whether dest reached one of the host's own addresses: its local and remote IPs are the same,
// or, with dials bound to an exit address, its remote is among the host's addresses read now (fail closed: true
// when they cannot be read).
func (t *tcpTermination) reachedSelf(dest net.Conn) bool {
	if dialedSelf(dest) {
		return true
	}
	if !t.bound {
		return false
	}
	remote, ok := dest.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return true
	}
	r, _ := netip.AddrFromSlice(remote.IP)
	own, err := t.egress.ownFunc()
	if err != nil {
		return true
	}
	return slices.Contains(own, r.Unmap())
}

// dialedSelf reports whether conn's local and remote IPs are the same: the destination was one of the host's own
// addresses.
func dialedSelf(conn net.Conn) bool {
	local, lok := conn.LocalAddr().(*net.TCPAddr)
	remote, rok := conn.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok {
		return false
	}
	l, _ := netip.AddrFromSlice(local.IP)
	r, _ := netip.AddrFromSlice(remote.IP)
	return l.Unmap() == r.Unmap()
}

// refuseConnect answers a CONNECT stream with status and ends it: HTTP/3 sends a CONNECT's response headers only
// when flushed.
func refuseConnect(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	_ = http.NewResponseController(w).Flush()
}

var tcpTermBuffers = sync.Pool{New: func() any { b := make([]byte, max(int(TCPTermCopyBuffer.Load()), 4<<10)); return &b }}

// splice copies both ways until both are done or ctx ends: a FIN becomes a FIN (stream close, CloseWrite), an
// error or a cancellation an abort of both sides (RST_STREAM, a TCP reset).
func splice(ctx context.Context, cancel context.CancelCauseFunc, st *termStream, stream *http3.Stream, dest net.Conn,
	now func() time.Time) {
	var wg sync.WaitGroup
	abort := func(err error) { cancel(err) }
	wg.Go(func() { // device → destination
		if err := copyActive(dest, stream, st, now); err != nil {
			abort(err)
			return
		}
		if tcp, ok := dest.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	})
	wg.Go(func() { // destination → device
		if err := copyActive(stream, dest, st, now); err != nil {
			abort(err)
			return
		}
		_ = stream.Close() // FIN
	})
	idle := time.NewTicker(time.Minute)
	defer idle.Stop()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for {
		select {
		case <-done:
			return
		case <-idle.C:
			if now().Sub(time.Unix(0, st.last.Load())) >= tcpTermIdle {
				cancel(errTCPTermIdle)
			}
		case <-ctx.Done():
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			if tcp, ok := dest.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0) // an RST toward the destination
			}
			_ = dest.Close()
			<-done
			return
		}
	}
}

// copyActive copies src to dst with a pooled buffer, marking the stream active on every read; io.EOF is a clean end.
func copyActive(dst io.Writer, src io.Reader, st *termStream, now func() time.Time) error {
	buffer := tcpTermBuffers.Get().(*[]byte)
	defer tcpTermBuffers.Put(buffer)
	for {
		n, err := src.Read(*buffer)
		if n > 0 {
			st.last.Store(now().UnixNano())
			if _, werr := dst.Write((*buffer)[:n]); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
