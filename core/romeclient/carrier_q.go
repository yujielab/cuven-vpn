package romeclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/rome/flowcopy"
	"github.com/yujielab/cuven-vpn/core/rome/sched"
)

// Carrier Q (ROME-v1 §4.1), lifted from cuven-rome-labclient's dialQ with the Solomon client's quic-go settings:
// Initial 1200 B (a 1280-byte cellular path, b744f372; the persona too, lead 2026-12-07), forged pre-handshake
// Version Negotiation and CONNECTION_CLOSE ignored (patch 25), a socket per connection (an empty client SCID is
// possible with it, spec §4.4), no transport keepalive (the session keeps the path, spec §5.5).
//
// Until edge's server port (E0) brings the spec branch's fork patches (ACK decimation, BBRv1 with the gentle
// PROBE_RTT), the uplink sends with the fork's BBRv1; the experiment up-cc gives it the downlink's choice (upcc.go).

const (
	quicInitialPacketSize = 1200
	quicIdleTimeout       = 30 * time.Second
	quicConnectionWindow  = 16 << 20
)

// tlsConfig is a link's TLS configuration: TLS 1.3, X25519MLKEM768 first (spec §4.3), the link's SNI (none with a
// pin only), and the pin (constant-time, also on resumed connections) or the system roots.
func tlsConfig(l *rome.Link, alpn []string, cache tls.ClientSessionCache) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: alpn, ServerName: l.SNI,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, ClientSessionCache: cache}
	if l.Pin != nil {
		pin := bytes.Clone(l.Pin)
		c.InsecureSkipVerify = true // the pin replaces the chain check
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("romeclient: no server certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return errors.New("romeclient: certificate pin mismatch")
			}
			return nil
		}
	}
	return c
}

// requirePQ fails a connection whose key exchange is not X25519MLKEM768 (spec §4.3): the server would only show it
// the website.
func requirePQ(cs tls.ConnectionState) error {
	if cs.CurveID != tls.X25519MLKEM768 {
		return errors.New("romeclient: the server did not negotiate X25519MLKEM768")
	}
	return nil
}

func init() {
	dialers[CarrierQ] = func(ctx context.Context, cfg *Config, _ CarrierKind, addr netip.AddrPort, cache tls.ClientSessionCache,
		early *EarlyState) (Carrier, error) {
		q, err := dialQ(ctx, cfg, addr, cache, early)
		if err != nil {
			return nil, err // never a nil *qCarrier in a non-nil Carrier
		}
		return q, nil
	}
}

// qCarrier is carrier Q.
type qCarrier struct {
	conn  *quic.Conn
	cc    *http3.ClientConn
	sni   string
	sock  *net.UDPConn
	once  sync.Once
	early bool
	// verified closes when the handshake completed with X25519MLKEM768 (spec §4.3); a connection that completes
	// with another group is closed instead, so verified never closes and Done does. HandshakeComplete returns it:
	// nothing uses the connection's 1-RTT keys (the session's flows, its exporter) before it.
	verified chan struct{}
	// budget is the connection's credit for flow bytes sent ahead of bulk (core/rome/sched); nil with sched off.
	budget *sched.Budget
	// losses dates the connection's declared losses for the flow-start copies (core/rome/flowcopy).
	losses flowcopy.Watch
	// windowCfg is the dial's settings, whose streamWindow the connection's receive windows are checked against
	// for its whole life (windowAllowed; a kept connection's is re-pointed, race.go windowRef).
	windowCfg *Config
}

// dialQ dials carrier Q to addr. early sends 0-RTT with the remembered SETTINGS (spec §8.3).
func dialQ(ctx context.Context, cfg *Config, addr netip.AddrPort, cache tls.ClientSessionCache, early *EarlyState) (*qCarrier, error) {
	l := &cfg.Link
	qc := &quic.Config{
		InitialPacketSize:          quicInitialPacketSize,
		EnableDatagrams:            true,
		MaxIdleTimeout:             quicIdleTimeout,
		MaxStreamReceiveWindow:     receiveWindowCap(),
		MaxConnectionReceiveWindow: quicConnectionWindow,
		MaxIncomingStreams:         -1,
		CongestionControlBBR:       true,
		IgnoreUnauthenticatedClose: true,
		AllowStreamWindowIncrease:  func(_ *quic.Conn, size uint64) bool { return windowAllowed(cfg, size) },
	}
	// probe-heard (recover.go; quic-go patch 58): the first packet heard while probe timeouts run is answered with
	// one probe at once. The timer is quic-go's.
	qc.ProbeOnHeard = exp.On(expProbeHeard)
	applyGoodputSwitches(qc) // goodput.go, off by default
	tc := tlsConfig(l, []string{http3.NextProtoH3}, cache)
	scid := 0
	if cfg.Persona {
		// The QUIC persona (review F; ROME-CLIENT §6): chrometls's driver sends the persona's ClientHello and
		// transport parameters, applied here from Config.Persona alone (fix-check F: not chrometls's process-wide
		// switch, which nothing turns on). It never sends 0-RTT: an early state is dropped and the ticket login
		// goes after the handshake (AllowEarly is off with the persona anyway). An error is final: never a stock
		// QUIC hello instead (DESIGN14 §3), the race falls back to carrier T.
		early = nil
		p, err := chrometls.Persona()
		if err != nil {
			return nil, err
		}
		pq, err := chrometls.QUICPersonaConfig(qc, chrometls.QUICOptions{Pin: l.Pin, Persona: p})
		if err != nil {
			return nil, err
		}
		// The persona's Initial size (1280 in builtin.json) would drop the handshake on a 1280-byte path MTU: capped
		// at 1200, as wg's HTTPS/3 carrier does (a stated persona residual).
		pq.InitialPacketSize = min(pq.InitialPacketSize, quicInitialPacketSize)
		qc, scid = pq, p.Initial.SCIDLength
	}
	sock, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	udp := net.UDPAddrFromAddrPort(addr)
	tr := &quic.Transport{Conn: sock, ConnectionIDLength: scid}
	var conn *quic.Conn
	if early != nil {
		conn, err = tr.DialEarly(ctx, udp, tc, qc)
	} else {
		conn, err = tr.Dial(ctx, udp, tc, qc)
	}
	if err != nil {
		_ = sock.Close()
		return nil, err
	}
	upSettled := installUpCC(conn)
	verified := make(chan struct{})
	if early == nil {
		// Dial returns after the handshake: check the group before anything else.
		if err := requirePQ(conn.ConnectionState().TLS); err != nil {
			_ = conn.CloseWithError(0, "")
			_ = sock.Close()
			return nil, err
		}
		close(verified)
	}
	h3 := &http3.Transport{EnableDatagrams: true}
	if early != nil {
		h3.RememberedSettings = early.Settings
	}
	q := &qCarrier{conn: conn, cc: h3.NewClientConn(conn), sni: strings.ToLower(l.SNI), sock: sock, early: early != nil,
		verified: verified, windowCfg: cfg}
	if exp.On(sched.Switch) {
		q.budget = sched.NewBudget()
	}
	go func() {
		<-conn.Context().Done()
		_ = tr.Close()
		_ = sock.Close()
	}()
	startUplinkResume(conn, addr, upSettled) // startup.go: cc-resume, off by default
	if early != nil {
		// A 0-RTT (resumed) connection: the group is known only once the handshake completes. Until then only the
		// 0-RTT flight goes out (the session request with type 2 early authorization, and its pipelined flows,
		// spec §8.3); verified gates every later use, and a classical group closes the connection (fail closed, R1).
		go func() {
			select {
			case <-conn.HandshakeComplete():
				if requirePQ(conn.ConnectionState().TLS) != nil {
					_ = conn.CloseWithError(0, "")
					return
				}
				close(verified)
			case <-conn.Context().Done():
			}
		}()
	}
	return q, nil
}

func (q *qCarrier) Kind() CarrierKind { return CarrierQ }
func (q *qCarrier) Exporter() rome.Exporter {
	return func(label string, context []byte, length int) ([]byte, error) {
		// quic-go's (patch 7): crypto/tls's ExportKeyingMaterial panics after a driver's handshake (the persona).
		return q.conn.ConnectionState().ExportKeyingMaterial(label, context, length)
	}
}
func (q *qCarrier) ServerName() string                 { return q.sni }
func (q *qCarrier) HandshakeComplete() <-chan struct{} { return q.verified }

// Handshaking reports whether the QUIC handshake is still running: a request opened now goes out as 0-RTT data
// (review E; HandshakeComplete lags it by the PQ check).
func (q *qCarrier) Handshaking() bool {
	select {
	case <-q.conn.HandshakeComplete():
		return false
	default:
		return q.early
	}
}

// Heard is closed once the server answered on this connection: a packet from it, or the handshake done (review D).
// An early (0-RTT) dial returns before that; until then the dial race goes on.
func (q *qCarrier) Heard() <-chan struct{} {
	heard := make(chan struct{})
	go func() {
		defer close(heard)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for q.conn.ConnectionStats().PacketsReceived == 0 {
			select {
			case <-q.conn.HandshakeComplete():
				return
			case <-q.conn.Context().Done():
				return
			case <-tick.C:
			}
		}
	}()
	return heard
}

// Received counts the server's packets.
func (q *qCarrier) Received() uint64 { return q.conn.ConnectionStats().PacketsReceived }

func (q *qCarrier) Early() bool           { return q.conn.ConnectionState().Used0RTT }
func (q *qCarrier) Done() <-chan struct{} { return q.conn.Context().Done() }
func (q *qCarrier) Close() error          { return q.conn.CloseWithError(0, "") }

func (q *qCarrier) ServerH3Settings() *http3.Settings {
	select {
	case <-q.cc.ReceivedSettings():
		return q.cc.Settings()
	default:
		return nil
	}
}

func (q *qCarrier) Open(ctx context.Context, req *http.Request) (Stream, error) {
	str, err := q.cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	// Only a request that asks the relay for a new flow (flow.go and pipeline.go mark them: a flow's first
	// request, and one sent again as a fresh request after its attachment was given up or its resume found the
	// relay never saw it). The relay arms exactly those. The session request and a resumed flow's request are not.
	if ctx.Value(newFlowKey{}) != nil && q.armFlowCopy(time.Now()) {
		// The flow's start leaves in at most Copies more packets, each one frame with the stream's first bytes sent
		// by then: the request, and the flow's first bytes when they follow within the spacing (core/rome/flowcopy;
		// quic-go patch 38). Before the first write.
		str.SetRepeat(flowcopy.Below, cuventransport.FlowDupSpacing, flowcopy.Busy)
		str.SetRepeatCopies(flowcopy.Copies)
		str.SetRepeatWhole(true)
		flowcopy.ClientArmed.Add(1)
	}
	if err := str.SendRequestHeader(req); err != nil {
		str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, err
	}
	if exp.On("coalesce") {
		// A DATA frame's header waits for its payload instead of leaving in a packet of its own (quic-go patch 43);
		// the relay's side is coalesce-relay.
		str.SetDeferFrameHeaders(true)
	}
	s := &qStream{str: str, conn: q.conn, rsp: make(chan response, 1)}
	// The request's headers are keyed as they go on the wire (lower case), not in net/http's canonical form.
	if q.budget != nil && len(req.Header[rome.HeaderFlow]) > 0 {
		// A TCP flow's uplink: interactive first (core/rome/sched). The session's stream keeps quic-go's default
		// urgency, ahead of every flow.
		s.pri = q.budget.NewFlow(str.SetPriority)
	}
	go func() {
		rsp, err := str.ReadResponse()
		s.rsp <- response{rsp, err}
	}()
	return s, nil
}

// armFlowCopy reports whether a stream opened now sends its start twice: the flowcopy switch, a completed
// handshake (never a 0-RTT packet) and a loss this connection declared in the last flowcopy.Window, or the lab's
// flowcopy-always.
// newFlowKey marks, in the context of Carrier.Open, a request that asks for a new TCP flow (not a resume).
type newFlowKey struct{}

func (q *qCarrier) armFlowCopy(now time.Time) bool {
	complete := false
	select {
	case <-q.conn.HandshakeComplete():
		complete = true
	default:
	}
	return flowcopy.Arm(exp.On(flowcopy.Client), complete, exp.On(flowcopy.Always), &q.losses,
		q.conn.ConnectionStats().PacketsLost, now)
}

type response struct {
	rsp *http.Response
	err error
}

// qStream is a request stream on carrier Q.
type qStream struct {
	str  *http3.RequestStream
	conn *quic.Conn
	rsp  chan response
	once sync.Once
	got  response
	pri  *sched.Flow // nil: not scheduled
}

func (s *qStream) Read(b []byte) (int, error) { return s.str.Read(b) }

// Write writes b to the stream. A scheduled flow's bytes are cut at the scheduling classes' bounds, each part
// leaving with its class's urgency; the flow's write lock serializes the calls.
func (s *qStream) Write(b []byte) (int, error) {
	if s.pri == nil {
		return s.str.Write(b)
	}
	total := 0
	for len(b) > 0 {
		n := s.pri.Chunk(len(b))
		s.pri.Before(n)
		m, err := s.str.Write(b[:n])
		s.pri.Done()
		total += m
		if err != nil {
			return total, err
		}
		b = b[n:]
	}
	return total, nil
}
func (s *qStream) CloseWrite() error { return s.str.Close() }

func (s *qStream) Response(ctx context.Context) (*http.Response, error) {
	s.once.Do(func() {
		select {
		case s.got = <-s.rsp:
		case <-ctx.Done():
			s.got = response{err: ctx.Err()}
		}
	})
	return s.got.rsp, s.got.err
}

func (s *qStream) Reset() {
	s.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeConnectError))
	s.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
}

func (s *qStream) SendDatagram(b []byte) error { return s.str.SendDatagram(b) }

func (s *qStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return s.str.ReceiveDatagram(ctx)
}

// MaxDatagramPayload is the connection's (patch 20) less the HTTP Datagram's quarter stream ID (RFC 9297 §2.1).
func (s *qStream) MaxDatagramPayload() int {
	return max(0, s.conn.MaxDatagramPayload()-quicvarint.Len(uint64(s.str.StreamID())/4))
}

func (s *qStream) RaiseReceiveWindow(stream uint64) { s.str.RaiseReceiveWindow(stream, 0) }
