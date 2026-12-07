package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// conn is one carrier connection: carrier Q (HTTP/3 over QUIC) or carrier T (HTTP/2 over TLS over TCP).
type conn interface {
	// open sends a request and returns its stream. The stream accepts writes at once (optimistic data); its
	// response arrives on the stream's rsp channel.
	open(ctx context.Context, req *http.Request) (*stream, error)
	// state is the TLS state; complete reports whether the handshake is done (false while sending 0-RTT data).
	state() tls.ConnectionState
	// exporter is the TLS exporter (RFC 8446 §7.5) of the stack that ran the handshake: crypto/tls's, or on carrier Q
	// with -persona uTLS's (quic-go patch 7), whose tls.ConnectionState has none.
	exporter() rome.Exporter
	complete() <-chan struct{}
	used0RTT() bool
	carrier() string
	close()
}

type response struct {
	rsp *http.Response
	err error
}

// stream is one request stream: w is the uplink (Close half-closes), r the downlink once the response arrived.
type stream struct {
	w     io.WriteCloser
	r     io.Reader
	rsp   chan response
	abort func()
	// q is the HTTP/3 request stream on carrier Q (datagrams), nil on carrier T.
	q *http3.RequestStream
}

// tlsConfig is the client's TLS configuration for a link: TLS 1.3, the hybrid post-quantum group only, the link's
// server name (none when it has only a pin), and the pin or the system roots.
func tlsConfig(l *rome.Link, alpn string, cache tls.ClientSessionCache) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{alpn}, ServerName: l.SNI,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, ClientSessionCache: cache}
	if l.Pin != nil {
		pin := l.Pin
		c.InsecureSkipVerify = true // the pin replaces the chain check
		c.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(raw[0])
			if !bytes.Equal(sum[:], pin) {
				return errors.New("certificate pin mismatch")
			}
			return nil
		}
	}
	return c
}

// authority is the session request's :authority: the server name, or the address literal.
func authority(l *rome.Link, addr string) string {
	if l.SNI != "" {
		return net.JoinHostPort(l.SNI, strconv.Itoa(int(l.Port)))
	}
	return addr
}

// qConn is carrier Q.
type qConn struct {
	c  *quic.Conn
	cc *http3.ClientConn
}

func dialQ(ctx context.Context, l *rome.Link, addr string, cache tls.ClientSessionCache, remembered *http3.Settings, early, bbr bool,
	streamWindow int, p *persona.Spec) (*qConn, error) {
	udp, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	// No transport keepalive: the client keeps the path alive itself (supervise), less often when idle.
	// ACK decimation as Chromium's (quic-go patch 28): a fifth of the ACKs once a download is under way.
	config := &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second, AckDecimation: true,
		MaxStreamReceiveWindow: uint64(streamWindow), MaxConnectionReceiveWindow: 32 << 20, CongestionControlBBR: bbr,
		InitialPacketSize: quicInitialPacketSize}
	tc := tlsConfig(l, http3.NextProtoH3, cache)
	var c *quic.Conn
	switch {
	case p != nil:
		c, err = dialPersona(ctx, udp, l, tc, config, p)
	case early:
		c, err = quic.DialAddrEarly(ctx, udp.String(), tc, config)
	default:
		c, err = quic.DialAddr(ctx, udp.String(), tc, config)
	}
	if err != nil {
		return nil, err
	}
	tr := &http3.Transport{EnableDatagrams: true}
	if early {
		tr.RememberedSettings = remembered
	}
	return &qConn{c: c, cc: tr.NewClientConn(c)}, nil
}

// installSender gives a carrier Q connection the client's own uplink sender once its handshake is confirmed: turbo
// (ROME-v1 §9.2) at turboUp bytes per second, or BBRv1 with PROBE_RTT at 0.75 of the BDP for sender bbrq. It is the
// connection's first installed controller, which spends none of the fork's interval (quic-go patch 19). Until then the
// connection sends its handshake with the Config's BBRv1; the new controller starts afresh, from STARTUP, before the
// session's flows have sent much. When the breaker ends turbo, the -cc sender takes over as soon as the fork allows.
func installSender(c *quic.Conn, sender string, turboUp uint64, ev *events) {
	var ctrl congestion.Controller
	switch {
	case turboUp > 0:
		ctrl = cuventransport.NewTurbo(float64(turboUp), func(rate float64, end bool) {
			// The breaker runs on the connection's loop: nothing here may block.
			go ev.log("uplink_turbo_breaker", map[string]any{"rate": rate, "end": end})
			if end {
				go retrySender(c, ccFor(sender), false)
			}
		})
	case sender == "bbrq":
		ctrl = ccFor(sender)
	default:
		return // the configured BBRv1 or NewReno stays
	}
	go retrySender(c, ctrl, true)
}

// ccFor is the controller of a -cc value.
func ccFor(sender string) congestion.Controller {
	switch sender {
	case "bbrq":
		return congestion.BBRv1BDPProbe()
	case "bbr":
		return congestion.BBRv1()
	}
	return congestion.NewReno()
}

// retrySender installs ctrl as soon as the connection allows it: once the handshake is confirmed, and for a later
// controller once the fork's interval has passed.
func retrySender(c *quic.Conn, ctrl congestion.Controller, initial bool) {
	for {
		var err error
		if initial {
			err = c.SetInitialCongestionControl(ctrl)
		} else {
			err = c.SetCongestionControl(ctrl)
		}
		// Too soon is final for a first install (a controller is already in place), and worth waiting out for a
		// later one.
		if !errors.Is(err, quic.ErrHandshakeNotConfirmed) && (initial || !errors.Is(err, quic.ErrCongestionControlTooSoon)) {
			return
		}
		select {
		case <-c.Context().Done():
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// dialPersona dials carrier Q with a browser's first flight (ROME-v1 §4.4): the persona's TLS ClientHello through
// uTLS, its transport parameters and windows, its Initial layout and first packet number (chrometls, quic-go patches
// 7 to 9 and 30). The pin, or the system roots, authenticate the server; the persona never offers 0-RTT.
func dialPersona(ctx context.Context, udp *net.UDPAddr, l *rome.Link, tc *tls.Config, base *quic.Config, p *persona.Spec) (*quic.Conn, error) {
	// A socket per connection: the client SCID is empty, as Chromium's (ROME-v1 §4.4); quic.Dial's single-use
	// transport is the one that allows it.
	own := p.Clone()
	own.Initial.SCIDLength = 0
	config, err := chrometls.QUICPersonaConfig(base, chrometls.QUICOptions{Persona: own, Pin: l.Pin, OwnSocket: true})
	if err != nil {
		return nil, err
	}
	// The persona's Initial size (Chromium's 1250, 1280 in builtin.json) is dropped on a 1280-byte path MTU (IPv6's
	// minimum, a cellular 464XLAT path): capped at QUIC's minimum, as the Solomon client caps it (wg/https3.go), at the
	// cost of a first flight smaller than the browser's.
	config.InitialPacketSize = min(config.InitialPacketSize, quicInitialPacketSize)
	sock, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	c, err := quic.Dial(ctx, sock, udp, tc, config)
	if err != nil {
		_ = sock.Close()
		return nil, err
	}
	go func() {
		<-c.Context().Done()
		_ = sock.Close() // quic.Dial's transport does not close a socket it was given
	}()
	return c, nil
}

func (q *qConn) open(ctx context.Context, req *http.Request) (*stream, error) {
	str, err := q.cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	if err := str.SendRequestHeader(req); err != nil {
		str.CancelWrite(0)
		return nil, err
	}
	s := &stream{w: str, r: str, rsp: make(chan response, 1), q: str, abort: func() {
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	}}
	go func() {
		rsp, err := str.ReadResponse()
		s.rsp <- response{rsp, err}
	}()
	return s, nil
}

func (q *qConn) state() tls.ConnectionState      { return q.c.ConnectionState().TLS }
func (q *qConn) exporter() rome.Exporter         { return q.c.ConnectionState().ExportKeyingMaterial }
func (q *qConn) complete() <-chan struct{}       { return q.c.HandshakeComplete() }
func (q *qConn) used0RTT() bool                  { return q.c.ConnectionState().Used0RTT }
func (q *qConn) carrier() string                 { return "q" }
func (q *qConn) close()                          { _ = q.c.CloseWithError(0, "") }
func (q *qConn) settings() <-chan struct{}       { return q.cc.ReceivedSettings() }
func (q *qConn) serverSettings() *http3.Settings { return q.cc.Settings() }

// tConn is carrier T.
type tConn struct {
	tc   *tls.Conn
	cc   *http2.ClientConn
	done chan struct{}
}

func dialT(ctx context.Context, l *rome.Link, addr string, cache tls.ClientSessionCache) (*tConn, error) {
	d := &tls.Dialer{Config: tlsConfig(l, "h2", cache), NetDialer: &net.Dialer{KeepAlive: 15 * time.Second}}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tc := nc.(*tls.Conn)
	cc, err := (&http2.Transport{}).NewClientConn(tc)
	if err != nil {
		tc.Close()
		return nil, err
	}
	done := make(chan struct{})
	close(done)
	return &tConn{tc: tc, cc: cc, done: done}, nil
}

func (t *tConn) open(ctx context.Context, req *http.Request) (*stream, error) {
	pr, pw := io.Pipe()
	req.Body = pr
	req.ContentLength = -1
	s := &stream{w: pw, rsp: make(chan response, 1)}
	var once sync.Once
	var body io.ReadCloser
	var mu sync.Mutex
	s.abort = func() {
		once.Do(func() {
			pw.CloseWithError(errors.New("aborted"))
			mu.Lock()
			if body != nil {
				body.Close()
			}
			mu.Unlock()
		})
	}
	rr := &lazyReader{}
	s.r = rr
	go func() {
		rsp, err := t.cc.RoundTrip(req.WithContext(ctx))
		if err == nil {
			mu.Lock()
			body = rsp.Body
			mu.Unlock()
			rr.set(rsp.Body)
		} else {
			rr.fail(err)
		}
		s.rsp <- response{rsp, err}
	}()
	return s, nil
}

func (t *tConn) state() tls.ConnectionState { return t.tc.ConnectionState() }
func (t *tConn) exporter() rome.Exporter {
	st := t.tc.ConnectionState()
	return st.ExportKeyingMaterial
}
func (t *tConn) complete() <-chan struct{} { return t.done }
func (t *tConn) used0RTT() bool            { return false }
func (t *tConn) carrier() string           { return "t" }
func (t *tConn) close()                    { _ = t.cc.Close(); _ = t.tc.Close() }

// lazyReader reads a response body that arrives later.
type lazyReader struct {
	mu    sync.Mutex
	ready chan struct{}
	r     io.Reader
	err   error
	once  sync.Once
}

func (l *lazyReader) init() { l.once.Do(func() { l.ready = make(chan struct{}) }) }

func (l *lazyReader) set(r io.Reader) {
	l.init()
	l.mu.Lock()
	l.r = r
	l.mu.Unlock()
	close(l.ready)
}

func (l *lazyReader) fail(err error) {
	l.init()
	l.mu.Lock()
	l.err = err
	l.mu.Unlock()
	close(l.ready)
}

func (l *lazyReader) Read(b []byte) (int, error) {
	l.init()
	<-l.ready
	l.mu.Lock()
	r, err := l.r, l.err
	l.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return r.Read(b)
}

// request builds a CONNECT request with the connection's authorization value and extra fields.
func request(target, auth string, extra http.Header) *http.Request {
	h := http.Header{"Authorization": {auth}, "User-Agent": {""}}
	for k, v := range extra {
		h[k] = v
	}
	return &http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Host: target}, Header: h}
}

// sessionRequest is the session request of a carrier (ROME-v1 §5.1).
func sessionRequest(c conn, authority, auth string, newSession bool) *http.Request {
	extra := http.Header{rome.HeaderPad: {rome.RandomPad(32)}}
	if newSession {
		extra.Set(rome.HeaderResume, "?0")
	}
	if c.carrier() == "t" {
		extra.Set(rome.HeaderSession, "?1")
		return request(authority, auth, extra)
	}
	r := request(authority, auth, extra)
	r.Proto = "rome"
	r.URL = &url.URL{Scheme: "https", Host: authority, Path: "/"}
	return r
}

// quicInitialPacketSize is the client's largest QUIC Initial: QUIC's minimum (RFC 9000 §14.1), so the handshake
// crosses a 1280-byte path MTU.
const quicInitialPacketSize = 1200
