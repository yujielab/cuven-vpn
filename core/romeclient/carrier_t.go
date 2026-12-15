package romeclient

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/internal/idletick"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// Carrier T (ROME-v1 §4.2), lifted from cuven-rome-labclient's dialT: HTTP/2 over TLS 1.3 over TCP, ALPN h2 and
// http/1.1 offered and h2 required, X25519MLKEM768 required (requirePQ). With Config.Persona the handshake is the TLS
// persona's (chrometls stage A: Chrome's ClientHello, which offers h2 and http/1.1 itself); without it crypto/tls
// with tlsConfig. It has no HTTP datagrams: UDP payloads go in DATAGRAM capsules (D1), and Stream's datagram methods
// return ErrNoDatagrams.
//
// Receive windows: x/net/http2 sets a stream's window once, from the connection's settings, and has no per-stream
// update. Every stream gets maxReceiveWindow (the cap ROME-CLIENT §5 puts on RaiseReceiveWindow), so
// RaiseReceiveWindow has nothing left to grow on T. The connection window is the same. Carrier Q grows its window
// only within windowAllowed (≤ min(¾ RESUME_BUFFER, 2 MiB), S1); T's fixed 2 MiB can exceed ¾ RESUME_BUFFER on a
// server configured below about 2.7 MiB, which costs only resumability, not correctness (speed first, spec §6.5).

const (
	tcpDialTimeout = 10 * time.Second
	tcpKeepAlive   = 15 * time.Second
	// h2MaxHeaderListSize is SETTINGS_MAX_HEADER_LIST_SIZE, as Chrome sends it (and chrometls's carrier).
	h2MaxHeaderListSize = 262144
)

func init() {
	dialers[CarrierT] = func(ctx context.Context, cfg *Config, _ CarrierKind, addr netip.AddrPort, cache tls.ClientSessionCache,
		_ *EarlyState) (Carrier, error) {
		t, err := dialT(ctx, cfg, addr, cache)
		if err != nil {
			return nil, err // never a nil *tCarrier in a non-nil Carrier
		}
		return t, nil
	}
}

// tCarrier is carrier T.
type tCarrier struct {
	nc       net.Conn
	cc       *http2.ClientConn
	sni      string
	exporter rome.Exporter
	done     chan struct{}
	close    sync.Once
	heard    *countConn // recover-keep (recover.go): the bytes read; nil without it
}

// Received counts the bytes read from the server (heardCounter).
func (t *tCarrier) Received() uint64 {
	if t.heard == nil {
		return 0
	}
	return t.heard.n.Load()
}

// dialT dials carrier T to addr. There is no 0-RTT on T: a resumed TLS session saves the full handshake only.
func dialT(ctx context.Context, cfg *Config, addr netip.AddrPort, cache tls.ClientSessionCache) (*tCarrier, error) {
	l := &cfg.Link
	d := &net.Dialer{Timeout: tcpDialTimeout, KeepAlive: tcpKeepAlive, Control: tControl(tLowat())}
	raw, err := dialTCP(ctx, cfg, d, addr.String())
	if err != nil {
		return nil, err
	}
	var heard *countConn
	if exp.On(expKeep) {
		heard = &countConn{Conn: raw}
		raw = heard
	}
	var (
		nc       net.Conn
		cc       *http2.ClientConn
		exporter rome.Exporter
	)
	if cfg.Persona {
		// chrometls closes raw on failure, requires TLS 1.3 and ALPN h2, and checks the pin or the system roots.
		// Its session cache is uTLS's, not crypto/tls's: a persona connection does not resume. Known cost (v1,
		// accepted by hs): a full TLS handshake every time, one more round trip than a resumed connection.
		uc, err := chrometls.Client(ctx, raw, chrometls.Options{ServerName: l.SNI, Pin: l.Pin})
		if err != nil {
			return nil, err
		}
		if chrometls.KeyExchange(uc) != tls.X25519MLKEM768 {
			_ = uc.Close()
			return nil, errors.New("romeclient: the server did not negotiate X25519MLKEM768")
		}
		if cc, err = chrometls.NewHTTP2ClientConnWindow(uc, int(receiveWindowCap())); err != nil {
			_ = uc.Close()
			return nil, err
		}
		state := uc.ConnectionState()
		nc, exporter = uc, state.ExportKeyingMaterial
	} else {
		tc := tls.Client(raw, tlsConfig(l, []string{"h2", "http/1.1"}, carrierCache(cache, "rome-t/")))
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		cs := tc.ConnectionState()
		if err := requirePQ(cs); err != nil {
			_ = tc.Close()
			return nil, err
		}
		if cs.NegotiatedProtocol != "h2" {
			// http/1.1 is offered as a browser does; a Rome server answers h2, anything else is the website.
			_ = tc.Close()
			return nil, errors.New("romeclient: the server did not negotiate HTTP/2")
		}
		if cc, err = newH2ClientConn(tc); err != nil {
			_ = tc.Close()
			return nil, err
		}
		nc, exporter = tc, cs.ExportKeyingMaterial
	}
	t := &tCarrier{nc: nc, cc: cc, sni: strings.ToLower(l.SNI), exporter: exporter, done: make(chan struct{}), heard: heard}
	go t.watch()
	return t, nil
}

// carrierCache keeps carrier T's TLS sessions under keys of their own (review P): crypto/tls keys a session by SNI
// on both carriers, so a T session would replace carrier Q's, the only one that can carry 0-RTT.
func carrierCache(cache tls.ClientSessionCache, prefix string) tls.ClientSessionCache {
	if cache == nil {
		return nil
	}
	return prefixedCache{cache, prefix}
}

type prefixedCache struct {
	tls.ClientSessionCache
	prefix string
}

func (p prefixedCache) Get(key string) (*tls.ClientSessionState, bool) {
	return p.ClientSessionCache.Get(p.prefix + key)
}

func (p prefixedCache) Put(key string, cs *tls.ClientSessionState) {
	p.ClientSessionCache.Put(p.prefix+key, cs)
}

// newH2ClientConn starts HTTP/2 on c as chrometls does for the persona: no compression, no idle PINGs (the session
// keeps the path, spec §5.5), Chrome's header list size, and maxReceiveWindow per stream and per connection.
func newH2ClientConn(c net.Conn) (*http2.ClientConn, error) {
	// x/net/http2 takes receive windows only from a net/http Transport's HTTP2Config; this one never dials.
	carrier := &http.Transport{HTTP2: &http.HTTP2Config{
		MaxReceiveBufferPerConnection: int(receiveWindowCap()),
		MaxReceiveBufferPerStream:     int(receiveWindowCap()),
	}}
	transport, err := http2.ConfigureTransports(carrier)
	if err != nil {
		return nil, err
	}
	transport.DisableCompression = true
	transport.MaxHeaderListSize = h2MaxHeaderListSize
	transport.ReadIdleTimeout = 0
	transport.StrictMaxConcurrentStreams = true
	return transport.NewClientConn(c)
}

// watch closes done once the HTTP/2 connection can take no more requests (closed, GOAWAY, or a broken transport).
func (t *tCarrier) watch() {
	stop := make(chan struct{})
	// Quiet timers (quiet.go): with only the session stream open the period doubles, up to quietWatchMax.
	idletick.Run(stop, tWatchEvery, quietBackoff(quietWatchMax, &watchFires), func(time.Time) bool {
		st := t.cc.State()
		if st.Closed || st.Closing {
			_ = t.Close()
			close(stop)
			return false
		}
		select {
		case <-t.done:
			close(stop)
			return false
		default:
		}
		return st.StreamsActive > 1 || st.StreamsPending > 0 || st.StreamsReserved > 0
	})
}

// tWatchEvery is watch's period while flows are open.
const tWatchEvery = 250 * time.Millisecond

func (t *tCarrier) Kind() CarrierKind                  { return CarrierT }
func (t *tCarrier) Exporter() rome.Exporter            { return t.exporter }
func (t *tCarrier) ServerName() string                 { return t.sni }
func (t *tCarrier) HandshakeComplete() <-chan struct{} { return closedChan }
func (t *tCarrier) Early() bool                        { return false }
func (t *tCarrier) ServerH3Settings() *http3.Settings  { return nil }
func (t *tCarrier) Done() <-chan struct{}              { return t.done }

// Close closes the connection (no session close: the session stays resumable).
func (t *tCarrier) Close() error {
	t.close.Do(func() {
		_ = t.cc.Close()
		_ = t.nc.Close()
		close(t.done)
	})
	return nil
}

// closedChan is a closed channel: carrier T's handshake is complete before dialT returns.
var closedChan = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// Open sends req (a CONNECT) at once and returns its stream: the request body is a pipe, written to as the flow
// sends (optimistic data, spec §6.3), and the response arrives in the background.
func (t *tCarrier) Open(ctx context.Context, req *http.Request) (Stream, error) {
	select {
	case <-t.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	pr, pw := io.Pipe()
	// x/net/http2 resets the stream when the request's context ends, for the stream's whole life. As on carrier Q,
	// ctx bounds only the open (Response(ctx) bounds the wait for the answer): the session stream outlives the
	// attach's dial context, and a flow's stream its OpenTCP. Reset and the carrier's Close end it.
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	req = req.WithContext(rctx)
	req.Body = pr
	if n := tFrame(); n > 0 {
		req.Body = smallReads{pr, n}
	}
	req.ContentLength = -1
	s := &tStream{w: pw, body: newLazyBody(), rsp: make(chan response, 1), cancel: cancel}
	go func() {
		rsp, err := t.cc.RoundTrip(req)
		if err != nil {
			cancel()
			_ = pr.CloseWithError(err)
			s.body.fail(err)
		} else {
			s.body.set(rsp.Body)
		}
		s.rsp <- response{rsp, err}
	}()
	return s, nil
}

// tStream is a request stream on carrier T.
type tStream struct {
	w      *io.PipeWriter
	body   *lazyBody
	rsp    chan response
	once   sync.Once
	got    response
	reset  sync.Once
	cancel context.CancelFunc // ends the request's context once the stream is reset
}

func (s *tStream) Read(b []byte) (int, error)  { return s.body.Read(b) }
func (s *tStream) Write(b []byte) (int, error) { return s.w.Write(b) }

// CloseWrite ends the request body: x/net/http2 sends END_STREAM once the pipe is drained.
func (s *tStream) CloseWrite() error { return s.w.Close() }

func (s *tStream) Response(ctx context.Context) (*http.Response, error) {
	s.once.Do(func() {
		select {
		case s.got = <-s.rsp:
		case <-ctx.Done():
			s.got = response{err: ctx.Err()}
		}
	})
	return s.got.rsp, s.got.err
}

// Reset aborts both directions: closing the request body with an error and the response body makes x/net/http2
// send RST_STREAM.
func (s *tStream) Reset() {
	s.reset.Do(func() {
		// The request's context first: x/net/http2 then resets the stream itself, so closing the response body
		// does not wait on it. The close still takes the connection's write lock (a blocked TCP write holds it), so
		// it runs off the caller's goroutine: flows reset old-connection streams from install and end() (review A/B).
		s.cancel()
		_ = s.w.CloseWithError(errStreamReset)
		go s.body.abort()
	})
}

var errStreamReset = errors.New("romeclient: stream reset")

func (s *tStream) SendDatagram([]byte) error                       { return ErrNoDatagrams }
func (s *tStream) ReceiveDatagram(context.Context) ([]byte, error) { return nil, ErrNoDatagrams }
func (s *tStream) MaxDatagramPayload() int                         { return 0 }

// RaiseReceiveWindow does nothing on T: every stream already has maxReceiveWindow (see the file comment).
func (s *tStream) RaiseReceiveWindow(uint64) {}

// lazyBody is a response body that arrives later: Read waits for it, or for the request's failure.
type lazyBody struct {
	ready   chan struct{}
	mu      sync.Mutex
	body    io.ReadCloser
	err     error
	aborted bool
	setOnce sync.Once
}

func newLazyBody() *lazyBody { return &lazyBody{ready: make(chan struct{})} }

func (l *lazyBody) set(b io.ReadCloser) {
	l.setOnce.Do(func() {
		l.mu.Lock()
		l.body = b
		aborted := l.aborted
		l.mu.Unlock()
		if aborted {
			_ = b.Close()
		}
		close(l.ready)
	})
}

func (l *lazyBody) fail(err error) {
	l.setOnce.Do(func() {
		l.mu.Lock()
		l.err = err
		l.mu.Unlock()
		close(l.ready)
	})
}

// abort closes the body, now or when it arrives, and fails reads waiting for it.
func (l *lazyBody) abort() {
	l.mu.Lock()
	l.aborted = true
	b := l.body
	l.mu.Unlock()
	if b != nil {
		_ = b.Close()
		return
	}
	l.fail(errStreamReset)
}

func (l *lazyBody) Read(b []byte) (int, error) {
	<-l.ready
	l.mu.Lock()
	body, err := l.body, l.err
	l.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return body.Read(b)
}
