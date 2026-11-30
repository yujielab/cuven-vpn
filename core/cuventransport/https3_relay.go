package cuventransport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

const (
	https3RequestTimeout = 5 * time.Second
	// https3HandshakeIdleTimeout bounds how long a stalled handshake holds a
	// connection slot. quic-go allows twice as long for a whole handshake.
	https3HandshakeIdleTimeout = 3 * time.Second
	defaultPreAuthTimeout      = 5 * time.Second
	https3IdleTimeout          = 15 * time.Second
	// preAuthBudget is the number of QUIC connections admitted beyond
	// MaxPeers, for clients that have not yet sent an authorized
	// CONNECT-UDP request and for visitors of the decoy site.
	preAuthBudget = 32
	// prefixConnectionFactor sets the limit on unauthorized connections per
	// IPv4 /24 or IPv6 /48 as a multiple of the per-IP limit.
	prefixConnectionFactor = 4
	// datagramLimitLifetime is how long a learned QUIC datagram limit is
	// kept before full-size envelopes are tried again, since path MTU
	// discovery can raise the limit.
	datagramLimitLifetime = 30 * time.Second
)

var errHTTPS3Busy = errors.New("HTTPS/3 connection limit reached")

// preAuthEvictAfter is how long HTTP/3 serves an unauthorized connection
// before a new validated connection may take its slot at a limit. Tests
// change it.
var preAuthEvictAfter = time.Second

// HTTPS3Options configures the HTTP/3 relay and the decoy website it shows to
// every request that is not an authorized CONNECT-UDP request.
type HTTPS3Options struct {
	// DecoyURL is an http or https origin that receives decoy requests
	// through a reverse proxy. Client addresses are not forwarded.
	DecoyURL string
	// DecoyDir is a directory of static files served when DecoyURL is
	// empty. Directories are never listed and dot files are hidden. With
	// neither option every decoy request gets an empty 404 response.
	DecoyDir string
	// PreAuthTimeout closes a connection that has not been authorized by a
	// valid CONNECT-UDP request this long after HTTP/3 starts serving it.
	// Zero selects five seconds.
	PreAuthTimeout time.Duration
	// MaxConnectionsPerIP limits concurrent QUIC connections per IPv4
	// address or IPv6 /64 once their address is validated. While fewer than
	// a quarter of the budget is in use, as many more may be in a handshake
	// that has not validated the address yet, for at most six seconds.
	// Zero selects RelayConfig.MaxPeersPerIP. Unauthorized connections are
	// also limited to four times this value per IPv4 /24 or IPv6 /48.
	MaxConnectionsPerIP int
}

// ServeHTTPS3Relay owns conn and runs a fixed-target HTTP/3 CONNECT-UDP
// service carrying version 3 envelopes. Each configured key has its own
// request path from ConnectUDPPathForKey.
//
// At most MaxPeers authorized connections and 32 further connections are
// admitted. Connections that are not authorized within the pre-auth timeout
// are closed, so unauthenticated clients cannot hold slots. When a validated
// connection finds its per-IP, per-network or total limit reached, it takes
// the slot of the oldest unauthorized connection in the way that HTTP/3 has
// served for at least a second, so clients that reconnect quickly cannot keep
// others out. QUIC Retry validates client addresses once a quarter of the
// connection budget is in use or an address reaches its per-IP limit, so
// spoofed handshakes cannot exhaust the budget or the per-IP limit of another
// address, and they never displace another connection.
func ServeHTTPS3Relay(ctx context.Context, conn *net.UDPConn, tlsConfig *tls.Config, cfg RelayConfig, opts HTTPS3Options) error {
	if conn == nil {
		return errors.New("HTTPS/3 relay requires a bound UDP socket")
	}
	defer conn.Close()
	if !hasCertificate(tlsConfig) {
		return errors.New("HTTPS/3 relay requires a TLS certificate")
	}
	if cfg.Version != 0 && cfg.Version != Version3 {
		return errors.New("HTTPS/3 relay requires Cuven envelope version 3")
	}
	keys, err := applyRelayDefaults(&cfg)
	if err != nil {
		return err
	}
	if opts.PreAuthTimeout == 0 {
		opts.PreAuthTimeout = defaultPreAuthTimeout
	}
	if opts.MaxConnectionsPerIP == 0 {
		opts.MaxConnectionsPerIP = cfg.MaxPeersPerIP
	}
	if opts.PreAuthTimeout < 0 || opts.MaxConnectionsPerIP < 0 {
		return errors.New("HTTPS/3 pre-auth timeout and per-IP limit must not be negative")
	}
	decoy, release, err := newDecoyHandler(opts)
	if err != nil {
		return err
	}
	defer release()
	relay := &https3Relay{
		routes:      make(map[string][]byte, len(keys)),
		upstream:    net.UDPAddrFromAddrPort(cfg.Upstream),
		idleTimeout: cfg.IdleTimeout,
		slots:       make(chan struct{}, cfg.MaxPeers),
		decoy:       decoy,
	}
	for _, key := range keys {
		path := ConnectUDPPathForKey(key)
		if _, duplicate := relay.routes[path]; duplicate {
			return errors.New("two relay keys share a CONNECT-UDP path")
		}
		relay.routes[path] = key
	}
	admission := newHTTPS3Admission(cfg.MaxPeers+preAuthBudget, opts.MaxConnectionsPerIP)
	transport := &quic.Transport{
		Conn:                conn,
		VerifySourceAddress: admission.requireRetry,
		ConnContext:         admission.connContext,
	}
	defer transport.Close()
	quicTLS := tlsConfig.Clone()
	quicTLS.MinVersion = tls.VersionTLS13
	quicListener, err := transport.Listen(http3.ConfigureTLSConfig(quicTLS), &quic.Config{
		EnableDatagrams:                true,
		HandshakeIdleTimeout:           https3HandshakeIdleTimeout,
		MaxIdleTimeout:                 max(https3IdleTimeout, cfg.IdleTimeout),
		MaxIncomingStreams:             16,
		MaxIncomingUniStreams:          8,
		InitialStreamReceiveWindow:     64 * 1024,
		MaxStreamReceiveWindow:         256 * 1024,
		InitialConnectionReceiveWindow: 128 * 1024,
		MaxConnectionReceiveWindow:     512 * 1024,
	})
	if err != nil {
		return err
	}
	defer quicListener.Close()
	preAuthTimeout := opts.PreAuthTimeout
	server := &http3.Server{
		Handler:           http.HandlerFunc(relay.serveHTTP),
		EnableDatagrams:   true,
		MaxHeaderBytes:    8192,
		ReadHeaderTimeout: https3RequestTimeout,
		IdleTimeout:       https3IdleTimeout,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			admission.serve(conn, preAuthTimeout)
			return ctx
		},
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	err = server.ServeListener(quicListener)
	server.Close()
	return relayReadError(ctx, err)
}

// https3Admission bounds QUIC connections in total, per IP and per network.
// A connection counts as pending for its IP until its address is validated by
// Retry or by a completed handshake, so spoofed Initial packets cannot use up
// the validated per-IP allowance of the address they claim.
type https3Admission struct {
	budget    int
	perIP     int
	perPrefix int // Unauthorized validated connections per wide prefix.
	mu        sync.Mutex
	total     int
	pending   map[netip.Addr]int // Per IP bucket.
	validated map[netip.Addr]int // Per IP bucket.
	preAuth   map[netip.Addr]int // Validated and unauthorized, per wide prefix.
	slots     map[*https3Slot]struct{}
}

func newHTTPS3Admission(budget, perIP int) *https3Admission {
	return &https3Admission{
		budget:    budget,
		perIP:     perIP,
		perPrefix: min(budget, prefixConnectionFactor*perIP),
		pending:   make(map[netip.Addr]int),
		validated: make(map[netip.Addr]int),
		preAuth:   make(map[netip.Addr]int),
		slots:     make(map[*https3Slot]struct{}),
	}
}

type https3SlotKey struct{}

type https3Slot struct {
	admission *https3Admission
	bucket    netip.Addr // IP bucket.
	prefix    netip.Addr // Wide prefix.
	claimed   atomic.Bool
	// Guarded by admission.mu.
	validated  bool
	authorized bool
	released   bool
	conn       *quic.Conn // Set once HTTP/3 serves the connection.
	served     time.Time
	evict      func() // Closes conn without waiting; set with it.
}

// requireRetry is called for Initial packets without a valid token.
func (a *https3Admission) requireRetry(addr net.Addr) bool {
	bucket := addrBucket(addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.total >= max(1, a.budget/4) || a.pending[bucket]+a.validated[bucket] >= a.perIP
}

func (a *https3Admission) connContext(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	bucket := addrBucket(info.RemoteAddr)
	prefix := widePrefix(bucket)
	a.mu.Lock()
	defer a.mu.Unlock()
	if info.AddrVerified {
		if !a.makeRoomLocked(time.Now(), bucket, prefix, true) {
			return nil, errHTTPS3Busy
		}
		a.validated[bucket]++
		a.preAuth[prefix]++
	} else {
		// The address may be spoofed, so the connection displaces no
		// other. Retry is required from a quarter of the budget on, so
		// unvalidated handshakes cannot accumulate under load.
		if a.total >= a.budget || a.pending[bucket]+a.validated[bucket] >= a.perIP {
			return nil, errHTTPS3Busy
		}
		a.pending[bucket]++
	}
	a.total++
	slot := &https3Slot{admission: a, bucket: bucket, prefix: prefix, validated: info.AddrVerified}
	a.slots[slot] = struct{}{}
	context.AfterFunc(ctx, slot.release)
	return context.WithValue(ctx, https3SlotKey{}, slot), nil
}

// makeRoomLocked reports whether one more validated, unauthorized connection
// from bucket fits the limits, evicting the oldest evictable connection that
// is in the way when it does not. A single eviction always suffices: a
// connection from the same IP bucket also frees room in its network and in
// the total, and one from the same network also frees room in the total.
// countTotal is false when the connection is already counted in the total.
func (a *https3Admission) makeRoomLocked(now time.Time, bucket, prefix netip.Addr, countTotal bool) bool {
	var inTheWay func(*https3Slot) bool
	switch {
	case a.validated[bucket] >= a.perIP:
		inTheWay = func(s *https3Slot) bool { return s.bucket == bucket }
	case a.preAuth[prefix] >= a.perPrefix:
		inTheWay = func(s *https3Slot) bool { return s.prefix == prefix }
	case countTotal && a.total >= a.budget:
		inTheWay = func(*https3Slot) bool { return true }
	default:
		return true
	}
	var oldest *https3Slot
	for s := range a.slots {
		if s.evict == nil || s.authorized || now.Sub(s.served) < preAuthEvictAfter || !inTheWay(s) {
			continue
		}
		if oldest == nil || s.served.Before(oldest.served) {
			oldest = s
		}
	}
	if oldest == nil {
		return false
	}
	oldest.releaseLocked()
	oldest.evict()
	return true
}

// serve runs when HTTP/3 starts serving conn, after its handshake. It
// promotes the connection to a validated address and arms the pre-auth
// timeout.
func (a *https3Admission) serve(conn *quic.Conn, preAuthTimeout time.Duration) {
	slot, _ := conn.Context().Value(https3SlotKey{}).(*https3Slot)
	evict := func() { go conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "") }
	if slot == nil || !slot.serve(conn, time.Now(), evict) {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "")
		return
	}
	timer := time.AfterFunc(preAuthTimeout, func() {
		if !slot.isAuthorized() {
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		}
	})
	context.AfterFunc(conn.Context(), func() { timer.Stop() })
}

// serve records that HTTP/3 serves the slot's connection, whose handshake
// has validated its address. evict closes the connection without waiting.
func (s *https3Slot) serve(conn *quic.Conn, now time.Time, evict func()) bool {
	a := s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.released {
		return false
	}
	if !s.validated {
		if !a.makeRoomLocked(now, s.bucket, s.prefix, false) {
			return false
		}
		decrement(a.pending, s.bucket)
		a.validated[s.bucket]++
		a.preAuth[s.prefix]++
		s.validated = true
	}
	s.conn, s.served, s.evict = conn, now, evict
	return true
}

// connection returns the served connection, or nil.
func (s *https3Slot) connection() *quic.Conn {
	s.admission.mu.Lock()
	defer s.admission.mu.Unlock()
	return s.conn
}

// authorize exempts a served connection from the pre-auth timeout and from
// eviction. It fails if the slot has already been given up.
func (s *https3Slot) authorize() bool {
	a := s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.released || s.evict == nil {
		return false
	}
	if !s.authorized {
		s.authorized = true
		decrement(a.preAuth, s.prefix)
	}
	return true
}

func (s *https3Slot) isAuthorized() bool {
	s.admission.mu.Lock()
	defer s.admission.mu.Unlock()
	return s.authorized
}

func (s *https3Slot) release() {
	s.admission.mu.Lock()
	defer s.admission.mu.Unlock()
	s.releaseLocked()
}

func (s *https3Slot) releaseLocked() {
	a := s.admission
	if s.released {
		return
	}
	s.released = true
	delete(a.slots, s)
	a.total--
	if !s.validated {
		decrement(a.pending, s.bucket)
		return
	}
	decrement(a.validated, s.bucket)
	if !s.authorized {
		decrement(a.preAuth, s.prefix)
	}
}

func decrement(counts map[netip.Addr]int, bucket netip.Addr) {
	if counts[bucket]--; counts[bucket] <= 0 {
		delete(counts, bucket)
	}
}

type https3Relay struct {
	routes      map[string][]byte // CONNECT-UDP path to relay key.
	upstream    *net.UDPAddr
	idleTimeout time.Duration
	slots       chan struct{}
	decoy       http.Handler
}

func (h *https3Relay) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.serveConnectUDP(w, r) {
		h.decoy.ServeHTTP(w, r)
	}
}

// serveConnectUDP handles an authorized CONNECT-UDP request and reports
// whether it did. Any other request, including one with a wrong path or
// authorization, is left to the decoy.
func (h *https3Relay) serveConnectUDP(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodConnect || r.Proto != ConnectUDPProtocol || r.TLS == nil ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get(http3.CapsuleProtocolHeader) != ConnectUDPCapsuleValue {
		return false
	}
	key, ok := h.routes[r.URL.EscapedPath()]
	if !ok {
		return false
	}
	authorization, err := HTTPS3Authorization(key, *r.TLS)
	if err != nil || !hmac.Equal([]byte(authorization), []byte(r.Header.Get("Authorization"))) {
		return false
	}
	slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot)
	var conn *quic.Conn
	if slot != nil {
		conn = slot.connection()
	}
	if conn == nil {
		return false
	}
	if !slot.claimed.CompareAndSwap(false, true) {
		http.Error(w, "one CONNECT-UDP stream per connection", http.StatusConflict)
		return true
	}
	defer slot.claimed.Store(false)
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "relay busy", http.StatusServiceUnavailable)
		return true
	}
	if !slot.authorize() {
		http.Error(w, "relay busy", http.StatusServiceUnavailable)
		return true
	}
	// From here the connection is exempt from the pre-auth timeout, so it
	// must not outlive this stream: every way out closes it.
	stream := w.(http3.HTTPStreamer).HTTPStream()
	codec, err := NewHTTPS3Codec(key, *r.TLS, stream.StreamID())
	if err != nil {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestRejected), "")
		return true
	}
	w.Header().Set(http3.CapsuleProtocolHeader, ConnectUDPCapsuleValue)
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestCanceled), "")
		return true
	}
	h.forward(r.Context(), conn, stream, codec)
	return true
}

// forward relays one CONNECT-UDP stream. Replays need no relay-side cache
// here: the codec key is unique to this stream and QUIC discards duplicate
// packets, so only the authorized client can deliver envelopes.
func (h *https3Relay) forward(parent context.Context, conn *quic.Conn, stream *http3.Stream, codec *Codec) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
		conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	})
	var workers sync.WaitGroup
	var peer *net.UDPConn
	defer func() {
		cancel()
		if peer != nil {
			peer.Close()
		}
		workers.Wait()
		stop()
	}()

	var sendMu sync.Mutex
	writer := &limitedDatagramWriter{stream: stream, prefix: 1 + quicvarint.Len(uint64(stream.StreamID()/4))}
	send := func(kind Kind, data []byte) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		packet, err := codec.SealLimit(ServerToClient, kind, data, writer.maxEnvelope(time.Now()))
		if err != nil {
			return err
		}
		return SendConnectUDP(writer, packet)
	}

	incoming := make(chan []byte, 16)
	workers.Go(func() {
		defer cancel()
		for {
			packet, err := stream.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if envelope, ok := ParseConnectUDPDatagram(packet); ok {
				select {
				case incoming <- envelope:
				default:
				}
			}
		}
	})
	workers.Go(func() {
		defer cancel()
		parser := http3.NewCapsuleParser(stream)
		var scratch [MaxDatagramSize]byte
		for {
			packet, err := ReadConnectUDPCapsule(parser, scratch[:])
			if err != nil {
				return
			}
			select {
			case incoming <- bytes.Clone(packet):
			case <-ctx.Done():
				return
			}
		}
	})

	var cleartext [MaxDatagramSize]byte
	activity := time.AfterFunc(https3RequestTimeout, cancel)
	defer activity.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-incoming:
			kind, payload, err := codec.OpenTo(ClientToServer, cleartext[:0], packet)
			if err != nil {
				continue
			}
			if kind == Probe {
				// The policy sizes the ACK on its own, so it does not mirror the probe.
				if err := send(ProbeAck, payload); err != nil {
					return
				}
				continue
			}
			if !isWireGuardFrame(payload) {
				continue
			}
			if peer == nil {
				peer, err = net.DialUDP("udp", nil, h.upstream)
				if err != nil {
					return
				}
				workers.Go(func() {
					defer cancel()
					var response [MaxPayloadSize + 1]byte
					for {
						n, err := peer.Read(response[:])
						if err != nil {
							return
						}
						if isWireGuardFrame(response[:n]) && send(Data, response[:n]) != nil {
							return
						}
					}
				})
			}
			if _, err := peer.Write(payload); err != nil {
				return
			}
			activity.Reset(h.idleTimeout)
		}
	}
}

// limitedDatagramWriter remembers the largest envelope the QUIC connection
// accepted as a datagram, so padding does not push packets onto the stream.
// Its caller serializes access.
type limitedDatagramWriter struct {
	stream  *http3.Stream
	prefix  int // Quarter stream ID and context ID bytes in each datagram.
	limit   int
	learned time.Time
}

func (w *limitedDatagramWriter) maxEnvelope(now time.Time) int {
	if w.limit == 0 || now.Sub(w.learned) >= datagramLimitLifetime {
		return MaxDatagramSize
	}
	return w.limit
}

func (w *limitedDatagramWriter) SendDatagram(data []byte) error {
	err := w.stream.SendDatagram(data)
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		w.limit = max(1, int(tooLarge.MaxDatagramPayloadSize)-w.prefix)
		w.learned = time.Now()
	}
	return err
}

func (w *limitedDatagramWriter) TryWriteAll(data []byte) error {
	return w.stream.TryWriteAll(data)
}
