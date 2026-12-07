package cuventransport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const (
	// acmeTLSProtocol is the ALPN protocol of ACME TLS-ALPN-01 challenges
	// (RFC 8737).
	acmeTLSProtocol = "acme-tls/1"
	// decoyBodyLimit is the largest request body the decoy proxy forwards.
	decoyBodyLimit = 1 << 20
	// decoyBodyChunk is the unit in which the decoy proxy holds a body.
	decoyBodyChunk      = 32 << 10
	decoyMaxConnections = 512
	// decoyMaxConnectionsIP and decoyMaxConnectionsPrefix bound one address's and one network's connections (PROBE-D:
	// 64 per address, so a single-address prober sees no limit before 64; over it, the address's own oldest idle
	// connection is closed, not the newcomer refused). The network bound stays 128, as before.
	decoyMaxConnectionsIP     = 64
	decoyMaxConnectionsPrefix = 128
	decoyReadHeaderTimeout    = 10 * time.Second
	// decoyMaxStreams bounds the concurrent HTTP/2 requests of one TCP
	// connection, as MaxIncomingStreams does on QUIC.
	decoyMaxStreams = 16
	// cuvenHeaderPrefix starts the names of the feature headers.
	cuvenHeaderPrefix = "Cuven-"
)

// The TCP decoy's timeouts; HTTP/3 decoy requests get the same read and write
// deadlines. Tests shorten them. An authorized carrier stream clears its own.
var (
	decoyReadTimeout  = 30 * time.Second
	decoyWriteTimeout = 60 * time.Second
	decoyIdleTimeout  = 60 * time.Second
)

// decoyBodyBudget bounds the request bodies the decoy proxy holds at once,
// relay-wide: about 64 bodies of decoyBodyLimit. Tests shrink it.
//
// It keeps unauthenticated memory bounded on a TCP port with the carrier,
// whose HTTP/2 connections grant relayCarrierWindow (8 MiB): the server
// buffers a request body until its handler reads it, so a decoy that waited
// for its origin with the body unread let each of the 512 connections hold
// 8 MiB, 4 GiB in all, where Go's default window allowed 512 MiB. So the
// proxy reads every body, within this budget, before it asks the origin,
// and gets each part back once the origin has read it (holdBodies); the
// decoys that never use a body drop it at once (dropBody). What remains is
// this budget, plus what arrives between a request's headers and its
// handler's first read.
var decoyBodyBudget int64 = 64 << 20

// discardLog keeps net/http from logging client addresses, for example on
// failed TLS handshakes.
var discardLog = log.New(io.Discard, "", 0)

// newDecoyHandler returns the handler for every request that is not an
// authorized CONNECT-UDP request: a reverse proxy to opts.DecoyURL, static
// files from opts.DecoyDir, or, without either (the default install), with
// the server persona the reference file server over an empty site (an empty
// 404, as the persona's server gives it; E1), and without the persona the
// stock Go server's answer for a path it does not serve: http.NotFound's
// 19-byte text/plain 404 with nosniff, for every method (DESIGN19 PROBE-2:
// an empty 404 under Go's own headers was a Cuven-specific answer). The
// returned function releases the static file root.
func newDecoyHandler(opts HTTPS3Options) (http.Handler, func(), error) {
	h, release, err := newDecoy(opts)
	if err != nil {
		return nil, nil, err
	}
	if name := opts.ServerHeader; name != "" && opts.DecoyURL == "" {
		// DESIGN19 PROBE-2: one Server header on every decoy answer, on HTTP/1.1, HTTP/2 and HTTP/3 alike (a proxied
		// origin keeps its own).
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", name)
			inner.ServeHTTP(w, r)
		})
	}
	return countDecoy(h, opts.Counters), release, nil
}

func newDecoy(opts HTTPS3Options) (http.Handler, func(), error) {
	var handler http.Handler
	release := func() {}
	switch {
	case opts.DecoyURL != "" && opts.DecoyDir != "":
		return nil, nil, errors.New("decoy URL and decoy directory are mutually exclusive")
	case opts.DecoyURL != "":
		proxy, err := newDecoyProxy(opts.DecoyURL)
		if err != nil {
			return nil, nil, err
		}
		handler = holdBodies(proxy, decoyBodyLimit, &bodyBudget{limit: decoyBodyBudget})
	case opts.DecoyDir != "":
		root, err := os.OpenRoot(opts.DecoyDir)
		if err != nil {
			return nil, nil, fmt.Errorf("decoy directory: %w", err)
		}
		release = func() { root.Close() }
		if !opts.NoServerPersona {
			handler = dropBody(personaStatic(decoyFS{root.FS()}).ServeHTTP)
			break
		}
		files := http.FileServerFS(decoyFS{root.FS()})
		handler = dropBody(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			files.ServeHTTP(w, r)
		})
	case opts.DecoySite != nil:
		// DESIGN19 PROBE-2: the per-install generated site, with its own 404 page.
		handler = dropBody(generatedSiteHandler(opts.DecoySite).ServeHTTP)
	case !opts.NoServerPersona:
		// E1: with the persona and no site, the reference's file server over an empty site, so that every answer
		// (an empty 404, a 308 for CONNECT) matches the persona's headers byte for byte; the stock Go 404 under
		// the persona's headers belongs to no real server.
		handler = dropBody(personaStatic(emptyFS{}).ServeHTTP)
	default:
		return dropBody(http.NotFound), release, nil
	}
	// The persona's static decoy answers CONNECT itself, as the reference does (a 308 to "/"); the other decoys keep
	// the empty 404 for it.
	personaConnect := opts.DecoyURL == "" && (!opts.NoServerPersona || (opts.DecoyDir == "" && opts.DecoySite != nil))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && !personaConnect {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		handler.ServeHTTP(w, r)
	}), release, nil
}

// dropBody returns h, which never reads a request body, closing the body of
// an HTTP/2 request first: the server then discards what arrives for it and
// returns the connection's flow control, rather than buffering up to the
// connection window while h writes a slow response. An HTTP/1.1 body waits
// in the kernel, and HTTP/3's in quic-go's smaller windows; both are left as
// they were.
func dropBody(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && r.Body != nil {
			r.Body.Close()
		}
		h(w, r)
	})
}

// bodyBudget counts the bytes of the request bodies held in memory.
type bodyBudget struct {
	limit int64
	held  atomic.Int64
}

// take reserves n bytes and reports whether they fit the limit.
func (b *bodyBudget) take(n int64) bool {
	if b.held.Add(n) > b.limit {
		b.held.Add(-n)
		return false
	}
	return true
}

func (b *bodyBudget) give(n int64) { b.held.Add(-n) }

var (
	errBodyTooLarge = errors.New("decoy request body too large")
	errBodyBudget   = errors.New("decoy request bodies over budget")
)

// read reads body, at most limit bytes, into chunks of decoyBodyChunk taken
// from b, none of them empty on success. It returns the chunks and the bytes
// taken, which the caller gives back, also on error.
func (b *bodyBudget) read(body io.Reader, limit int64) (chunks [][]byte, taken int64, err error) {
	var n int64
	for {
		if len(chunks) == 0 || len(chunks[len(chunks)-1]) == decoyBodyChunk {
			if !b.take(decoyBodyChunk) {
				return chunks, taken, errBodyBudget
			}
			taken += decoyBodyChunk
			chunks = append(chunks, make([]byte, 0, decoyBodyChunk))
		}
		last := &chunks[len(chunks)-1]
		m, err := body.Read((*last)[len(*last):decoyBodyChunk])
		*last = (*last)[:len(*last)+m]
		if n += int64(m); n > limit {
			return chunks, taken, errBodyTooLarge
		}
		switch {
		case err == io.EOF:
			if len(*last) == 0 {
				// The body ended at a chunk boundary.
				chunks = chunks[:len(chunks)-1]
				b.give(decoyBodyChunk)
				taken -= decoyBodyChunk
			}
			return chunks, taken, nil
		case err != nil:
			return chunks, taken, err
		}
	}
}

// heldBody reads the chunks of a body that holdBodies read, each taken from
// budget. A chunk goes back to the budget as soon as it has been read, and
// the rest at Close: the budget then covers the bodies still waiting for
// the origin, not those the origin has read while their responses are
// written, possibly to a client that never reads them. The proxy's
// transport may read in a goroutine of its own, beside Close.
type heldBody struct {
	mu     sync.Mutex
	chunks [][]byte
	budget *bodyBudget
	closed bool
}

func (b *heldBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.closed:
		return 0, http.ErrBodyReadAfterClose
	case len(b.chunks) == 0:
		return 0, io.EOF
	}
	n := copy(p, b.chunks[0])
	if b.chunks[0] = b.chunks[0][n:]; len(b.chunks[0]) == 0 {
		b.chunks[0] = nil
		b.chunks = b.chunks[1:]
		b.budget.give(decoyBodyChunk)
	}
	return n, nil
}

// Close gives the chunks not yet read back to the budget.
func (b *heldBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		b.budget.give(int64(len(b.chunks)) * decoyBodyChunk)
		b.chunks = nil
	}
	return nil
}

// holdBodies returns h, the decoy proxy, behind a handler that first reads
// the request body, at most limit bytes, into memory taken from budget, as a
// buffering reverse proxy does. h then never leaves a body unread in the
// server's flow-control buffers while it waits for the origin; a body over
// limit gets 413, and one that does not fit the budget 503, without asking
// the origin. The budget gets each chunk back once the origin's transport
// has read it (heldBody), and the rest when h returns. (ReverseProxy does
// not pass its transport's Close on to the body.)
func holdBodies(h http.Handler, limit int64, budget *bodyBudget) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
			h.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > limit {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		chunks, taken, err := budget.read(r.Body, limit)
		if err != nil {
			budget.give(taken)
			switch {
			case errors.Is(err, errBodyTooLarge):
				w.WriteHeader(http.StatusRequestEntityTooLarge)
			case errors.Is(err, errBodyBudget):
				w.WriteHeader(http.StatusServiceUnavailable)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		held := *r
		held.TransferEncoding = nil
		held.ContentLength = 0
		for _, chunk := range chunks {
			held.ContentLength += int64(len(chunk))
		}
		held.Body = http.NoBody
		if held.ContentLength > 0 {
			body := &heldBody{chunks: chunks, budget: budget}
			defer body.Close()
			held.Body = body
		}
		h.ServeHTTP(w, &held)
	})
}

func newDecoyProxy(raw string) (http.Handler, error) {
	target, err := url.Parse(raw)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" ||
		target.User != nil || target.Fragment != "" {
		return nil, errors.New("decoy URL must be an absolute http or https URL without credentials")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return &httputil.ReverseProxy{
		// Rewrite drops inbound X-Forwarded-* headers and, because
		// SetXForwarded is not called, never reveals client addresses.
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target) // Also replaces the Host header with the target host.
			stripCarrierHeaders(r.Out.Header)
			// A request that arrived in 0-RTT data (Rome's -rome-0rtt lets the listener accept it) can be replayed:
			// tell the origin, as the persona reference does, so it can answer 425 (RFC 8470).
			// A client's own Early-Data passes as it came (RFC 8470 §5.2: an intermediary does not remove it).
			if r.In.TLS != nil && !r.In.TLS.HandshakeComplete {
				r.Out.Header.Set("Early-Data", "1")
			}
		},
		Transport: &http.Transport{
			DialContext:            dialer.DialContext,
			ForceAttemptHTTP2:      true,
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  15 * time.Second,
			ExpectContinueTimeout:  time.Second,
			IdleConnTimeout:        60 * time.Second,
			MaxIdleConns:           32,
			MaxIdleConnsPerHost:    16,
			MaxConnsPerHost:        64,
			MaxResponseHeaderBytes: 64 << 10,
		},
		ModifyResponse: func(response *http.Response) error {
			// The relay announces its own HTTP/3 endpoint.
			response.Header.Del("Alt-Svc")
			return nil
		},
		ErrorLog: discardLog,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}, nil
}

// stripCarrierHeaders deletes the headers of carrier requests, so they never
// reach the decoy's origin: every Cuven-* header, Authorization and
// Capsule-Protocol.
func stripCarrierHeaders(header http.Header) {
	for name := range header {
		if len(name) >= len(cuvenHeaderPrefix) && strings.EqualFold(name[:len(cuvenHeaderPrefix)], cuvenHeaderPrefix) {
			delete(header, name)
		}
	}
	header.Del("Authorization")
	header.Del(http3.CapsuleProtocolHeader)
	// Rome's own fields (rome-session, rome-resume, rome-flow, rome-pad, ...) never reach the origin (ROME-v1 §10.1).
	for name := range header {
		if len(name) >= len(romeHeaderPrefix) && strings.EqualFold(name[:len(romeHeaderPrefix)], romeHeaderPrefix) {
			delete(header, name)
		}
	}
}

// romeHeaderPrefix starts every Rome header field name.
const romeHeaderPrefix = "rome-"

// emptyFS is a site with no files.
type emptyFS struct{}

func (emptyFS) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }

// decoyFS hides dot files and directories without an index.html, so the
// file server never lists a directory. os.Root keeps symlinks inside the root.
type decoyFS struct {
	fsys fs.FS
}

func (d decoyFS) Open(name string) (fs.File, error) {
	for part := range strings.SplitSeq(name, "/") {
		if part != "." && strings.HasPrefix(part, ".") {
			return nil, fs.ErrNotExist
		}
	}
	// Every failure looks like a missing file, including symlinks that
	// os.Root refuses to follow out of the directory.
	file, err := d.fsys.Open(name)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fs.ErrNotExist
	}
	switch {
	case info.IsDir():
		index, err := d.fsys.Open(path.Join(name, "index.html"))
		if err != nil {
			file.Close()
			return nil, fs.ErrNotExist
		}
		index.Close()
	case !info.Mode().IsRegular():
		file.Close()
		return nil, fs.ErrNotExist
	}
	return file, nil
}

// ServeHTTPSDecoy owns ln and serves the decoy over TLS on TCP, the way a
// website that also offers HTTP/3 does. Every response advertises the HTTP/3
// endpoint on h3Port with an Alt-Svc header. The decoy offers HTTP/2 and
// HTTP/1.1, plus "acme-tls/1" when tlsConfig.NextProtos lists it, so that
// tlsConfig.GetCertificate can answer ACME TLS-ALPN-01 challenges.
func ServeHTTPSDecoy(ctx context.Context, ln net.Listener, tlsConfig *tls.Config, opts HTTPS3Options, h3Port int) error {
	if ln == nil {
		return errors.New("HTTPS decoy requires a TCP listener")
	}
	defer ln.Close()
	if !hasCertificate(tlsConfig) {
		return errors.New("HTTPS decoy requires a TLS certificate")
	}
	if h3Port < 1 || h3Port > 65535 {
		return errors.New("HTTPS decoy requires a valid HTTP/3 port")
	}
	decoy, release, err := newDecoyHandler(opts)
	if err != nil {
		return err
	}
	defer release()
	admission := newDecoyAdmission()
	return serveTCP(ctx, ln, tlsConfig, nil, opts.Routes, decoy, h3Port, admission, !opts.NoServerPersona, nil, opts.H2liteRelay, nil, nil)
}

// serveTCP serves the relay's TCP port, whose connections admission bounds:
// the TCP carrier and the hub's speed test routes when hub is not nil, then
// routes (when not nil) for TLS 1.3 connections, then the decoy, which
// advertises HTTP/3 on h3Port.
//
// A carrier-shaped request that is not admitted never reaches the routes. It
// gets the decoy like any other request, whose proxy strips the carrier
// headers, so a prober sees the same answer as without them.
//
// With persona (D14-P4b, persona.go) the port also accepts TLS 1.2 with the
// reference's suites and groups; only TLS 1.3 connections reach the carrier,
// the speed test and the routes, so TLS 1.2 only ever gets the decoy.
func serveTCP(ctx context.Context, ln net.Listener, tlsConfig *tls.Config, hub *relayHub, routes RouteHandler,
	decoy http.Handler, h3Port int, admission *tcpAdmission, persona bool, router *mirageRouter, h2lite bool,
	twin *twinRoute, rome *RomeServer) error {
	altSvc := personaAltSvc(h3Port, persona)
	config := tlsConfig.Clone()
	config.MinVersion = max(config.MinVersion, tls.VersionTLS12)
	if persona {
		personaTLS(config, true)
	}
	config.NextProtos = []string{"h2", "http/1.1"}
	if slices.Contains(tlsConfig.NextProtos, acmeTLSProtocol) {
		config.NextProtos = append(config.NextProtos, acmeTLSProtocol)
	}
	newServer := func(hub *relayHub, routes RouteHandler) *http.Server {
		config := config.Clone() // each server configures its own copy (http2ConfigureServer writes to it)
		return &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if state, _ := r.Context().Value(h2ConnKey{}).(*h2ConnState); state != nil && state.slot != nil {
					state.slot.active.Add(1)
					defer state.slot.active.Add(-1)
				}
				tls13 := r.TLS != nil && r.TLS.Version == tls.VersionTLS13
				if hub != nil && tls13 && (hub.serveStream(w, r) || hub.speed.serve(w, r)) {
					return
				}
				if tls13 && rome.serveH2(w, r) {
					return
				}
				if routes != nil && !isCarrierShaped(r) && tls13 && routes.ServeRoute(w, r) {
					return
				}
				w.Header().Set("Alt-Svc", altSvc)
				decoy.ServeHTTP(w, r)
			}),
			HTTP2:             tcpHTTP2Config(hub != nil, rome != nil),
			TLSConfig:         config,
			ReadHeaderTimeout: decoyReadHeaderTimeout,
			ReadTimeout:       decoyReadTimeout,
			WriteTimeout:      decoyWriteTimeout,
			IdleTimeout:       decoyIdleTimeout,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          discardLog,
			ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
				return context.WithValue(ctx, h2ConnKey{}, &h2ConnState{conn: conn, slot: tcpSlotOf(conn)})
			},
		}
	}
	server := newServer(hub, routes)
	if h2lite {
		useH2lite(server)
	}
	var listener net.Listener = &limitListener{Listener: ln, admission: admission}
	if router != nil && router.mode != MirageOff {
		// Mirage (P3): the decoy-only server has no carrier or speed test and the stack values of a server without the
		// carrier (no 8 MiB windows); it keeps the code-authenticated enrollment routes.
		split := newMirageSplit(listener, router, twin)
		defer split.Close()
		listener = split.relay
		decoyServer := newServer(nil, routes)
		if h2lite {
			useH2lite(decoyServer)
		}
		stopDecoy := context.AfterFunc(ctx, func() { decoyServer.Close() })
		defer stopDecoy()
		defer decoyServer.Close()
		go decoyServer.ServeTLS(split.decoy, "", "")
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	err := server.ServeTLS(listener, "", "")
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

func hasCertificate(config *tls.Config) bool {
	return config != nil && (len(config.Certificates) > 0 || config.GetCertificate != nil || config.GetConfigForClient != nil)
}

// tcpAdmission bounds the connections of the relay's TCP port: total in all,
// perIP per IPv4 address or IPv6 /64, and perPrefix per IPv4 /24 or IPv6 /48
// among the connections that never carried an authorized carrier stream.
// A newcomer that finds a limit reached takes the slot of a connection in the
// way that never carried an authorized stream, that no relay endpoint holds
// (HoldConnection) and that is at least preAuthEvictAfter old: the oldest one
// with no request in progress if there is one, or else the oldest. Without
// one, the newcomer is closed. So unauthenticated clients cannot keep the TCP
// carrier out, and authorized carriers are never displaced.
type tcpAdmission struct {
	total     int
	perIP     int
	perPrefix int
	mu        sync.Mutex
	count     int
	perBucket map[netip.Addr]int // Unauthorized connections, per IP bucket (authorized ones are not limited per address: CGNAT).
	preAuth   map[netip.Addr]int // Connections without an authorized stream, per wide prefix.
	holds     holdCounts         // HoldConnection.
	slots     map[*tcpSlot]struct{}
	exempt    func(bucket netip.Addr) bool // Chain mode's upstream relays skip the per-address limits (WP-CHAIN).
	// guardOwn keeps an address's own connections from eviction until preAuthEvictAfter, as another address's are.
	// Shape T's twin address sets it: its connections leave the admission when spliced, and a newcomer must not
	// evict one of the address's connections still on its way to the origin.
	guardOwn bool
}

func newTCPAdmission(total, perIP int) *tcpAdmission {
	return &tcpAdmission{
		total:     total,
		perIP:     perIP,
		perPrefix: min(total, prefixConnectionFactor*perIP),
		perBucket: make(map[netip.Addr]int),
		preAuth:   make(map[netip.Addr]int),
		holds:     newHoldCounts(),
		slots:     make(map[*tcpSlot]struct{}),
	}
}

// newDecoyAdmission returns the TCP port's admission: decoyMaxConnections in all, decoyMaxConnectionsIP per address
// and decoyMaxConnectionsPrefix per network.
func newDecoyAdmission() *tcpAdmission {
	a := newTCPAdmission(decoyMaxConnections, decoyMaxConnectionsIP)
	a.perPrefix = decoyMaxConnectionsPrefix
	return a
}

// newTwinAdmission is newDecoyAdmission for shape T's twin address, with guardOwn.
func newTwinAdmission() *tcpAdmission {
	a := newDecoyAdmission()
	a.guardOwn = true
	return a
}

// tcpSlot is one admitted connection of the TCP port.
type tcpSlot struct {
	admission *tcpAdmission
	conn      net.Conn // As accepted; eviction closes it.
	// active counts the requests the server is handling on the connection.
	active atomic.Int32
	// Guarded by admission.mu.
	bucket     netip.Addr // IP bucket.
	prefix     netip.Addr // Wide prefix.
	accepted   time.Time
	authorized bool // The connection carries, or carried, an authorized carrier stream.
	released   bool
	held       connHold
}

// admit returns the slot of an accepted connection, or nil when it does not
// fit even after an eviction.
func (a *tcpAdmission) admit(conn net.Conn, now time.Time) *tcpSlot {
	bucket := addrBucket(conn.RemoteAddr())
	prefix := widePrefix(bucket)
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.makeRoomLocked(now, bucket, prefix) {
		return nil
	}
	slot := &tcpSlot{admission: a, conn: conn, bucket: bucket, prefix: prefix, accepted: now}
	a.count++
	a.perBucket[bucket]++
	a.preAuth[prefix]++
	a.slots[slot] = struct{}{}
	return slot
}

// makeRoomLocked reports whether one more connection from bucket fits the
// limits, evicting an evictable connection in the way when it does not. A
// single eviction always suffices: the victim never carried an authorized
// stream, so one from the same IP bucket also frees room in its network and
// in the total, and one from the same network also frees room in the total.
func (a *tcpAdmission) makeRoomLocked(now time.Time, bucket, prefix netip.Addr) bool {
	var inTheWay func(*tcpSlot) bool
	exempt := a.exempt != nil && a.exempt(bucket)
	switch {
	case a.perBucket[bucket] >= a.perIP && !exempt:
		inTheWay = func(s *tcpSlot) bool { return s.bucket == bucket }
	case a.preAuth[prefix] >= a.perPrefix && !exempt:
		inTheWay = func(s *tcpSlot) bool { return s.prefix == prefix }
	case a.count >= a.total:
		inTheWay = func(*tcpSlot) bool { return true }
	default:
		return true
	}
	var oldest, oldestIdle *tcpSlot
	for s := range a.slots {
		// An address's own connections may be evicted at any age (PROBE-D: a newcomer replaces the address's oldest
		// rather than being refused); another address's only after preAuthEvictAfter, so churn cannot displace them.
		young := now.Sub(s.accepted) < preAuthEvictAfter && (s.bucket != bucket || a.guardOwn)
		if s.authorized || s.held.heldLocked(now) || young || !inTheWay(s) {
			continue
		}
		if oldest == nil || s.accepted.Before(oldest.accepted) {
			oldest = s
		}
		if s.active.Load() == 0 && (oldestIdle == nil || s.accepted.Before(oldestIdle.accepted)) {
			oldestIdle = s
		}
	}
	victim := oldestIdle
	if victim == nil {
		victim = oldest
	}
	if victim == nil {
		return false
	}
	victim.releaseLocked()
	_ = victim.conn.Close()
	return true
}

// authorize exempts the connection from eviction once it carries an
// authorized carrier stream. It fails if the connection was evicted.
func (s *tcpSlot) authorize() bool {
	a := s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.released {
		return false
	}
	if !s.authorized {
		s.authorized = true
		decrement(a.preAuth, s.prefix)
		decrement(a.perBucket, s.bucket) // authorized carriers are not limited per address (CGNAT)
	}
	return true
}

// hold marks the connection as busy with a relay endpoint for at most d
// (HoldConnection), with the bounds of HTTP/3's holds.
func (s *tcpSlot) hold(now time.Time, d time.Duration) (release func(), ok bool) {
	d = min(d, maxHoldDuration)
	a := s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if d <= 0 || s.released {
		// Nothing to keep: the hold ends at once, or the connection did.
		return func() {}, true
	}
	return s.held.startLocked(&a.mu, &a.holds, s.bucket, now, d)
}

func (s *tcpSlot) release() {
	s.admission.mu.Lock()
	defer s.admission.mu.Unlock()
	s.releaseLocked()
}

func (s *tcpSlot) releaseLocked() {
	a := s.admission
	if s.released {
		return
	}
	s.released = true
	s.held.endLocked(&a.holds)
	delete(a.slots, s)
	a.count--
	if !s.authorized {
		decrement(a.perBucket, s.bucket)
		decrement(a.preAuth, s.prefix)
	}
}

// limitListener admits the accepted connections through a tcpAdmission and
// closes those that do not fit.
type limitListener struct {
	net.Listener
	admission *tcpAdmission
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		slot := l.admission.admit(conn, time.Now())
		if slot == nil {
			conn.Close()
			continue
		}
		setNotSentLowat(conn)
		return &limitConn{Conn: conn, slot: slot}, nil
	}
}

type limitConn struct {
	net.Conn
	slot *tcpSlot
	// prefix holds bytes already read from Conn (Mirage's ClientHello peek), returned first.
	prefix []byte
	// deadlineCap, when set, clamps deadlines until a zero deadline is set (the end of the TLS handshake): the
	// handshake keeps the time budget the peek started.
	deadlineCap time.Time
}

func (c *limitConn) clamp(t time.Time) time.Time {
	if c.deadlineCap.IsZero() {
		return t
	}
	if t.IsZero() {
		c.deadlineCap = time.Time{}
		return t
	}
	if t.After(c.deadlineCap) {
		return c.deadlineCap
	}
	return t
}

func (c *limitConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.clamp(t)) }
func (c *limitConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.clamp(t)) }
func (c *limitConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.clamp(t)) }

func (c *limitConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		if len(c.prefix) == 0 {
			c.prefix = nil // the peek's buffer (up to one TLS record) is not kept for the connection's life
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *limitConn) Close() error {
	if c.slot != nil {
		c.slot.release()
	}
	return c.Conn.Close()
}

// tcpSlotOf returns the admission slot of a connection the TCP server serves,
// or nil.
func tcpSlotOf(conn net.Conn) *tcpSlot {
	if c, ok := conn.(*tls.Conn); ok {
		conn = c.NetConn()
	}
	if c, ok := conn.(*limitConn); ok {
		return c.slot
	}
	return nil
}

// addrBucket returns the per-IP limit bucket of a UDP or TCP address.
func addrBucket(addr net.Addr) netip.Addr {
	var ap netip.AddrPort
	switch a := addr.(type) {
	case *net.UDPAddr:
		ap = a.AddrPort()
	case *net.TCPAddr:
		ap = a.AddrPort()
	default:
		ap, _ = netip.ParseAddrPort(addr.String())
	}
	return ipBucket(ap.Addr())
}
