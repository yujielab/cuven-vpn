package cuventransport

import (
	"bytes"
	"net/netip"
	"slices"
	"sync/atomic"

	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/mirage"
	"net"
	"sync"
	"syscall"
	"time"
)

// D14-P3 shape T (Origin Twin, D15-I11; X4; 实验性, an operator opt-in, never a default): a second address that
// the domain's DNS points to. A connection whose ClientHello carries a valid device token reaches the relay, which
// presents its own ACME certificate for the same domain; every other connection is spliced, byte for byte from its
// first byte, to the owner's own origin web server. The origin is accepted only if at start its certificate covers
// the relay's domain: never a third party's site. The client checks the WebPKI name and the exporter-bound
// authorization; the token only routes. Reached by new domain QR codes only.
//
// A hello whose only ALPN protocol is acme-tls/1 goes to the relay while the relay's ACME client has a pending
// TLS-ALPN-01 challenge for its name (a CA may validate on the twin address); otherwise it is spliced like any other.
//
// Spliced connections leave the relay's admission (its evictions are the relay's, not the origin's) for the twin's
// own bounds, which never evict: twinMaxSplicesIP per IPv4 address or IPv6 /64, prefixConnectionFactor times that per
// /24 or /48, twinMaxSplices in all, and twinSpliceIdle without bytes in either direction. When the origin ends its
// side the client's ends too, as on the origin itself.
//
// The origin must be public: a loopback, private or link-local origin would see every visitor arrive from the
// relay's own address, past its localhost-only locations and per-address limits, so it needs AllowPrivateOrigin;
// ProxyProtocol sends each visitor's address to the origin in a PROXY protocol v2 header.
//
// Residuals, stated: the origin sees connections from the relay's address (a TCP splice, not a transparent proxy); a
// spliced connection takes one extra hop of latency; every admitted connection, a device's included, opens a
// connection to the origin when it is accepted (origin_dial.go, DESIGN19 PROBE-1), closed without a byte when the
// token verifies; the relay's
// certificate is the relay's own (same domain, same CA in practice), and the start check and a periodic check only
// warn when its key type or chain length differs from the origin's.

// TwinOptions configures shape T.
type TwinOptions struct {
	// Listener is the twin address's TCP listener.
	Listener net.Listener
	// Origin is the owner's origin web server (host:port), dialled for every unauthenticated connection.
	Origin string
	// Domain is the relay's ACME domain, which the origin's certificate must cover.
	Domain string
	// TLS is the relay's TLS configuration on the twin address (the ACME certificate for Domain).
	TLS *tls.Config
	// Roots verifies the origin's certificate at start; nil selects the system roots.
	Roots *x509.CertPool
	// AllowPrivateOrigin accepts a loopback, private (RFC 1918, ULA) or link-local origin.
	AllowPrivateOrigin bool
	// ProxyProtocol starts every spliced connection to the origin with a PROXY protocol v2 header.
	ProxyProtocol bool
	// CertMode is PROBE-1's certificate rule for the Mirage origin (ignored for shape T, which always needs a
	// certificate for Domain): OriginCertSame (the zero value) splices only while the origin serves the relay's very
	// chain; OriginCertCover while its certificate is valid for Domain (any chain: in TLS 1.3 the certificate is
	// encrypted, so only a prober that completes a handshake sees it, and that prober is always spliced); OriginCertAny
	// accepts any reachable origin, a third-party site included, whose own certificate the prober then sees.
	CertMode OriginCertMode
	// Warn receives the operator warnings of the periodic certificate comparison (cuven-wg-relay logs them; the
	// package itself never logs, internal/nolog).
	Warn func(format string, args ...any)

	// primary marks PROBE-1's Mirage origin (HTTPS3Options.MirageOrigin): no Listener of its own, the relay's TCP
	// port (loop) instead, and splices only while the origin's certificate chain is the relay's own (same).
	primary bool
	loop    net.Addr
	same    atomic.Bool
	// down is set by a failed check or a failed early dial, until a check succeeds: connections without a token
	// then get the decoy-only server, and no early dial cuts a slow device's peek.
	down atomic.Bool

	mu       sync.Mutex
	resolved string // Origin's address, resolved once by Check
	chain    [][]byte
	mismatch string // compare's last warning: it is repeated only when it changes
}

// OriginCertMode is the Mirage origin's certificate rule (TwinOptions.CertMode).
type OriginCertMode uint8

const (
	// OriginCertSame: the origin must serve the relay's own certificate chain, byte for byte.
	OriginCertSame OriginCertMode = iota
	// OriginCertCover: the origin's certificate must be valid for the relay's domain (WebPKI or Roots).
	OriginCertCover
	// OriginCertAny: any origin that accepts a TCP connection (a third-party site included); no certificate check.
	OriginCertAny
)

var (
	// twinDialTimeout bounds the start check and each splice's dial.
	twinDialTimeout = 10 * time.Second
	// twinSpliceIdle ends a spliced connection without bytes in either direction for this long (the reference
	// server's idle timeout).
	twinSpliceIdle = 5 * time.Minute
	// twinMaxSplices and twinMaxSplicesIP bound the spliced connections in all and per IPv4 address or IPv6 /64;
	// beyond them a connection is closed, never another evicted.
	twinMaxSplices   = 1024
	twinMaxSplicesIP = 32
	// twinLinger is how long a spliced connection stays half-closed after the origin ended its side.
	twinLinger = time.Second
	// twinCompareEvery is how often the origin is checked again and the relay's certificate compared with its own: a
	// certificate the origin renewed on its own is noticed within this.
	twinCompareEvery = 5 * time.Minute
	// twinRecheck is how soon the origin is checked again after a failed check, or while its chain is not the
	// relay's (the Mirage origin).
	twinRecheck = time.Minute
)

// Check verifies that the origin answers with a valid certificate for Domain, and resolves its address once (every
// splice dials that address). cuven-wg-relay calls it before it reports ready; the relay calls it again at start.
func (t *TwinOptions) Check() error {
	err := t.check()
	wasDown := t.down.Swap(err != nil)
	reported := false
	if t.primary {
		same := err == nil && (t.CertMode != OriginCertSame || t.sameChain())
		if was := t.same.Swap(same); was != same || !same {
			reported = true
			if same && t.CertMode != OriginCertSame {
				t.report("Mirage origin: the origin is reachable; connections without a token are spliced to it")
			} else if same {
				t.report("Mirage origin: the origin serves the relay's own certificate; connections without a " +
					"token are spliced to it")
			} else if err == nil {
				t.report("Mirage origin: the origin's certificate chain is not the relay's own (give both the same " +
					"certificate files; restart the relay after the origin renews): connections without a token get " +
					"the decoy-only server until they match")
			} else {
				t.report("Mirage origin: %v; connections without a token get the decoy-only server", err)
			}
		}
	}
	if wasDown && err == nil && t.active() && !reported {
		t.report("the origin is reachable again: connections without a token are spliced to it again")
	}
	return err
}

// CheckMirageOrigin makes t the Mirage origin of the relay's TCP port at listen (HTTPS3Options.MirageOrigin) and
// runs Check. cuven-wg-relay calls it before it reports ready; the relay calls it again at start. An origin whose
// chain is not the relay's is no error: the relay starts and keeps the decoy-only server for those connections.
//
// An origin that cannot be reached or does not answer with a certificate for Domain is no error either: a relay that
// restarts during an origin outage keeps serving its devices, with the decoy-only server for everyone else until a
// later check succeeds. Only a configuration the relay can never use (not host:port, a private origin without
// AllowPrivateOrigin, the relay's own port) is.
func (t *TwinOptions) CheckMirageOrigin(listen net.Addr) error {
	t.primary, t.loop = true, listen
	if err := t.Check(); err != nil && !errors.As(err, new(*originDownError)) {
		return err
	}
	return nil
}

// originDownError is a check failure that a later check may not repeat: the origin unreachable, or its TLS or
// certificate wrong for now.
type originDownError struct{ error }

func (e *originDownError) Unwrap() error { return e.error }

func originDown(err error) error { return &originDownError{err} }

func (t *TwinOptions) check() error {
	anyCert := t.primary && t.CertMode == OriginCertAny
	if (t.Listener == nil) != t.primary || t.Origin == "" || (!anyCert && (t.Domain == "" || !hasCertificate(t.TLS))) {
		return errors.New("Origin Twin needs a listener, an origin, the relay's domain and its certificate")
	}
	host, port, err := net.SplitHostPort(t.Origin)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("Origin Twin: the origin %q is not host:port", t.Origin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), twinDialTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		return originDown(fmt.Errorf("Origin Twin: cannot resolve the origin %s: %w", host, err))
	}
	resolved := net.JoinHostPort(addrs[0], port)
	if ip, err := netip.ParseAddr(addrs[0]); err == nil && !t.AllowPrivateOrigin && privateOrigin(ip.Unmap()) {
		return fmt.Errorf("Origin Twin: the origin %s is a loopback, private or link-local address (%s): every "+
			"visitor would reach it from the relay's own address; use a public origin, or allow it explicitly", t.Origin, ip)
	}
	listen := t.loop
	if t.Listener != nil {
		listen = t.Listener.Addr()
	}
	if twinLoops(resolved, listen) {
		return fmt.Errorf("Origin Twin: the origin %s is the twin address itself", t.Origin)
	}
	dialer := &net.Dialer{Timeout: twinDialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", resolved)
	if err != nil {
		return originDown(fmt.Errorf("Origin Twin: cannot reach the origin %s: %w", t.Origin, err))
	}
	if anyCert {
		// Any origin: reachable is enough. Its certificate is whatever it is; a prober sees the real site's.
		raw.Close()
		t.mu.Lock()
		t.resolved, t.chain = resolved, nil
		t.mu.Unlock()
		return nil
	}
	if t.ProxyProtocol {
		// An origin that requires PROXY protocol drops a connection without the header: the check's own is LOCAL.
		_ = raw.SetWriteDeadline(time.Now().Add(twinDialTimeout))
		if _, err := raw.Write(proxyHeaderLocal()); err != nil {
			raw.Close()
			return originDown(fmt.Errorf("Origin Twin: cannot reach the origin %s: %w", t.Origin, err))
		}
	}
	conn := tls.Client(raw, &tls.Config{ServerName: t.Domain, RootCAs: t.Roots})
	_ = conn.SetDeadline(time.Now().Add(twinDialTimeout))
	if err := conn.Handshake(); err != nil {
		raw.Close()
		var verify *tls.CertificateVerificationError
		if errors.As(err, &verify) {
			return originDown(fmt.Errorf("Origin Twin: the origin's certificate does not cover %s: %w", t.Domain, err))
		}
		return originDown(fmt.Errorf("Origin Twin: TLS with the origin %s failed: %w", t.Origin, err))
	}
	var chain [][]byte
	for _, c := range conn.ConnectionState().PeerCertificates {
		chain = append(chain, c.Raw)
	}
	conn.Close()
	t.mu.Lock()
	t.resolved, t.chain = resolved, chain
	t.mu.Unlock()
	return nil
}

// privateOrigin reports whether an origin at ip would trust the relay's own address as a local one.
func privateOrigin(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || sharedAddressSpace.Contains(ip)
}

// sharedAddressSpace is RFC 6598's 100.64.0.0/10 (carrier-grade NAT, and overlay networks such as Tailscale's).
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// twinLoops reports whether dialling addr would reach the twin listener at listen.
func twinLoops(addr string, listen net.Addr) bool {
	tcp, ok := listen.(*net.TCPAddr)
	if !ok {
		return false
	}
	ap, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil || ap.Port != tcp.Port {
		return false
	}
	return tcp.IP.IsUnspecified() || tcp.IP.Equal(ap.IP) || (ap.IP.IsLoopback() && tcp.IP.IsLoopback())
}

func (t *TwinOptions) origin() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.resolved != "" {
		return t.resolved
	}
	return t.Origin
}

// compare logs a warning when the relay's certificate differs from the origin's in key type or chain length (what
// a prober comparing flights could see). It asks GetCertificate as a current TLS 1.3 client does (relayHelloInfo),
// so it gets the certificate such clients get and never makes the ACME client order another kind.
func (t *TwinOptions) compare() {
	t.mu.Lock()
	origin := t.chain
	t.mu.Unlock()
	relay := t.relayCertificate()
	if len(origin) == 0 || relay == nil {
		return
	}
	leaf, err1 := x509.ParseCertificate(relay.Certificate[0])
	theirs, err2 := x509.ParseCertificate(origin[0])
	if err1 != nil || err2 != nil {
		return
	}
	length := func(chain [][]byte) (n int) {
		for _, c := range chain {
			n += len(c)
		}
		return n
	}
	var warning string
	if leaf.PublicKeyAlgorithm != theirs.PublicKeyAlgorithm || len(relay.Certificate) != len(origin) ||
		length(relay.Certificate) != length(origin) {
		warning = fmt.Sprintf("Origin Twin: the relay's certificate (%v, %d certificates, %d bytes) differs from the "+
			"origin's (%v, %d, %d): a prober can tell them apart; give the relay the origin's key type and CA",
			leaf.PublicKeyAlgorithm, len(relay.Certificate), length(relay.Certificate),
			theirs.PublicKeyAlgorithm, len(origin), length(origin))
	}
	// Checked every twinCompareEvery: the warning is repeated only when it changes.
	t.mu.Lock()
	changed := warning != t.mismatch
	t.mismatch = warning
	t.mu.Unlock()
	if changed && warning != "" {
		t.report("%s", warning)
	}
}

// relayCertificate is the certificate the relay presents to a current TLS 1.3 client, or nil.
func (t *TwinOptions) relayCertificate() *tls.Certificate {
	if t.TLS == nil {
		return nil
	}
	var relay *tls.Certificate
	if len(t.TLS.Certificates) > 0 {
		relay = &t.TLS.Certificates[0]
	} else if t.TLS.GetCertificate != nil {
		relay, _ = t.TLS.GetCertificate(relayHelloInfo(t.Domain))
	}
	if relay == nil || len(relay.Certificate) == 0 {
		return nil
	}
	return relay
}

// sameChain reports whether the origin presented, at the last check, exactly the relay's certificate chain.
func (t *TwinOptions) sameChain() bool {
	t.mu.Lock()
	origin := t.chain
	t.mu.Unlock()
	relay := t.relayCertificate()
	return relay != nil && slices.EqualFunc(relay.Certificate, origin, bytes.Equal)
}

// active reports whether connections without a token go to the origin now: always for shape T, and for the Mirage
// origin only while the origin serves the relay's own chain.
func (t *TwinOptions) active() bool { return !t.down.Load() && (!t.primary || t.same.Load()) }

func (t *TwinOptions) report(format string, args ...any) {
	if t.Warn != nil {
		t.Warn(format, args...)
	}
}

// relayHelloInfo is the ClientHelloInfo of a current TLS 1.3 client for domain: ECDSA-capable as autocert judges it
// (an ECDSA signature scheme, P-256 and an ECDHE-ECDSA suite), so autocert answers with its ECDSA certificate.
func relayHelloInfo(domain string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:        domain,
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256},
		SupportedCurves:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		SupportedProtos: []string{"h2", "http/1.1"},
	}
}

// twinRoute is how serveTCP's Mirage split treats shape T's connections without a token.
type twinRoute struct {
	// active reports whether connections without a token go to the origin now; otherwise they go to the decoy-only
	// server.
	active func() bool
	// dial starts the origin connection for an accepted connection, or returns nil while the route is not active.
	dial func(net.Conn) *originDial
	// splice takes a connection that goes to the origin, with its dial (nil: none was started).
	splice func(net.Conn, *originDial)
	// relayHello reports whether a hello without a token still goes to the relay (a pending ACME challenge).
	relayHello func(hello []byte) bool
}

// acmeChallenge reports whether hello is a CA's TLS-ALPN-01 validation (RFC 8737: acme-tls/1 alone) for which the
// relay's ACME client holds a challenge certificate now. autocert's GetCertificate answers such a hello from its
// pending challenges (or its cache) and never orders anything for it.
func (t *TwinOptions) acmeChallenge(hello []byte) bool {
	if t.TLS == nil || t.TLS.GetCertificate == nil || !slices.Equal(mirage.ALPN(hello), []string{acmeTLSProtocol}) {
		return false
	}
	name := mirage.ServerName(hello)
	if name == "" {
		return false
	}
	cert, err := t.TLS.GetCertificate(&tls.ClientHelloInfo{ServerName: name, SupportedProtos: []string{acmeTLSProtocol}})
	return err == nil && cert != nil
}

// serveTwin serves the twin address until ctx ends.
func (r *httpsRelay) serveTwin(ctx context.Context) error {
	twin := r.opts.Twin
	router := newMirageRouter(MirageStrict, r.cfg.KeyRing, r.tokens)
	router.counters = r.opts.Counters
	var carrier *relayHub
	if !r.opts.DisableTCPCarrier {
		carrier = r.hub
	}
	h3Port := r.udp.LocalAddr().(*net.UDPAddr).Port
	route, stop := r.originRoute(ctx, twin)
	defer stop()
	admission := newTwinAdmission()
	return serveTCP(ctx, twin.Listener, twin.TLS, carrier, r.opts.Routes, r.decoy, h3Port, admission,
		!r.opts.NoServerPersona, router, r.opts.H2liteRelay, route, nil)
}

// originRoute is the twinRoute of origin (shape T's, or the Mirage origin of the relay's TCP port) until ctx ends:
// it checks the origin again every twinCompareEvery, dials it early for every connection while it is active, and
// splices within the twin's bounds. stop waits for the splices to end.
func (r *httpsRelay) originRoute(ctx context.Context, origin *TwinOptions) (route *twinRoute, stop func()) {
	// failed is signalled by an early dial that could not reach the origin: the route is down at once and the
	// origin is checked again a twinRecheck later.
	failed := make(chan struct{}, 1)
	go func() {
		timer := time.NewTimer(time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-failed:
				timer.Reset(twinRecheck)
			case <-timer.C:
				err := origin.Check()
				origin.compare()
				if err != nil || !origin.active() {
					// Failed or not the relay's chain: look again soon rather than in an hour, so a brief outage
					// does not swap the origin's site for the decoy for long.
					timer.Reset(twinRecheck)
				} else {
					timer.Reset(twinCompareEvery)
				}
			}
		}
	}()
	onFail := func() {
		if !origin.down.Swap(true) {
			origin.report("the origin is unreachable: connections without a token get the decoy-only server " +
				"until a check succeeds (within a minute)")
		}
		select {
		case failed <- struct{}{}:
		default:
		}
	}
	splices := newTwinSplices()
	route = &twinRoute{
		relayHello: origin.acmeChallenge,
		dial: func(conn net.Conn) *originDial {
			if !origin.active() || !splices.room(conn) {
				// A splice would be refused (its bounds are reached): no early dial either, so the bounds also bound
				// the dials; such a connection, if it carries no token, is closed by splice as before.
				return nil
			}
			return dialOrigin(ctx, origin.origin(), conn, origin.ProxyProtocol, onFail)
		},
		splice: func(conn net.Conn, dial *originDial) {
			if lc, ok := conn.(*limitConn); ok && lc.slot != nil {
				// The relay's admission is not the origin's: a spliced connection leaves it for the twin's bounds.
				lc.slot.release()
				lc.slot = nil
			}
			if !splices.start(conn, func() {
				if dial == nil {
					// No early dial (the route was not active, or the bounds were full, at the accept): dial now.
					dial = dialOrigin(ctx, origin.origin(), conn, origin.ProxyProtocol, onFail)
					dial.peeked()
				}
				spliceToOrigin(ctx, conn, dial)
			}) {
				r.opts.Counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.TwinRefused })
				dial.discard()
				conn.Close()
				return
			}
			r.opts.Counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.TwinSplices })
		},
	}
	route.active = origin.active
	return route, splices.close
}

// twinSplices bounds the spliced connections (in all, per IP bucket and per wide prefix, never evicting) and starts
// none after close.
type twinSplices struct {
	mu        sync.Mutex
	closed    bool
	count     int
	perBucket map[netip.Addr]int
	perPrefix map[netip.Addr]int
	wg        sync.WaitGroup
}

func newTwinSplices() *twinSplices {
	return &twinSplices{perBucket: make(map[netip.Addr]int), perPrefix: make(map[netip.Addr]int)}
}

// start runs f for conn if conn fits the bounds, and reports whether it did.
func (s *twinSplices) start(conn net.Conn, f func()) bool {
	bucket := addrBucket(conn.RemoteAddr())
	prefix := widePrefix(bucket)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.count >= twinMaxSplices || s.perBucket[bucket] >= twinMaxSplicesIP ||
		s.perPrefix[prefix] >= prefixConnectionFactor*twinMaxSplicesIP {
		return false
	}
	s.count++
	s.perBucket[bucket]++
	s.perPrefix[prefix]++
	s.wg.Go(func() {
		defer func() {
			s.mu.Lock()
			s.count--
			decrement(s.perBucket, bucket)
			decrement(s.perPrefix, prefix)
			s.mu.Unlock()
		}()
		f()
	})
	return true
}

// room reports whether conn would fit the bounds now (start may still refuse it later).
func (s *twinSplices) room(conn net.Conn) bool {
	bucket := addrBucket(conn.RemoteAddr())
	prefix := widePrefix(bucket)
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && s.count < twinMaxSplices && s.perBucket[bucket] < twinMaxSplicesIP &&
		s.perPrefix[prefix] < prefixConnectionFactor*twinMaxSplicesIP
}

func (s *twinSplices) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.wg.Wait()
}

// spliceToOrigin copies conn (its peeked prefix first) to the origin connection dial made and back, after what the
// origin already sent. When the origin ends its side the connection ends; when the client ends its side the
// origin's answer still flows. Either direction ends after twinSpliceIdle without bytes in both, and everything ends
// with ctx.
func spliceToOrigin(ctx context.Context, conn net.Conn, dial *originDial) {
	defer conn.Close()
	if lc, ok := conn.(*limitConn); ok {
		lc.deadlineCap = time.Time{}
	}
	_ = conn.SetDeadline(time.Time{})
	upstream, early, earlyErr, err := dial.wait()
	if err != nil {
		if reset(err) || errors.Is(err, syscall.ECONNREFUSED) {
			// The origin refused or reset the connection: the client sees a reset too, the nearest a splice gets
			// to a refused connect.
			abort(conn)
		}
		return
	}
	defer upstream.Close()
	if len(early) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(twinDialTimeout))
		if _, err := conn.Write(early); err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Time{})
	}
	if reset(earlyErr) {
		abort(conn)
		return
	}
	closeBoth := func() {
		conn.Close()
		upstream.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	var activity idleClock
	activity.touch()
	fromOrigin, fromClient := make(chan struct{}), make(chan struct{})
	// originReset is set when the origin reset the connection, seen on either side (a read from it, or a write to it
	// that failed); the client then sees a reset too. A client reset is passed to the origin the same way.
	var originReset atomic.Bool
	go func() {
		defer close(fromClient)
		readErr, writeErr := copyIdle(upstream, conn, &activity)
		if reset(readErr) || broken(readErr) {
			// The client reset: so does the origin's connection, as when the client reaches the origin itself.
			abort(upstream)
			return
		}
		if broken(writeErr) {
			originReset.Store(true)
			abort(conn)
			return
		}
		closeWrite(upstream)
	}()
	go func() {
		defer close(fromOrigin)
		readErr, writeErr := copyIdle(conn, upstream, &activity)
		if reset(readErr) {
			originReset.Store(true)
		}
		if broken(writeErr) {
			abort(upstream) // the client reset
		}
	}()
	select {
	case <-fromOrigin:
		if originReset.Load() {
			// The origin reset (it closed with the client's bytes unread): the client sees the reset too.
			abort(conn)
			upstream.Close()
			<-fromClient
			return
		}
		// The origin is done: so is the connection, as on the origin itself. Its FIN goes first, and what the
		// client still sends meets the closed origin; a client that stays silent is closed after twinLinger.
		closeWrite(conn)
		upstream.Close()
		select {
		case <-fromClient:
		case <-time.After(twinLinger):
		}
		closeBoth()
		<-fromClient
	case <-fromClient:
		// The client is done sending (or reset): the origin's answer still flows until the origin ends.
		<-fromOrigin
		if originReset.Load() {
			abort(conn)
		}
	}
}

// reset reports whether err is a TCP reset from the peer.
func reset(err error) bool { return errors.Is(err, syscall.ECONNRESET) }

// broken reports whether a write failed because the peer reset the connection.
func broken(err error) bool { return reset(err) || errors.Is(err, syscall.EPIPE) }

// abort closes c with a TCP reset (SO_LINGER 0) instead of a FIN.
func abort(c net.Conn) {
	if lc, ok := c.(*limitConn); ok {
		c = lc.Conn
	}
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	c.Close()
}

// idleClock is the time of the last byte in either direction of a splice.
type idleClock struct {
	mu   sync.Mutex
	last time.Time
}

func (c *idleClock) touch() {
	c.mu.Lock()
	c.last = time.Now()
	c.mu.Unlock()
}

func (c *idleClock) deadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last.Add(twinSpliceIdle)
}

// copyIdle copies src to dst until EOF, an error, or twinSpliceIdle without bytes in either direction, and returns
// the error that ended it: of a read from src, or of a write to dst.
func copyIdle(dst, src net.Conn, activity *idleClock) (readErr, writeErr error) {
	bufp := spliceBuffers.Get().(*[]byte)
	defer spliceBuffers.Put(bufp)
	buf := *bufp
	for {
		_ = src.SetReadDeadline(activity.deadline())
		n, err := src.Read(buf)
		if n > 0 {
			activity.touch()
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return nil, werr
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Now().Before(activity.deadline()) {
				continue // the other direction kept the splice alive
			}
			return err, nil
		}
	}
}

// spliceBuffers are copyIdle's buffers: 8 KiB, pooled. Each splice holds two while it lasts (one per direction,
// idle or not), so at most 16 MiB in all at twinMaxSplices; they return to the pool when it ends.
var spliceBuffers = sync.Pool{New: func() any {
	buf := make([]byte, 8<<10)
	return &buf
}}

// proxySignature is the PROXY protocol v2 signature.
var proxySignature = []byte("\r\n\r\n\x00\r\nQUIT\n")

// proxyHeaderLocal is a PROXY protocol v2 LOCAL header: a connection of the relay's own (the start check), no
// addresses.
func proxyHeaderLocal() []byte {
	return append(append([]byte(nil), proxySignature...), 0x20, 0x00, 0, 0)
}

// proxyHeaderV2 is a PROXY protocol v2 header for a TCP connection from src to dst (LOCAL when either is not TCP).
func proxyHeaderV2(src, dst net.Addr) []byte {
	header := append([]byte(nil), proxySignature...)
	s, ok1 := src.(*net.TCPAddr)
	d, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return proxyHeaderLocal()
	}
	sa, _ := netip.AddrFromSlice(s.IP)
	da, _ := netip.AddrFromSlice(d.IP)
	sa, da = sa.Unmap(), da.Unmap()
	if sa.Is4() && da.Is4() {
		header = append(header, 0x21, 0x11, 0, 12) // PROXY, TCP over IPv4
		header = append(header, sa.AsSlice()...)
		header = append(header, da.AsSlice()...)
	} else {
		header = append(header, 0x21, 0x21, 0, 36) // PROXY, TCP over IPv6
		header = append(header, netip.AddrFrom16(sa.As16()).AsSlice()...)
		header = append(header, netip.AddrFrom16(da.As16()).AsSlice()...)
	}
	return append(header, byte(s.Port>>8), byte(s.Port), byte(d.Port>>8), byte(d.Port))
}

func closeWrite(c net.Conn) {
	if lc, ok := c.(*limitConn); ok {
		c = lc.Conn
	}
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
}
