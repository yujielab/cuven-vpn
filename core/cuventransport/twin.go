package cuventransport

import (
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
// spliced connection takes one extra hop of latency; the origin is dialled only once the peek has decided, so a
// client that sends a partial hello and goes silent reaches the origin up to the peek's 10 s late; the relay's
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
	// Warn receives the operator warnings of the periodic certificate comparison (cuven-wg-relay logs them; the
	// package itself never logs, internal/nolog).
	Warn func(format string, args ...any)

	mu       sync.Mutex
	resolved string // Origin's address, resolved once by Check
	chain    [][]byte
}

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
	// twinCompareEvery is how often the relay's certificate is compared with the origin's.
	twinCompareEvery = 12 * time.Hour
)

// Check verifies that the origin answers with a valid certificate for Domain, and resolves its address once (every
// splice dials that address). cuven-wg-relay calls it before it reports ready; the relay calls it again at start.
func (t *TwinOptions) Check() error {
	if t.Listener == nil || t.Origin == "" || t.Domain == "" || !hasCertificate(t.TLS) {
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
		return fmt.Errorf("Origin Twin: cannot resolve the origin %s: %w", host, err)
	}
	resolved := net.JoinHostPort(addrs[0], port)
	if ip, err := netip.ParseAddr(addrs[0]); err == nil && !t.AllowPrivateOrigin && privateOrigin(ip.Unmap()) {
		return fmt.Errorf("Origin Twin: the origin %s is a loopback, private or link-local address (%s): every "+
			"visitor would reach it from the relay's own address; use a public origin, or allow it explicitly", t.Origin, ip)
	}
	if twinLoops(resolved, t.Listener.Addr()) {
		return fmt.Errorf("Origin Twin: the origin %s is the twin address itself", t.Origin)
	}
	dialer := &net.Dialer{Timeout: twinDialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", resolved)
	if err != nil {
		return fmt.Errorf("Origin Twin: cannot reach the origin %s: %w", t.Origin, err)
	}
	if t.ProxyProtocol {
		// An origin that requires PROXY protocol drops a connection without the header: the check's own is LOCAL.
		_ = raw.SetWriteDeadline(time.Now().Add(twinDialTimeout))
		if _, err := raw.Write(proxyHeaderLocal()); err != nil {
			raw.Close()
			return fmt.Errorf("Origin Twin: cannot reach the origin %s: %w", t.Origin, err)
		}
	}
	conn := tls.Client(raw, &tls.Config{ServerName: t.Domain, RootCAs: t.Roots})
	_ = conn.SetDeadline(time.Now().Add(twinDialTimeout))
	if err := conn.Handshake(); err != nil {
		raw.Close()
		var verify *tls.CertificateVerificationError
		if errors.As(err, &verify) {
			return fmt.Errorf("Origin Twin: the origin's certificate does not cover %s: %w", t.Domain, err)
		}
		return fmt.Errorf("Origin Twin: TLS with the origin %s failed: %w", t.Origin, err)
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
	if len(origin) == 0 {
		return
	}
	var relay *tls.Certificate
	if len(t.TLS.Certificates) > 0 {
		relay = &t.TLS.Certificates[0]
	} else if t.TLS.GetCertificate != nil {
		relay, _ = t.TLS.GetCertificate(relayHelloInfo(t.Domain))
	}
	if relay == nil || len(relay.Certificate) == 0 {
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
	if leaf.PublicKeyAlgorithm != theirs.PublicKeyAlgorithm || len(relay.Certificate) != len(origin) ||
		length(relay.Certificate) != length(origin) {
		t.report("Origin Twin: the relay's certificate (%v, %d certificates, %d bytes) differs from the origin's "+
			"(%v, %d, %d): a prober can tell them apart; give the relay the origin's key type and CA",
			leaf.PublicKeyAlgorithm, len(relay.Certificate), length(relay.Certificate),
			theirs.PublicKeyAlgorithm, len(origin), length(origin))
	}
}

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
	// splice takes a connection that goes to the origin.
	splice func(net.Conn)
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
	go func() {
		timer := time.NewTimer(time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				_ = twin.Check()
				twin.compare()
				timer.Reset(twinCompareEvery)
			}
		}
	}()
	splices := newTwinSplices()
	defer splices.close()
	route := &twinRoute{relayHello: twin.acmeChallenge, splice: func(conn net.Conn) {
		if lc, ok := conn.(*limitConn); ok && lc.slot != nil {
			// The relay's admission is not the origin's: a spliced connection leaves it for the twin's bounds.
			lc.slot.release()
			lc.slot = nil
		}
		if !splices.start(conn, func() { spliceToOrigin(ctx, conn, twin.origin(), twin.ProxyProtocol) }) {
			r.opts.Counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.TwinRefused })
			conn.Close()
			return
		}
		r.opts.Counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.TwinSplices })
	}}
	admission := newTCPAdmission(decoyMaxConnections, decoyMaxConnectionsIP)
	return serveTCP(ctx, twin.Listener, twin.TLS, carrier, r.opts.Routes, r.decoy, h3Port, admission,
		!r.opts.NoServerPersona, router, r.opts.H2liteRelay, route)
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

func (s *twinSplices) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.wg.Wait()
}

// spliceToOrigin copies conn (its peeked prefix first) to a new connection to origin and back. When the origin ends
// its side the connection ends; when the client ends its side the origin's answer still flows. Either direction
// ends after twinSpliceIdle without bytes in both, and everything ends with ctx.
func spliceToOrigin(ctx context.Context, conn net.Conn, origin string, proxyProtocol bool) {
	defer conn.Close()
	if lc, ok := conn.(*limitConn); ok {
		lc.deadlineCap = time.Time{}
	}
	_ = conn.SetDeadline(time.Time{})
	dialer := &net.Dialer{Timeout: twinDialTimeout}
	upstream, err := dialer.DialContext(ctx, "tcp", origin)
	if err != nil {
		return
	}
	defer upstream.Close()
	if proxyProtocol {
		_ = upstream.SetWriteDeadline(time.Now().Add(twinDialTimeout))
		if _, err := upstream.Write(proxyHeaderV2(conn.RemoteAddr(), conn.LocalAddr())); err != nil {
			return
		}
		_ = upstream.SetWriteDeadline(time.Time{})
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
	go func() {
		defer close(fromClient)
		copyIdle(upstream, conn, &activity)
		closeWrite(upstream)
	}()
	go func() {
		defer close(fromOrigin)
		copyIdle(conn, upstream, &activity)
	}()
	select {
	case <-fromOrigin:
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
		closeWrite(conn)
		<-fromOrigin
	}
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

// copyIdle copies src to dst until EOF, an error, or twinSpliceIdle without bytes in either direction.
func copyIdle(dst, src net.Conn, activity *idleClock) {
	bufp := spliceBuffers.Get().(*[]byte)
	defer spliceBuffers.Put(bufp)
	buf := *bufp
	for {
		_ = src.SetReadDeadline(activity.deadline())
		n, err := src.Read(buf)
		if n > 0 {
			activity.touch()
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Now().Before(activity.deadline()) {
				continue // the other direction kept the splice alive
			}
			return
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
