package cuventransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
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
// A hello whose only ALPN protocol is acme-tls/1 goes to the relay, so a CA's TLS-ALPN-01 validation that picks the
// twin address still reaches the relay's ACME client.
//
// Spliced connections leave the relay's admission at once (its per-address limits and evictions are the relay's,
// not the origin's) and are bounded instead by twinMaxSplices in all and by twinSpliceIdle without bytes in either
// direction. When the origin ends its side the client's ends too, as on the origin itself.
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
	// twinMaxSplices bounds the spliced connections in all; beyond it a connection is closed, never another evicted.
	twinMaxSplices = 4096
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
	if twinLoops(resolved, t.Listener.Addr()) {
		return fmt.Errorf("Origin Twin: the origin %s is the twin address itself", t.Origin)
	}
	dialer := &net.Dialer{Timeout: twinDialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", resolved)
	if err != nil {
		return fmt.Errorf("Origin Twin: cannot reach the origin %s: %w", t.Origin, err)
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
// a prober comparing flights could see). It never triggers issuance: GetCertificate is asked only for a domain the
// relay serves, after start.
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
		relay, _ = t.TLS.GetCertificate(&tls.ClientHelloInfo{ServerName: t.Domain})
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
		log.Printf("Origin Twin: the relay's certificate (%v, %d certificates, %d bytes) differs from the origin's "+
			"(%v, %d, %d): a prober can tell them apart; give the relay the origin's key type and CA",
			leaf.PublicKeyAlgorithm, len(relay.Certificate), length(relay.Certificate),
			theirs.PublicKeyAlgorithm, len(origin), length(origin))
	}
}

// serveTwin serves the twin address until ctx ends.
func (r *httpsRelay) serveTwin(ctx context.Context) error {
	twin := r.opts.Twin
	router := newMirageRouter(MirageStrict, r.cfg.KeyRing)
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
	splices := &twinSplices{slots: make(chan struct{}, twinMaxSplices)}
	defer splices.close()
	splice := func(conn net.Conn) {
		if lc, ok := conn.(*limitConn); ok && lc.slot != nil {
			// The relay's admission is not the origin's: a spliced connection leaves it.
			lc.slot.release()
			lc.slot = nil
		}
		if !splices.start(func() { spliceToOrigin(ctx, conn, twin.origin()) }) {
			conn.Close()
		}
	}
	admission := newTCPAdmission(decoyMaxConnections, decoyMaxConnectionsIP)
	return serveTCP(ctx, twin.Listener, twin.TLS, carrier, r.opts.Routes, r.decoy, h3Port, admission,
		!r.opts.NoServerPersona, router, r.opts.H2liteRelay, splice)
}

// twinSplices tracks the spliced connections: at most cap(slots), and none started after close.
type twinSplices struct {
	slots  chan struct{}
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (s *twinSplices) start(f func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return false
	}
	s.wg.Go(func() {
		defer func() { <-s.slots }()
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
func spliceToOrigin(ctx context.Context, conn net.Conn, origin string) {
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
		// The origin is done: so is the connection, as on the origin itself.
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
	buf := make([]byte, 32<<10)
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

func closeWrite(c net.Conn) {
	if lc, ok := c.(*limitConn); ok {
		c = lc.Conn
	}
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
}
