package cuventransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// D14-P3 shape T (Origin Twin, D15-I11; X4; 实验性, an operator opt-in, never a default): a second address that
// the domain's DNS points to. A connection whose ClientHello carries a valid device token reaches the relay, which
// presents the same ACME certificate as the origin, so the server's flight lengths match by construction; every
// other connection is spliced, byte for byte from its first byte, to the owner's own origin web server. The origin is
// accepted only if at start its certificate covers the relay's domain: never a third party's site. The client checks
// the WebPKI name and the exporter-bound authorization; the token only routes. Reached by new domain QR codes only.
//
// Residuals, stated: the origin sees connections from the relay's address (a TCP splice, not a transparent proxy),
// and a spliced connection takes one extra hop of latency.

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
}

// twinDialTimeout bounds the start check and each splice's dial.
var twinDialTimeout = 10 * time.Second

// check verifies, once at start, that the origin presents a valid certificate for Domain.
func (t *TwinOptions) check() error {
	if t.Listener == nil || t.Origin == "" || t.Domain == "" || !hasCertificate(t.TLS) {
		return errors.New("Origin Twin needs a listener, an origin, the relay's domain and its certificate")
	}
	dialer := &net.Dialer{Timeout: twinDialTimeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", t.Origin, &tls.Config{ServerName: t.Domain, RootCAs: t.Roots})
	if err != nil {
		return fmt.Errorf("Origin Twin: the origin's certificate does not cover %s: %w", t.Domain, err)
	}
	return conn.Close()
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
	var splices sync.WaitGroup
	defer splices.Wait()
	splice := func(conn net.Conn) {
		splices.Go(func() { spliceToOrigin(ctx, conn, twin.Origin) })
	}
	admission := newTCPAdmission(decoyMaxConnections, decoyMaxConnectionsIP)
	return serveTCP(ctx, twin.Listener, twin.TLS, carrier, r.opts.Routes, r.decoy, h3Port, admission,
		!r.opts.NoServerPersona, router, r.opts.H2liteRelay, splice)
}

// spliceToOrigin copies conn (its peeked prefix first) to a new connection to origin and back, until both ends are
// done or ctx ends.
func spliceToOrigin(ctx context.Context, conn net.Conn, origin string) {
	defer conn.Close()
	dialer := &net.Dialer{Timeout: twinDialTimeout}
	upstream, err := dialer.DialContext(ctx, "tcp", origin)
	if err != nil {
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		upstream.Close()
	})
	defer stop()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else if lc, ok := dst.(*limitConn); ok {
			if half, ok := lc.Conn.(interface{ CloseWrite() error }); ok {
				_ = half.CloseWrite()
			}
		}
		done <- struct{}{}
	}
	go pipe(upstream, conn)
	go pipe(conn, upstream)
	<-done
	<-done
}
