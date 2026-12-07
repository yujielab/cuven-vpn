package cuventransport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
)

// ServeHTTPSRelay owns udp and tcp (tcp may be nil: HTTP/3 only) and serves HTTP/3, the TCP
// decoy and the TCP carrier with one hub: shared keys, MaxPeers slots, takeover and cover limits.
// The keys come from cfg.KeyRing, which may be replaced while the relay serves, or else from
// cfg.Key and cfg.Keys (up to MaxHTTPS3RelayKeys). The relay may hold no key when opts.Routes
// is set; it then serves the routes and the decoy.
//
// HTTP/3 serves CONNECT-UDP on udp with quicTLS (see serveHTTP3). The TCP
// listener serves, with tcpTLS, the HTTP/2 carrier unless
// opts.DisableTCPCarrier, then the decoy, whose responses advertise HTTP/3 on
// udp's port. Both carriers carry version 3 envelopes only. With
// opts.SpeedTest both ports serve the speed test routes (speed.go), the TCP
// port only with its carrier. It returns nil when ctx ends, or the error of the
// first server that fails.
func ServeHTTPSRelay(ctx context.Context, udp *net.UDPConn, tcp net.Listener,
	quicTLS, tcpTLS *tls.Config, cfg RelayConfig, opts HTTPS3Options) error {
	var packets net.PacketConn
	if udp != nil {
		packets = udp // the same *net.UDPConn; quic-go still sees its type
	}
	relay, err := newHTTPSRelay(packets, tcp, quicTLS, tcpTLS, cfg, opts)
	if err != nil {
		if udp != nil {
			udp.Close()
		}
		if tcp != nil {
			tcp.Close()
		}
		return err
	}
	return relay.serve(ctx)
}

// httpsRelay is one configured ServeHTTPSRelay.
type httpsRelay struct {
	udp          net.PacketConn
	tcp          net.Listener
	quicTLS      *tls.Config
	tcpTLS       *tls.Config
	cfg          RelayConfig
	opts         HTTPS3Options
	hub          *relayHub
	admission    *https3Admission
	tcpAdmission *tcpAdmission
	decoy        http.Handler
	releaseDecoy func()
	mirage       *mirageRouter // nil with Mirage off
	tokens       *tokenCache   // the relay's one Mirage token cache (PROBE-A); nil with Mirage and Twin off
}

func newHTTPSRelay(udp net.PacketConn, tcp net.Listener, quicTLS, tcpTLS *tls.Config, cfg RelayConfig, opts HTTPS3Options) (*httpsRelay, error) {
	if udp == nil {
		return nil, errors.New("HTTPS/3 relay requires a bound UDP socket")
	}
	if !hasCertificate(quicTLS) {
		return nil, errors.New("HTTPS/3 relay requires a TLS certificate")
	}
	if tcp != nil && !hasCertificate(tcpTLS) {
		return nil, errors.New("HTTPS decoy requires a TLS certificate")
	}
	if cfg.Version != 0 && cfg.Version != Version3 {
		return nil, errors.New("HTTPS/3 relay requires Cuven envelope version 3")
	}
	if err := httpsKeyRing(&cfg); err != nil {
		return nil, err
	}
	if _, err := applyRelayDefaults(&cfg); err != nil {
		return nil, err
	}
	if cfg.KeyRing.Len() == 0 && opts.Routes == nil && opts.Rome == nil {
		return nil, errors.New("an HTTPS relay needs a relay key or an enrollment route")
	}
	if opts.Rome != nil {
		opts.Rome.bbr = opts.BBRCongestionControl
	}
	if err := applyHTTPSDefaults(&opts, cfg); err != nil {
		return nil, err
	}
	if opts.Twin != nil {
		if err := opts.Twin.Check(); err != nil {
			return nil, err
		}
	}
	if opts.MirageOrigin != nil {
		if opts.Mirage != MirageStrict || tcp == nil || opts.MirageOrigin.Listener != nil {
			return nil, errors.New("a Mirage origin needs Mirage strict on the relay's TCP port, and no listener of its own")
		}
		if err := opts.MirageOrigin.CheckMirageOrigin(tcp.Addr()); err != nil {
			return nil, err
		}
	}
	hub := newRelayHub(cfg.KeyRing, cfg, opts, tcp != nil && !opts.DisableTCPCarrier)
	if hub.tcpTerm != nil {
		// TCP-TERM's egress policy needs the host's own addresses (a client must never reach services bound to
		// them): a relay that cannot read them does not start (fail closed; the installer's sandbox once lacked
		// AF_NETLINK, so every own address was allowed).
		if _, err := hub.tcpTerm.egress.ownFunc(); err != nil {
			return nil, fmt.Errorf("-tcp-termination: %w", err)
		}
	}
	decoy, release, err := newDecoyHandler(opts)
	if err != nil {
		return nil, err
	}
	var router *mirageRouter
	var tokens *tokenCache
	if opts.Mirage != MirageOff || opts.Twin != nil || opts.DatagramMark || opts.MirageQUIC != MirageOff {
		// One token cache for the relay: a hello captured on one address and replayed on the other is a replay.
		tokens = newTokenCache()
	}
	if opts.Mirage != MirageOff {
		router = newMirageRouter(opts.Mirage, cfg.KeyRing, tokens)
		router.report = opts.MirageReport
		router.counters = opts.Counters
	}
	if opts.DatagramMark {
		// The QUIC port's own router over the relay's one token cache: a hello replayed from TCP to QUIC is a replay.
		markTokens := tokens
		if opts.MirageQUIC != MirageOff {
			// Mirage on the QUIC port (mirage_quic.go) has already checked this hello's token, against the shared
			// cache, before quic-go sees it; a second check there would find it spent and take DATAGRAM from every
			// genuine client. The mark gets a cache of its own, and Mirage's counters count the hello once. A
			// replayed QUIC hello cannot finish the handshake, so it never reads the DATAGRAM offer either way.
			markTokens = newTokenCache()
		}
		opts.datagramMark = newMirageRouter(MirageStrict, cfg.KeyRing, markTokens)
		if opts.MirageQUIC == MirageOff {
			opts.datagramMark.counters = opts.Counters
		}
		opts.datagramTickets = &markTickets{}
	}
	r := &httpsRelay{
		mirage: router,
		tokens: tokens,
		udp:    udp, tcp: tcp, quicTLS: quicTLS, tcpTLS: tcpTLS, cfg: cfg, opts: opts, hub: hub,
		admission:    newHTTPS3Admission(cfg.MaxPeers+preAuthBudget, opts.MaxConnectionsPerIP),
		tcpAdmission: newDecoyAdmission(),
		decoy:        decoy, releaseDecoy: release,
	}
	r.admission.counters = opts.Counters
	r.tcpAdmission.exempt = cfg.Negotiation.ChainFrom.exemptBucket
	return r, nil
}

// httpsKeyRing makes cfg.KeyRing hold the keys of an HTTPS relay: without a
// ring it builds one from cfg.Key and cfg.Keys (up to MaxHTTPS3RelayKeys) and
// clears them; with one, Key and Keys must be empty.
func httpsKeyRing(cfg *RelayConfig) error {
	if cfg.KeyRing != nil {
		if cfg.Key != nil || len(cfg.Keys) != 0 {
			return errors.New("a relay with a key ring takes no other keys")
		}
		return nil
	}
	keys, err := mergeKeys(cfg.Key, cfg.Keys, MaxHTTPS3RelayKeys)
	if err != nil {
		return err
	}
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	ring, err := NewKeyRing(keys)
	if err != nil {
		return err
	}
	cfg.Key, cfg.Keys, cfg.KeyRing = nil, nil, ring
	return nil
}

// serve runs the HTTP/3 server and, with a TCP listener, the TCP server until
// ctx ends or one of them fails. It closes the sockets.
func (r *httpsRelay) serve(ctx context.Context) error {
	defer r.releaseDecoy()
	defer r.udp.Close()
	if r.tcp != nil {
		defer r.tcp.Close()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Speed test answers stop when the relay does.
	defer context.AfterFunc(ctx, r.hub.speed.close)()
	defer r.hub.speed.close()
	if r.opts.Rome != nil {
		// Rome's sessions end when the relay does, those kept for a resume or holding finished flows included: the
		// HTTP/3 and TCP servers wait for their connections' handlers, so a shutdown would wait out the grace.
		defer context.AfterFunc(ctx, r.opts.Rome.closeSessions)()
	}
	results := make(chan error, 2)
	servers := 1
	packets := r.udp
	if udp, ok := r.udp.(*net.UDPConn); ok && r.opts.MirageQUIC != MirageOff {
		// PROBE-1 on the QUIC port (mirage_quic.go): its own router over the relay's one token cache, so a hello
		// seen on TCP and replayed over QUIC (or the reverse) is a replay.
		router := newMirageRouter(r.opts.MirageQUIC, r.cfg.KeyRing, r.tokens)
		router.report = r.opts.MirageReport
		router.counters = r.opts.Counters
		var active func() bool
		allowPrivate := false
		if r.opts.MirageOrigin != nil {
			active, allowPrivate = r.opts.MirageOrigin.active, r.opts.MirageOrigin.AllowPrivateOrigin
		}
		packets = newMirageQUICConn(ctx, udp, r.opts.MirageQUIC, router, r.opts.MirageQUICOrigin, active, allowPrivate,
			r.opts.Counters)
	}
	go func() { results <- serveHTTP3(ctx, packets, r.quicTLS, r.cfg, r.opts, r.hub, r.decoy, r.admission) }()
	if r.tcp != nil {
		servers++
		var carrier *relayHub
		if !r.opts.DisableTCPCarrier {
			carrier = r.hub
		}
		h3Port := r.udp.LocalAddr().(*net.UDPAddr).Port
		var origin *twinRoute
		if r.opts.MirageOrigin != nil {
			var stop func()
			origin, stop = r.originRoute(ctx, r.opts.MirageOrigin)
			defer stop()
		}
		go func() {
			results <- serveTCP(ctx, r.tcp, r.tcpTLS, carrier, r.opts.Routes, r.decoy, h3Port, r.tcpAdmission,
				!r.opts.NoServerPersona, r.mirage, r.opts.H2liteRelay, origin, r.opts.Rome)
		}()
	}
	if r.opts.Twin != nil {
		servers++
		go func() { results <- r.serveTwin(ctx) }()
	}
	err := <-results
	cancel()
	for range servers - 1 {
		if second := <-results; err == nil {
			err = second
		}
	}
	return err
}
