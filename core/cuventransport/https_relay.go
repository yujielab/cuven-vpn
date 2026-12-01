package cuventransport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
)

// ServeHTTPSRelay owns udp and tcp (tcp may be nil: HTTP/3 only) and serves HTTP/3, the TCP
// decoy and the TCP carrier with one hub: shared keys, MaxPeers slots, takeover and cover limits.
//
// HTTP/3 serves CONNECT-UDP on udp with quicTLS (see serveHTTP3). The TCP
// listener serves, with tcpTLS, the HTTP/2 carrier unless
// opts.DisableTCPCarrier, then the decoy, whose responses advertise HTTP/3 on
// udp's port. Both carriers carry version 3 envelopes only. It returns nil
// when ctx ends, or the error of the first server that fails.
func ServeHTTPSRelay(ctx context.Context, udp *net.UDPConn, tcp net.Listener,
	quicTLS, tcpTLS *tls.Config, cfg RelayConfig, opts HTTPS3Options) error {
	relay, err := newHTTPSRelay(udp, tcp, quicTLS, tcpTLS, cfg, opts)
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
	udp          *net.UDPConn
	tcp          net.Listener
	quicTLS      *tls.Config
	tcpTLS       *tls.Config
	cfg          RelayConfig
	opts         HTTPS3Options
	hub          *relayHub
	admission    *https3Admission
	decoy        http.Handler
	releaseDecoy func()
}

func newHTTPSRelay(udp *net.UDPConn, tcp net.Listener, quicTLS, tcpTLS *tls.Config, cfg RelayConfig, opts HTTPS3Options) (*httpsRelay, error) {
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
	keys, err := applyRelayDefaults(&cfg)
	if err != nil {
		return nil, err
	}
	if err := applyHTTPSDefaults(&opts, cfg); err != nil {
		return nil, err
	}
	hub, err := newRelayHub(keys, cfg, opts, tcp != nil && !opts.DisableTCPCarrier)
	if err != nil {
		return nil, err
	}
	decoy, release, err := newDecoyHandler(opts)
	if err != nil {
		return nil, err
	}
	return &httpsRelay{
		udp: udp, tcp: tcp, quicTLS: quicTLS, tcpTLS: tcpTLS, cfg: cfg, opts: opts, hub: hub,
		admission: newHTTPS3Admission(cfg.MaxPeers+preAuthBudget, opts.MaxConnectionsPerIP),
		decoy:     decoy, releaseDecoy: release,
	}, nil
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
	results := make(chan error, 2)
	servers := 1
	go func() { results <- serveHTTP3(ctx, r.udp, r.quicTLS, r.cfg, r.opts, r.hub, r.decoy, r.admission) }()
	if r.tcp != nil {
		servers++
		var carrier *relayHub
		if !r.opts.DisableTCPCarrier {
			carrier = r.hub
		}
		h3Port := r.udp.LocalAddr().(*net.UDPAddr).Port
		go func() { results <- serveTCP(ctx, r.tcp, r.tcpTLS, carrier, r.decoy, h3Port) }()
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
