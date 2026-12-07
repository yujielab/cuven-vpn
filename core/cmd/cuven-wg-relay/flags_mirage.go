package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// mirageOptions holds the -mirage flag (DESIGN14 P3, X4; 实验性, an operator opt-in, never a default).
type mirageOptions struct {
	mode cuventransport.MirageMode
	// twinListen and twinOrigin configure shape T (Origin Twin, 实验性).
	twinListen, twinOrigin string
	twinPrivate, twinProxy bool
	// origin is PROBE-1's Mirage 直通 (实验性): the TCP port's connections without a token go to this origin.
	origin string
	// datagramMark offers QUIC DATAGRAM only to hellos with a Mirage token (实验性, off by default).
	datagramMark bool
}

func (m *mirageOptions) register(flags *flag.FlagSet) {
	flags.Func("mirage", "with -https3 and the TCP decoy, Mirage on the TCP port (experimental): off (default); "+
		"compat checks ClientHellos for device tokens and only counts which keys were seen; strict sends TCP "+
		"connections without a token to the decoy and the enrollment routes only (old apps cannot connect over "+
		"TCP; the QUIC port is not covered yet; offer it only once compat shows every key covered)", func(value string) error {
		switch value {
		case "off":
			m.mode = cuventransport.MirageOff
		case "compat":
			m.mode = cuventransport.MirageCompat
		case "strict":
			m.mode = cuventransport.MirageStrict
		default:
			return fmt.Errorf("-mirage %q: want off, compat or strict", value)
		}
		return nil
	})
}

func (m *mirageOptions) registerDatagramMark(flags *flag.FlagSet) {
	flags.BoolVar(&m.datagramMark, "quic-datagram-mark", false, "with -https3 (experimental): the QUIC port offers "+
		"DATAGRAM frames only to a ClientHello whose client_random carries a valid, first-seen Mirage device token; "+
		"probers and other clients see the transport parameters of a plain HTTP/3 server. Clients without the mark "+
		"cannot use HTTP/3 and fall back to the TCP carrier: turn it on only for apps that send the mark")
}

func (m *mirageOptions) registerTwin(flags *flag.FlagSet) {
	flags.StringVar(&m.twinOrigin, "twin-origin", "", "with -https3 and -acme-domain, Origin Twin (experimental): "+
		"connections to -twin-listen without a device token are spliced to this host:port, your own web server, "+
		"whose certificate must cover the -acme-domain. The origin must be a public address: a loopback or private "+
		"origin (also 100.64.0.0/10, CGNAT or Tailscale) would see every visitor arrive from this relay's address (bypassing localhost-only pages and "+
		"per-address limits) unless -twin-origin-private is given")
	flags.StringVar(&m.origin, "mirage-origin", "", "with -mirage strict, Mirage pass-through (experimental): "+
		"connections to the TCP port without a device token (replays included) are spliced to this host:port, your "+
		"own web server, instead of the decoy-only server. It must serve this relay's very certificate chain for its "+
		"domain (give both the same certificate files: -tls-cert/-tls-key with a WebPKI certificate); while it does "+
		"not, those connections get the decoy-only server. Every TCP connection opens a connection to it when "+
		"accepted. -twin-origin-private and -twin-proxy-protocol apply to it too. Experimental: a prober close to "+
		"the relay, with sub-millisecond jitter, can tell the splice by its timing. Put the origin on the same host; "+
		"the round trip to it is added to every probe")
	flags.BoolVar(&m.twinPrivate, "twin-origin-private", false, "with -twin-origin or -mirage-origin, accept a loopback, private or "+
		"link-local origin (only for an origin that treats the relay's address as untrusted, or with -twin-proxy-protocol)")
	flags.BoolVar(&m.twinProxy, "twin-proxy-protocol", false, "with -twin-origin or -mirage-origin, send each visitor's address to the "+
		"origin in a PROXY protocol v2 header (the origin must expect it)")
	flags.StringVar(&m.twinListen, "twin-listen", "", "with -twin-origin, the TCP address of the twin endpoint "+
		"(a second address the domain's DNS points to)")
}

// twin returns shape T's options, or nil; it binds the twin listener.
func (m *mirageOptions) twin(acmeDomain string, tcpTLS *tls.Config) (*cuventransport.TwinOptions, error) {
	if m.twinOrigin == "" && m.twinListen == "" {
		return nil, nil
	}
	if m.twinOrigin == "" || m.twinListen == "" || acmeDomain == "" {
		return nil, errors.New("-twin-origin needs -twin-listen and -acme-domain")
	}
	if host, port, err := net.SplitHostPort(m.twinOrigin); err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("-twin-origin %q is not host:port", m.twinOrigin)
	}
	listener, err := listenPlainTCP(m.twinListen)
	if err != nil {
		return nil, fmt.Errorf("-twin-listen: %w", err)
	}
	log.Printf("Origin Twin (experimental) listening on TCP %s", listener.Addr())
	return &cuventransport.TwinOptions{Listener: listener, Origin: m.twinOrigin, Domain: acmeDomain, TLS: tcpTLS,
		AllowPrivateOrigin: m.twinPrivate, ProxyProtocol: m.twinProxy, Warn: log.Printf}, nil
}

// mirageOrigin returns PROBE-1's Mirage origin options, or nil. Its domain is -acme-domain, or else the first DNS
// name of the relay's certificate.
func (m *mirageOptions) mirageOrigin(acmeDomain string, tcpTLS *tls.Config) (*cuventransport.TwinOptions, error) {
	if m.origin == "" {
		return nil, nil
	}
	if m.mode != cuventransport.MirageStrict {
		return nil, errors.New("-mirage-origin needs -mirage strict")
	}
	if host, port, err := net.SplitHostPort(m.origin); err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("-mirage-origin %q is not host:port", m.origin)
	}
	domain := acmeDomain
	if domain == "" && tcpTLS != nil && len(tcpTLS.Certificates) > 0 && len(tcpTLS.Certificates[0].Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(tcpTLS.Certificates[0].Certificate[0]); err == nil && len(leaf.DNSNames) > 0 {
			domain = leaf.DNSNames[0]
		}
	}
	if domain == "" {
		return nil, errors.New("-mirage-origin needs a domain relay: -acme-domain, or a -tls-cert that names a DNS name")
	}
	return &cuventransport.TwinOptions{Origin: m.origin, Domain: domain, TLS: tcpTLS,
		AllowPrivateOrigin: m.twinPrivate, ProxyProtocol: m.twinProxy, Warn: log.Printf}, nil
}

// check validates the mode against the other options: Mirage works on the TCP port only.
func (m *mirageOptions) check(tcpDecoy bool) error {
	if m.mode != cuventransport.MirageOff && !tcpDecoy {
		return errors.New("-mirage requires the TCP decoy")
	}
	return nil
}

// report logs Mirage's coverage: counts only, never a key or an address.
func (m *mirageOptions) report(c cuventransport.MirageCoverage) {
	log.Printf("Mirage: %d of %d relay keys seen with a device token since start", c.Covered, c.Keys)
}
