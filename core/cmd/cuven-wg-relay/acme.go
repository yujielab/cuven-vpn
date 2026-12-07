package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/mail"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// checkACMEOptions validates -acme-domain and the flags that refine it. The
// CA validates the domain with TLS-ALPN-01, which it sends to TCP port 443,
// so the TCP decoy must listen there.
func checkACMEOptions(opts relayOptions) error {
	if opts.acmeDomain == "" {
		if opts.wildcard.domain != "" { // C17/I19: the same account flags, DNS-01 instead of TLS-ALPN-01
			return checkACMEAccount(opts)
		}
		if opts.acmeCache != "" || opts.acmeEmail != "" || opts.acmeDirectorySet {
			return errors.New("-acme-cache, -acme-email and -acme-directory require -acme-domain or -acme-wildcard")
		}
		return nil
	}
	if !opts.https3 {
		return errors.New("-acme-domain requires -https3")
	}
	if opts.certificate != "" || opts.privateKey != "" {
		return errors.New("-acme-domain cannot be combined with -tls-cert or -tls-key")
	}
	if !cuvenpayload.ValidServerName(opts.acmeDomain) || !strings.Contains(opts.acmeDomain, ".") {
		return errors.New("-acme-domain must be a lowercase DNS name such as relay.example.com")
	}
	if !opts.tcpDecoy {
		return errors.New("-acme-domain requires -tcp-decoy, which answers the CA's TLS-ALPN-01 challenge")
	}
	if _, port, err := net.SplitHostPort(opts.listen); err != nil || port != "443" {
		return errors.New("-acme-domain requires -listen on port 443, where the CA sends the TLS-ALPN-01 challenge")
	}
	return checkACMEAccount(opts)
}

// checkACMEAccount validates -acme-directory and -acme-email.
func checkACMEAccount(opts relayOptions) error {
	directory, err := url.Parse(opts.acmeDirectory)
	if err != nil || directory.Scheme != "https" || directory.Host == "" || directory.User != nil || directory.Fragment != "" {
		return errors.New("-acme-directory must be an https URL")
	}
	if opts.acmeEmail != "" {
		address, err := mail.ParseAddress(opts.acmeEmail)
		if err != nil || address.Name != "" || address.Address != opts.acmeEmail {
			return errors.New("-acme-email must be a plain e-mail address")
		}
	}
	return nil
}

// serverTLSConfigs returns the TLS configurations of the HTTP/3 relay and of
// the TCP decoy. With -acme-domain the same autocert manager provides the
// certificate on both, it accepts no other server name, and the TCP
// configuration also offers the TLS-ALPN-01 protocol "acme-tls/1".
// stateDir is $STATE_DIRECTORY, the default parent of the ACME cache.
func serverTLSConfigs(opts relayOptions, stateDir string) (quicTLS, tcpTLS *tls.Config, certificates *acmeCertificates, err error) {
	if opts.acmeDomain == "" {
		if opts.certificate == "" || opts.privateKey == "" {
			return nil, nil, nil, errors.New("-https3 requires -tls-cert and -tls-key, or -acme-domain")
		}
		pair, err := tls.LoadX509KeyPair(opts.certificate, opts.privateKey)
		if err != nil {
			return nil, nil, nil, err
		}
		if opts.persona.padChain > 0 {
			// P4c: only the leaf is kept and padded; the pin covers it alone.
			pads, err := padChain(pair.Certificate[0], opts.persona.padChain)
			if err != nil {
				return nil, nil, nil, err
			}
			pair.Certificate = append(pair.Certificate[:1:1], pads...)
		}
		config := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
		return config, config, nil, nil
	}
	cache := opts.acmeCache
	if cache == "" {
		// systemd joins several state directories with colons.
		first, _, _ := strings.Cut(stateDir, ":")
		if first == "" {
			return nil, nil, nil, errors.New("-acme-domain requires -acme-cache when $STATE_DIRECTORY is not set")
		}
		cache = filepath.Join(first, "acme")
	}
	certificates = &acmeCertificates{
		manager: &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(cache),
			HostPolicy: autocert.HostWhitelist(opts.acmeDomain),
			Email:      opts.acmeEmail,
			Client:     &acme.Client{DirectoryURL: opts.acmeDirectory},
		},
		domain: opts.acmeDomain,
	}
	quicTLS = &tls.Config{GetCertificate: certificates.getCertificate, MinVersion: tls.VersionTLS13}
	tcpTLS = &tls.Config{
		GetCertificate: certificates.getCertificate,
		// RFC 8737 lets the CA validate over TLS 1.2. The TCP side only
		// serves the decoy; the relay itself stays on TLS 1.3.
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1", acme.ALPNProto},
	}
	return quicTLS, tcpTLS, certificates, nil
}

// acmeCertificates obtains the certificate for -acme-domain.
type acmeCertificates struct {
	manager *autocert.Manager
	domain  string
}

// getCertificate is the GetCertificate callback of both listeners.
func (c *acmeCertificates) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.manager.GetCertificate(ecdsaHello(hello))
}

// ecdsaHello returns hello, or a copy that autocert recognizes as supporting
// ECDSA when the client offers TLS 1.3 and ECDSA P-256 signatures. autocert
// judges ECDSA support by TLS 1.2 cipher suites, which a client limited to
// TLS 1.3, such as every QUIC client, does not offer, so it would request a
// second, RSA certificate for those clients during their handshake. In TLS
// 1.3 the signature algorithms alone decide which certificates work.
func ecdsaHello(hello *tls.ClientHelloInfo) *tls.ClientHelloInfo {
	if !slices.Contains(hello.SupportedVersions, tls.VersionTLS13) ||
		!slices.Contains(hello.SignatureSchemes, tls.ECDSAWithP256AndSHA256) {
		return hello
	}
	adjusted := *hello
	adjusted.CipherSuites = append(slices.Clip(hello.CipherSuites), tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
	// The key exchange groups do not restrict certificates in TLS 1.3.
	adjusted.SupportedCurves = nil
	return &adjusted
}

// prepare requests the certificate at startup instead of during the first
// client handshake, which would time out while the CA validates the domain.
// The manager renews it before it expires. Nothing about clients is logged.
func (c *acmeCertificates) prepare(ctx context.Context) {
	_, err := c.getCertificate(&tls.ClientHelloInfo{
		ServerName: c.domain,
		// A TLS 1.3 client, which gets the ECDSA certificate.
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	})
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		log.Printf("ACME certificate for %s: %v", c.domain, err)
		return
	}
	log.Printf("ACME certificate for %s is ready", c.domain)
}
