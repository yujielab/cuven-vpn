package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const testDomain = "relay.example.com"

func TestACMEFlagValidation(t *testing.T) {
	t.Setenv(keyEnvironment, encodedKey(1))
	t.Setenv(credentialsDirs, "")
	t.Setenv(stateDirectory, "")
	cache := t.TempDir()
	acmeArgs := func(extra ...string) []string {
		return append([]string{"-https3", "-acme-domain", testDomain, "-listen", ":443", "-acme-cache", cache}, extra...)
	}
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"without HTTPS/3":         {[]string{"-acme-domain", testDomain, "-listen", ":443", "-acme-cache", cache}, "requires -https3"},
		"with a certificate":      {acmeArgs("-tls-cert", "c", "-tls-key", "k"), "cannot be combined"},
		"with a key only":         {acmeArgs("-tls-key", "k"), "cannot be combined"},
		"without the TCP decoy":   {acmeArgs("-tcp-decoy=false"), "requires -tcp-decoy"},
		"on another port":         {[]string{"-https3", "-acme-domain", testDomain, "-listen", ":8443", "-acme-cache", cache}, "port 443"},
		"on the default port":     {[]string{"-https3", "-acme-domain", testDomain, "-acme-cache", cache}, "port 443"},
		"uppercase domain":        {acmeArgs("-acme-domain", "Relay.example.com"), "lowercase DNS name"},
		"single label":            {acmeArgs("-acme-domain", "localhost"), "lowercase DNS name"},
		"IP address":              {acmeArgs("-acme-domain", "203.0.113.10"), "lowercase DNS name"},
		"trailing dot":            {acmeArgs("-acme-domain", testDomain+"."), "lowercase DNS name"},
		"http directory":          {acmeArgs("-acme-directory", "http://acme.test/directory"), "https URL"},
		"directory without host":  {acmeArgs("-acme-directory", "https:///directory"), "https URL"},
		"directory with userinfo": {acmeArgs("-acme-directory", "https://user@acme.test/directory"), "https URL"},
		"email with a name":       {acmeArgs("-acme-email", "Admin <admin@example.com>"), "plain e-mail"},
		"invalid email":           {acmeArgs("-acme-email", "admin"), "plain e-mail"},
		"cache without domain":    {[]string{"-https3", "-tls-cert", "c", "-tls-key", "k", "-acme-cache", cache}, "require -acme-domain"},
		"email without domain":    {[]string{"-https3", "-tls-cert", "c", "-tls-key", "k", "-acme-email", "admin@example.com"}, "require -acme-domain"},
		"directory without domain": {
			[]string{"-https3", "-tls-cert", "c", "-tls-key", "k", "-acme-directory", acme.LetsEncryptURL}, "require -acme-domain",
		},
		"no cache and no state directory": {[]string{"-https3", "-acme-domain", testDomain, "-listen", ":443"}, "$STATE_DIRECTORY"},
	} {
		opts, err := parseFlags(test.args, io.Discard)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// A canceled context stops a relay that wrongly starts.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err = run(ctx, opts)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: error %v does not mention %q", name, err, test.want)
		}
	}
	if entries, _ := os.ReadDir(cache); len(entries) != 0 {
		t.Fatal("validation wrote to the ACME cache")
	}
	// The flags belong to the server mode.
	if _, err := parseFlags([]string{"-generate-cert", "-acme-domain", testDomain}, io.Discard); err == nil {
		t.Fatal("accepted -acme-domain with -generate-cert")
	}
}

func TestACMEDefaults(t *testing.T) {
	opts, err := parseFlags([]string{"-https3", "-acme-domain", testDomain, "-listen", "[::]:443"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.acmeDirectory != acme.LetsEncryptURL || opts.acmeDirectorySet || opts.acmeEmail != "" {
		t.Fatalf("unexpected defaults %+v", opts)
	}
	if err := checkACMEOptions(opts); err != nil {
		t.Fatal(err)
	}
	// systemd separates several state directories with colons.
	_, _, certificates, err := serverTLSConfigs(opts, "/var/lib/cuven-relay:/var/lib/other")
	if err != nil {
		t.Fatal(err)
	}
	manager := certificates.manager
	if manager.Cache != autocert.DirCache("/var/lib/cuven-relay/acme") || manager.Client.DirectoryURL != acme.LetsEncryptURL ||
		manager.Prompt == nil || manager.HostPolicy == nil || manager.Email != "" {
		t.Fatalf("unexpected manager %+v", manager)
	}
	if err := manager.HostPolicy(t.Context(), "other.example.com"); err == nil {
		t.Fatal("host policy admits another domain")
	}
	if err := manager.HostPolicy(t.Context(), testDomain); err != nil {
		t.Fatal(err)
	}
}

// writeCacheEntry stores a certificate for testDomain in the autocert cache
// format: the private key followed by the certificate, both in PEM.
func writeCacheEntry(t *testing.T, dir, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: []string{testDomain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return der
}

// The HTTP/3 relay and the TCP decoy share one autocert manager. The decoy
// answers TLS-ALPN-01 with the challenge certificate, both serve the domain's
// certificate to clients, and other names get none. Certificates come from
// the cache, so no CA is contacted.
func TestACMETLSConfigs(t *testing.T) {
	state := t.TempDir()
	cache := filepath.Join(state, "acme")
	domainCert := writeCacheEntry(t, cache, testDomain)
	tokenCert := writeCacheEntry(t, cache, testDomain+"+token")
	opts, err := parseFlags([]string{
		"-https3", "-acme-domain", testDomain, "-listen", ":443", "-acme-email", "admin@example.com",
		// Unreachable, so a test that reaches the CA fails at once.
		"-acme-directory", "https://127.0.0.1:1/directory",
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkACMEOptions(opts); err != nil {
		t.Fatal(err)
	}
	quicTLS, tcpTLS, certificates, err := serverTLSConfigs(opts, state)
	if err != nil {
		t.Fatal(err)
	}
	if certificates.manager.Email != "admin@example.com" || certificates.manager.Client.DirectoryURL != "https://127.0.0.1:1/directory" {
		t.Fatalf("unexpected manager %+v", certificates.manager)
	}
	if !slices.Equal(tcpTLS.NextProtos, []string{"h2", "http/1.1", acme.ALPNProto}) || tcpTLS.GetCertificate == nil {
		t.Fatalf("TCP decoy offers %v", tcpTLS.NextProtos)
	}
	if len(quicTLS.NextProtos) != 0 || quicTLS.MinVersion != tls.VersionTLS13 || quicTLS.GetCertificate == nil {
		t.Fatalf("HTTP/3 configuration %+v", quicTLS)
	}

	ctx, cancel := context.WithCancel(t.Context())
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	go func() {
		results <- cuventransport.ServeHTTPSDecoy(ctx, tcp, tcpTLS, cuventransport.HTTPS3Options{}, 443)
	}()
	go func() {
		results <- cuventransport.ServeHTTPS3Relay(ctx, udp, quicTLS, cuventransport.RelayConfig{
			Keys: [][]byte{testKey(1)}, Upstream: netip.MustParseAddrPort("127.0.0.1:9"),
		}, cuventransport.HTTPS3Options{})
	}()
	defer func() {
		cancel()
		for range 2 {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
	}()
	roots := x509.NewCertPool()
	certificate, err := x509.ParseCertificate(domainCert)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(certificate)
	dialTCP := func(serverName string, insecure bool, protocols ...string) (tls.ConnectionState, error) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", tcp.Addr().String(), &tls.Config{
			ServerName: serverName, RootCAs: roots, InsecureSkipVerify: insecure, NextProtos: protocols,
		})
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}

	t.Run("TLS-ALPN-01 challenge", func(t *testing.T) {
		state, err := dialTCP(testDomain, true, acme.ALPNProto)
		if err != nil {
			t.Fatal(err)
		}
		if state.NegotiatedProtocol != acme.ALPNProto || !slices.Equal(state.PeerCertificates[0].Raw, tokenCert) {
			t.Fatalf("challenge negotiated %q with another certificate", state.NegotiatedProtocol)
		}
	})
	t.Run("decoy visitor", func(t *testing.T) {
		for _, protocol := range []string{"h2", "http/1.1"} {
			state, err := dialTCP(testDomain, false, protocol)
			if err != nil {
				t.Fatal(err)
			}
			if state.NegotiatedProtocol != protocol || !slices.Equal(state.PeerCertificates[0].Raw, domainCert) {
				t.Fatalf("decoy negotiated %q", state.NegotiatedProtocol)
			}
		}
	})
	t.Run("HTTP/3 client", func(t *testing.T) {
		dialCtx, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		conn, err := quic.DialAddr(dialCtx, udp.LocalAddr().String(), &tls.Config{
			ServerName: testDomain, RootCAs: roots, NextProtos: []string{http3.NextProtoH3},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		state := conn.ConnectionState().TLS
		_ = conn.CloseWithError(0, "")
		if state.NegotiatedProtocol != http3.NextProtoH3 || !slices.Equal(state.PeerCertificates[0].Raw, domainCert) {
			t.Fatalf("HTTP/3 negotiated %q", state.NegotiatedProtocol)
		}
	})
	t.Run("challenge protocol not offered over QUIC", func(t *testing.T) {
		dialCtx, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		conn, err := quic.DialAddr(dialCtx, udp.LocalAddr().String(), &tls.Config{
			ServerName: testDomain, InsecureSkipVerify: true, NextProtos: []string{acme.ALPNProto},
		}, nil)
		if err == nil {
			_ = conn.CloseWithError(0, "")
			t.Fatal("QUIC negotiated the ACME challenge protocol")
		}
	})
	t.Run("other server names", func(t *testing.T) {
		for _, serverName := range []string{"other.example.com", "127.0.0.1", ""} {
			if _, err := dialTCP(serverName, true, "h2"); err == nil {
				t.Fatalf("served a certificate for %q", serverName)
			}
		}
		dialCtx, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		conn, err := quic.DialAddr(dialCtx, udp.LocalAddr().String(), &tls.Config{
			ServerName: "other.example.com", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
		}, nil)
		if err == nil {
			_ = conn.CloseWithError(0, "")
			t.Fatal("HTTP/3 served a certificate for another name")
		}
	})
	// No CA was contacted, which would have created an account key.
	if entries, err := os.ReadDir(cache); err != nil || len(entries) != 2 {
		t.Fatalf("the cache changed: %d entries, %v", len(entries), err)
	}
}

func TestECDSAHello(t *testing.T) {
	tls13 := &tls.ClientHelloInfo{
		ServerName:        testDomain,
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256},
		SupportedCurves:   []tls.CurveID{tls.X25519},
		SupportedProtos:   []string{http3.NextProtoH3},
	}
	adjusted := ecdsaHello(tls13)
	if adjusted == tls13 || !slices.Contains(adjusted.CipherSuites, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) ||
		adjusted.SupportedCurves != nil || adjusted.ServerName != testDomain || !slices.Equal(adjusted.SupportedProtos, tls13.SupportedProtos) {
		t.Fatalf("TLS 1.3 hello adjusted to %+v", adjusted)
	}
	if len(tls13.CipherSuites) != 1 || len(tls13.SupportedCurves) != 1 {
		t.Fatal("the original hello changed")
	}
	rsaOnly := *tls13
	rsaOnly.SignatureSchemes = []tls.SignatureScheme{tls.PSSWithSHA256}
	tls12 := *tls13
	tls12.SupportedVersions = []uint16{tls.VersionTLS12}
	for name, hello := range map[string]*tls.ClientHelloInfo{"RSA only": &rsaOnly, "TLS 1.2": &tls12} {
		if ecdsaHello(hello) != hello {
			t.Fatalf("%s: hello adjusted", name)
		}
	}
}
