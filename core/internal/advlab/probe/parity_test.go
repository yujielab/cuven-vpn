//go:build advlab

package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

const probeName = "relay.test"

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{probeName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// listenPair binds UDP and TCP on the same loopback port.
func listenPair(t *testing.T) (*net.UDPConn, net.Listener) {
	t.Helper()
	for range 20 {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
		if err == nil {
			return udp, tcp
		}
		udp.Close()
	}
	t.Fatal("no port pair")
	return nil, nil
}

func site(t *testing.T) string {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html><title>relay.test</title><p>hello</p>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// startRelay runs Cuven's HTTPS relay with a static decoy, with or without its server persona (DESIGN14 P4b).
func startRelay(t *testing.T, cert tls.Certificate, dir string, persona bool) Target {
	udp, tcp := listenPair(t)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	key := make([]byte, 32)
	rand.Read(key)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, cfg, cfg, cuventransport.RelayConfig{
			Key: key, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort(), MaxPeersPerIP: 4,
		}, cuventransport.HTTPS3Options{DecoyDir: dir, NoServerPersona: !persona})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return Target{TCP: tcp.Addr().String(), UDP: udp.LocalAddr().String(), ServerName: probeName, Timeout: 500 * time.Millisecond}
}

// startReference runs a plain Go HTTPS (HTTP/2, HTTP/1.1) and HTTP/3 file server: what the relay means to look like
// to a prober without the relay key.
func startReference(t *testing.T, cert tls.Certificate, dir string) Target {
	udp, tcp := listenPair(t)
	files := http.FileServer(http.Dir(dir))
	if dir == "" {
		// A stock server that serves nothing: the default install's reference (DESIGN19 PROBE-2).
		files = http.NotFoundHandler()
	}
	h3 := &http3.Server{Handler: files, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
	port := tcp.Addr().(*net.TCPAddr).Port
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = h3.SetQUICHeaders(w.Header())
		files.ServeHTTP(w, r)
	})
	h12 := &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}}
	h3.Port = port
	go h3.Serve(udp)
	go h12.ServeTLS(tcp, "", "")
	t.Cleanup(func() {
		h12.Close()
		h3.Close()
		udp.Close()
	})
	return Target{TCP: tcp.Addr().String(), UDP: udp.LocalAddr().String(), ServerName: probeName, Timeout: 500 * time.Millisecond}
}

// TestRelayProbeParity (DESIGN14 P0/P4): a prober without the relay key sees Cuven's relay answer every probe as a
// plain Go file server with the same certificate and files does, except for the differences listed in
// knownDifferences, each with its reason. A new difference fails the test.
//
// It runs twice. With the server persona off (-server-persona=false) the relay's stack is Go's own, and only
// knownDifferences may differ. With the persona on (the default), the relay answers as the persona's reference web
// server (a Caddy build captured in cuventransport/testdata/persona/reference.json, checked field by field by
// cuventransport's TestServerPersona), so personaDifferences may differ too, and only where the reference itself
// differs from net/http.FileServer.
func TestRelayProbeParity(t *testing.T) {
	for _, persona := range []bool{false, true} {
		t.Run(map[bool]string{false: "stock", true: "persona"}[persona], func(t *testing.T) {
			known := knownDifferences
			if persona {
				known = maps.Clone(knownDifferences)
				maps.Copy(known, personaDifferences)
			}
			relayProbeParity(t, persona, site(t), known)
		})
	}
	// The default install has no decoy site, persona on (the default): it answers as the persona's file server over
	// an empty site (E1), so it differs from a stock Go server that serves nothing by noDecoyDifferences only.
	t.Run("no decoy", func(t *testing.T) { relayProbeParity(t, true, "", noDecoyDifferences) })
}

func relayProbeParity(t *testing.T, persona bool, dir string, knownDifferences map[string]string) {
	cert := testCertificate(t)
	relay, reference := startRelay(t, cert, dir, persona), startReference(t, cert, dir)
	suite := Suite()
	a := Run(t.Context(), relay, suite)
	b := Run(t.Context(), reference, suite)
	var unexpected []string
	for _, d := range Diff(a, b) {
		known := false
		for prefix, why := range knownDifferences {
			// A key names one field ("probe field") or a whole probe.
			if strings.HasPrefix(d, prefix+":") || (!strings.Contains(prefix, " ") && strings.HasPrefix(d, prefix+" ")) {
				t.Logf("known: %s (%s)", d, why)
				known = true
				break
			}
		}
		if !known {
			unexpected = append(unexpected, d)
		}
	}
	for _, d := range unexpected {
		t.Errorf("relay | reference: %s", d)
	}
}

// knownDifferences are differences between the relay and the plain reference that are understood; the value says
// why. Each is a finding for the relay's server persona (DESIGN14 P4), not a test tolerance.
var knownDifferences = map[string]string{
	// A finding: Alt-Svc lifetimes differ (relay one day, quic-go's default 30 days).
	"h2.get-missing header.Alt-Svc":    "relay Alt-Svc ma=86400, quic-go's SetQUICHeaders ma=2592000",
	"h2.get-root header.Alt-Svc":       "relay Alt-Svc ma=86400, quic-go's SetQUICHeaders ma=2592000",
	"h2.head-root header.Alt-Svc":      "relay Alt-Svc ma=86400, quic-go's SetQUICHeaders ma=2592000",
	"h2.masque-path header.Alt-Svc":    "relay Alt-Svc ma=86400, quic-go's SetQUICHeaders ma=2592000",
	"http1.get-missing header.Alt-Svc": "relay Alt-Svc ma=86400, quic-go's SetQUICHeaders ma=2592000",
	"http1.get-root header.Alt-Svc":    "relay Alt-Svc ma=86400, quic-go's SetQUICHeaders ma=2592000",
	"http1.head-root header.Alt-Svc":   "relay Alt-Svc ma=86400, quic-go's SetQUICHeaders ma=2592000",
	"http1.masque-path header.Alt-Svc": "relay Alt-Svc ma=86400, quic-go's SetQUICHeaders ma=2592000",
	// The reference is net/http.FileServer, which serves a file for any method; the static decoy answers POST with
	// 405 and CONNECT with an empty 404, as common file servers do. Which is right depends on the persona the relay
	// copies (DESIGN14 P4), not on this reference.
	"h2.post-root":    "static decoy refuses POST (405); net/http.FileServer serves the file",
	"h3.post-root":    "static decoy refuses POST (405); net/http.FileServer serves the file",
	"http1.post-root": "static decoy refuses POST (405); net/http.FileServer serves the file",
	"http1.connect":   "static decoy answers CONNECT with an empty 404; net/http.FileServer serves the file",
	// A finding: every QUIC connection to the relay offers DATAGRAM frames (max_datagram_frame_size), also an
	// unauthenticated one; a plain HTTP/3 server does not. Visible to any prober that completes a handshake.
	"quic.wrong-sni datagrams": "the relay enables QUIC DATAGRAM on every connection; plain HTTP/3 servers do not",
}

// The suite's own oracles: the same server probed twice gives no difference (every field is deterministic), and
// a server with another certificate is told apart.
func TestSuiteIsDeterministicAndDiscriminates(t *testing.T) {
	dir := site(t)
	ref := startReference(t, testCertificate(t), dir)
	suite := Suite()
	first := Run(t.Context(), ref, suite)
	if d := Diff(first, Run(t.Context(), ref, suite)); len(d) != 0 {
		t.Fatalf("one server, two runs:\n%s", strings.Join(d, "\n"))
	}
	other := startReference(t, testCertificate(t), dir)
	d := Diff(first, Run(t.Context(), other, suite))
	if !strings.Contains(strings.Join(d, "\n"), " leaf: ") {
		t.Fatalf("another certificate not told apart: %v", d)
	}
}

// personaDifferences are the differences of the relay with its server persona (DESIGN14 P4b, the default) from
// net/http.FileServer that the persona's reference itself shows (cuventransport/testdata/persona/reference.json, a
// Caddy build on the relay's Go stack). Each is the relay matching the reference, not a Cuven-specific trait; with
// the persona off they do not apply (TestRelayProbeParity/stock).
var personaDifferences = func() map[string]string {
	d := map[string]string{
		// The reference refuses TLS 1.2 CBC suites (AEAD only): handshake failure (reference.json tls/tls12-cbc).
		"tls.tls12-cbc": "persona: TLS 1.2 with the reference's AEAD-only suites; the reference refuses CBC too",
	}
	for _, proto := range []string{"http1", "h2", "h3"} {
		// The reference answers a missing path with an empty 404 (content-length 0, no content type, no nosniff);
		// net/http's 404 is 19 bytes of text/plain (reference.json h1, h2 and quic/h3 GET /missing).
		for _, probe := range []string{"get-missing", "masque-path"} {
			for _, field := range []string{"body", "length", "headers", "header.Content-Length", "header.Content-Type",
				"header.X-Content-Type-Options"} {
				d[proto+"."+probe+" "+field] = "persona: the reference's empty 404"
			}
		}
		// The reference's file answers carry ETag and Vary: Accept-Encoding (reference.json GET /).
		for _, probe := range []string{"get-root", "head-root"} {
			for _, field := range []string{"headers", "header.Vary"} {
				d[proto+"."+probe+" "+field] = "persona: the reference's ETag and Vary on files"
			}
		}
	}
	return d
}()

// noDecoyDifferences are the default install's (no decoy site, persona on) differences from a stock Go server that
// serves nothing (http.NotFoundHandler): two already listed above, and every path's 404. With the persona the relay
// answers as the reference's file server over an empty site (E1): the reference's empty answer for every path and
// method, "/", POST and CONNECT included, where the stock server sends net/http's 19-byte text/plain one. The stock Go 404 under the persona's
// headers would belong to no real server. With the persona off the relay keeps the stock 404 (PROBE-2;
// cuventransport's TestHTTPS3DecoyDefaultsTo404).
var noDecoyDifferences = func() map[string]string {
	d := map[string]string{
		"quic.wrong-sni datagrams": knownDifferences["quic.wrong-sni datagrams"],
		"tls.tls12-cbc":            personaDifferences["tls.tls12-cbc"],
	}
	for _, proto := range []string{"http1", "h2", "h3"} {
		for _, probe := range []string{"get-missing", "masque-path", "get-root", "head-root", "post-root", "connect"} {
			for _, field := range []string{"body", "length", "headers", "header.Content-Length", "header.Content-Type",
				"header.X-Content-Type-Options"} {
				d[proto+"."+probe+" "+field] = "persona: the reference's empty 404 over an empty site (E1)"
			}
		}
	}
	return d
}()
