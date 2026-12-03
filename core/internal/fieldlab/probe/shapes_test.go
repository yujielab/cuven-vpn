//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	advprobe "github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
)

// relayShape is one of Solomon's relay configurations as a prober meets it.
type relayShape struct {
	name   string
	opts   func(t *testing.T, cert tls.Certificate) cuventransport.HTTPS3Options
	domain bool // the certificate names the domain (otherwise a bare-IP install)
}

// startShape runs the relay on loopback (TCP and UDP on one port) and returns its address.
func startShape(t *testing.T, cert tls.Certificate, opts cuventransport.HTTPS3Options) netip.AddrPort {
	t.Helper()
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp4", u.LocalAddr().String()); err == nil {
			udp, tcp = u, l
			break
		}
		u.Close()
	}
	if udp == nil {
		t.Fatal("no port pair")
	}
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, cfg, cfg, cuventransport.RelayConfig{
			Key: key, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort(), MaxPeersPerIP: 4,
		}, opts)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		upstream.Close()
	})
	return netip.MustParseAddrPort(tcp.Addr().String())
}

func siteDir(t *testing.T) string {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html><title>site</title><p>hello</p>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestSolomonShapesUnderProbing (PROBE-6, without the bridge): the GFW profile's lab conformance prober (rules.go,
// ConformanceProber) probes each Solomon relay shape as it would after seeing a TLS or QUIC flow to it, and the test
// records its verdict.
//
// SYNTHETIC FLIGHTS: the flights replayed here are hellos the test builds (crypto/tls, quic-go), never a real
// Solomon client's first flight. So the result says only that each shape "answers like a web server to a fresh
// hello"; it says nothing about replay resistance, which is what Alice et al. test (the genuine authenticated first
// payload: a device's ClientHello with its token, and on QUIC the 0-RTT flight with the coalesced WireGuard
// initiation). The bridge cell replays a real core/wg client's captured flights (PROBE-6 M3).
func TestSolomonShapesUnderProbing(t *testing.T) {
	cert := testServerCert(t) // names site.test
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	origin := httptestTLS(t, cert)
	shapes := []relayShape{
		{name: "bare IP + pin, no decoy (the default install)", opts: func(*testing.T, tls.Certificate) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{}
		}},
		{name: "own domain, static decoy, persona", domain: true, opts: func(t *testing.T, _ tls.Certificate) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{DecoyDir: siteDir(t)}
		}},
		{name: "own domain, Mirage strict", domain: true, opts: func(t *testing.T, _ tls.Certificate) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{DecoyDir: siteDir(t), Mirage: cuventransport.MirageStrict}
		}},
		{name: "own domain, Mirage origin (PROBE-1)", domain: true, opts: func(t *testing.T, c tls.Certificate) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{DecoyDir: siteDir(t), Mirage: cuventransport.MirageStrict,
				MirageOrigin: &cuventransport.TwinOptions{Origin: origin.String(), Domain: "site.test",
					TLS: &tls.Config{Certificates: []tls.Certificate{c}}, Roots: roots, AllowPrivateOrigin: true}}
		}},
	}
	prober := &ConformanceProber{Wait: time.Second, Seed: 1}
	var report strings.Builder
	for _, shape := range shapes {
		addr := startShape(t, cert, shape.opts(t, cert))
		sni := "site.test"
		if !shape.domain {
			sni = "" // a bare-IP client sends no SNI
		}
		tlsFlight := classifyTCP(clientHello(t, sni))
		quicFlight := classifyUDP(quicInitial(t, sni))
		if tlsFlight.Kind != TLS || quicFlight.Kind != QUIC {
			t.Fatalf("flights classified %v and %v", tlsFlight.Kind, quicFlight.Kind)
		}
		for _, f := range []FirstFlight{tlsFlight, quicFlight} {
			block, why := prober.Probe(context.Background(), addr, f, nil)
			fmt.Fprintf(&report, "%-48s %-4s judged a proxy=%-5v %s\n", shape.name, f.Kind, block, why)
			if block {
				t.Errorf("%s (%s): a fresh synthetic hello was judged a proxy: %s", shape.name, f.Kind, why)
			}
		}
	}
	t.Logf("lab conformance prober, SYNTHETIC flights (answers like a web server to a fresh hello; not a replay "+
		"of a real client's flight):\n%s", report.String())
}

// TestSolomonShapesReferenceProber records, without asserting, what an upper-bound censor (ReferenceProber: advlab's
// suite against a plain Go HTTPS + HTTP/3 server with the same certificate and files) would tell apart in each
// shape. A difference is a finding to carry to the report, not a test failure. The reference must be the server the
// shape claims to be: the persona answers as its Caddy reference, not as Go's file server, so against this Go
// reference it differs by design (advlab's TestRelayProbeParity lists the persona's and stock mode's known
// differences with their reasons). The cell runs it against Caddy once tlab provides the binary.
func TestSolomonShapesReferenceProber(t *testing.T) {
	cert := testServerCert(t)
	dir := siteDir(t)
	reference := startReferenceServer(t, cert, dir)
	prober := &ReferenceProber{References: map[Kind]advprobe.Target{TLS: reference, QUIC: reference}}
	var report strings.Builder
	for _, shape := range []struct {
		name string
		opts cuventransport.HTTPS3Options
	}{
		{"static decoy, persona", cuventransport.HTTPS3Options{DecoyDir: dir}},
		{"static decoy, no persona", cuventransport.HTTPS3Options{DecoyDir: dir, NoServerPersona: true}},
		{"static decoy, Mirage strict", cuventransport.HTTPS3Options{DecoyDir: dir, Mirage: cuventransport.MirageStrict}},
	} {
		addr := startShape(t, cert, shape.opts)
		for _, f := range []FirstFlight{classifyTCP(clientHello(t, "site.test")), classifyUDP(quicInitial(t, "site.test"))} {
			block, why := prober.Probe(context.Background(), addr, f, nil)
			fmt.Fprintf(&report, "%-30s %-4s told apart=%-5v %s\n", shape.name, f.Kind, block, why)
		}
	}
	t.Logf("reference prober (upper bound) against a plain Go server:\n%s", report.String())
}

// startReferenceServer is a plain Go HTTPS (h2, HTTP/1.1) and HTTP/3 file server on one loopback port.
func startReferenceServer(t *testing.T, cert tls.Certificate, dir string) advprobe.Target {
	t.Helper()
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp4", u.LocalAddr().String()); err == nil {
			udp, tcp = u, l
			break
		}
		u.Close()
	}
	files := http.FileServer(http.Dir(dir))
	h3 := &http3.Server{Handler: files, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = h3.SetQUICHeaders(w.Header())
		files.ServeHTTP(w, r)
	})
	h12 := &http.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}}
	h3.Port = tcp.Addr().(*net.TCPAddr).Port
	go h3.Serve(udp)
	go h12.ServeTLS(tcp, "", "")
	t.Cleanup(func() { h12.Close(); h3.Close(); udp.Close() })
	return advprobe.Target{TCP: tcp.Addr().String(), UDP: udp.LocalAddr().String(), Timeout: 500 * time.Millisecond}
}
