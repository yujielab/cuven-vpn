package cuventransport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// startOrigin runs the owner's origin web server over TLS with cert (a certificate for relay.test).
func startOrigin(t *testing.T, cert testCertificate) string {
	t.Helper()
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "the origin's own page")
	}))
	origin.TLS = cert.server.Clone()
	origin.StartTLS()
	t.Cleanup(origin.Close)
	return origin.Listener.Addr().String()
}

func twinOptions(t *testing.T, cert testCertificate, origin string, roots *x509.CertPool) *TwinOptions {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &TwinOptions{Listener: listener, Origin: origin, Domain: "relay.test", TLS: cert.server, Roots: roots}
}

func TestTwinRoutesByToken(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	twin := twinOptions(t, cert, startOrigin(t, cert), cert.roots)
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Twin: twin})
	addr := twin.Listener.Addr().String()

	// A device with a token reaches the relay's carrier.
	if status := mirageCarrier(t, mirageDial(t, addr, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("a device with a token got HTTP %d", status)
	}
	// Anyone else gets the origin itself.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cert.client()}}
	response, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "the origin's own page" {
		t.Fatalf("an unauthenticated visitor got %q", body)
	}
	// Even a holder of the key without a token reaches the origin, not the relay: the session it gets is the
	// origin's (no h2 here, so no carrier authorization can even be computed on it).
	if conn := mirageDial(t, addr, f.cert, nil); conn.ConnectionState().NegotiatedProtocol == "h2" {
		t.Fatal("a connection without a token negotiated the relay's h2")
	}
}

func TestTwinRefusesAnOriginWithoutTheDomain(t *testing.T) {
	cert := newTestCertificate(t) // names relay.test
	twin := twinOptions(t, cert, startOrigin(t, cert), cert.roots)
	twin.Domain = "other.test"
	udp := localSocket(t)
	tcp, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer tcp.Close()
	_, err := newHTTPSRelay(udp, tcp, cert.server, cert.server, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(localSocket(t))},
		HTTPS3Options{Twin: twin})
	if err == nil || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("an origin without the relay's domain was accepted: %v", err)
	}
}

// scriptedOrigin answers its first connection (the start check) with TLS, and every later one with handle.
func scriptedOrigin(t *testing.T, cert testCertificate, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if n.Add(1) == 1 {
				go func() {
					tc := tls.Server(c, cert.server.Clone())
					tc.Handshake()
					tc.Close()
				}()
				continue
			}
			go handle(c)
		}
	}()
	return ln.Addr().String()
}

func countSplices() int {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	return strings.Count(string(buf), "cuventransport.spliceToOrigin(")
}

// TestTwinEndsWithTheOrigin: when the origin closes, the splice ends even if the client stays silent.
func TestTwinEndsWithTheOrigin(t *testing.T) {
	cert := newTestCertificate(t)
	origin := scriptedOrigin(t, cert, func(c net.Conn) {
		buf := make([]byte, 64)
		c.Read(buf)
		c.Close() // the origin's own idle/handshake timeout firing
	})
	twin := twinOptions(t, cert, origin, cert.roots)
	tcpStartRelayWithCert(t, cert, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{Twin: twin})
	c, err := net.Dial("tcp4", twin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("PING\r\n"))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("expected EOF from origin close, got %v", err)
	}
	time.Sleep(2 * time.Second)
	if n := countSplices(); n != 0 {
		t.Errorf("%d splice(s) still alive 2s after the origin closed; client silent", n)
	}
}

// TestTwinSplicesLeaveTheAdmission: the relay's per-address limit and eviction do not apply to spliced connections
// (the real origin never evicts).
func TestTwinSplicesLeaveTheAdmission(t *testing.T) {
	cert := newTestCertificate(t)
	origin := scriptedOrigin(t, cert, func(c net.Conn) { io.Copy(io.Discard, c); c.Close() })
	twin := twinOptions(t, cert, origin, cert.roots)
	tcpStartRelayWithCert(t, cert, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{Twin: twin})
	addr := twin.Listener.Addr().String()
	var conns []net.Conn
	for range decoyMaxConnectionsIP {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("GET / HTTP/1.1\r\n"))
		conns = append(conns, c)
	}
	time.Sleep(1500 * time.Millisecond)
	extra, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	extra.Write([]byte("GET / HTTP/1.1\r\n"))
	closed := 0
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err == io.EOF {
			closed++
		}
		c.Close()
	}
	if closed > 0 {
		t.Errorf("connection #%d from one IP closed %d earlier spliced connection(s)", decoyMaxConnectionsIP+1, closed)
	}
}

// TestTwinRoutesACMEToTheRelay: a CA's TLS-ALPN-01 hello (only acme-tls/1, no token) is not spliced to the origin.
func TestTwinRoutesACMEToTheRelay(t *testing.T) {
	cert := newTestCertificate(t)
	var spliced atomic.Int32
	origin := scriptedOrigin(t, cert, func(c net.Conn) { spliced.Add(1); io.Copy(io.Discard, c); c.Close() })
	twin := twinOptions(t, cert, origin, cert.roots)
	tcpStartRelayWithCert(t, cert, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{Twin: twin})
	addr := twin.Listener.Addr().String()
	for _, protocols := range [][]string{{"acme-tls/1"}, {"h2", "http/1.1"}} {
		before := spliced.Load()
		conn, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		client := tls.Client(conn, &tls.Config{ServerName: "relay.test", RootCAs: cert.roots, NextProtos: protocols})
		client.SetDeadline(time.Now().Add(2 * time.Second))
		_ = client.Handshake()
		client.Close()
		time.Sleep(200 * time.Millisecond)
		reached := spliced.Load() > before
		if want := protocols[0] != "acme-tls/1"; reached != want {
			t.Errorf("ALPN %q: spliced to the origin %v, want %v", protocols, reached, want)
		}
	}
}
