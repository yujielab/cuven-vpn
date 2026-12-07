package cuventransport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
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
	// The test origins are on loopback.
	return &TwinOptions{Listener: listener, Origin: origin, Domain: "relay.test", TLS: cert.server, Roots: roots,
		AllowPrivateOrigin: true}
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

// countSpliced is an origin handler that counts the connections spliced to it: those that bring a byte. Every
// connection is dialled early (origin_dial.go), so the origin also sees the relay's own, which close without one.
func countSpliced(n *atomic.Int32) func(net.Conn) {
	return func(c net.Conn) {
		if b, _ := c.Read(make([]byte, 1)); b > 0 {
			n.Add(1)
		}
		io.Copy(io.Discard, c)
		c.Close()
	}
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
	for range twinMaxSplicesIP {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("GET / HTTP/1.1\r\n"))
		conns = append(conns, c)
	}
	time.Sleep(1500 * time.Millisecond)
	// More than the admission's per-address limit of newcomers, each admitted (it would evict the address's oldest,
	// were the spliced ones still in the admission) and then refused a splice by the twin's own bound.
	for range decoyMaxConnectionsIP + 1 {
		extra, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer extra.Close()
		extra.Write([]byte("GET / HTTP/1.1\r\n"))
	}
	time.Sleep(100 * time.Millisecond)
	closed := 0
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err == io.EOF {
			closed++
		}
		c.Close()
	}
	if closed > 0 {
		t.Errorf("%d newcomers from one IP closed %d earlier spliced connection(s)", decoyMaxConnectionsIP+1, closed)
	}
}

// TestTwinRoutesACMEToTheRelay: a CA's TLS-ALPN-01 hello (only acme-tls/1, no token) goes to the relay only while
// the relay's ACME client holds a challenge for the name; without one it is spliced like any other hello.
func TestTwinRoutesACMEToTheRelay(t *testing.T) {
	cert := newTestCertificate(t)
	var spliced atomic.Int32
	origin := scriptedOrigin(t, cert, countSpliced(&spliced))
	var pending atomic.Bool
	relayTLS := &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if slices.Equal(hello.SupportedProtos, []string{acmeTLSProtocol}) {
			if !pending.Load() {
				return nil, errors.New("no token cert")
			}
		}
		return &cert.server.Certificates[0], nil
	}, NextProtos: []string{"h2", "http/1.1", acmeTLSProtocol}}
	twin := twinOptions(t, cert, origin, cert.roots)
	twin.TLS = relayTLS
	tcpStartRelayWithCert(t, cert, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{Twin: twin})
	addr := twin.Listener.Addr().String()
	for _, c := range []struct {
		protocols []string
		pending   bool
		spliced   bool
	}{
		{[]string{acmeTLSProtocol}, true, false},
		{[]string{acmeTLSProtocol}, false, true},
		{[]string{"h2", "http/1.1"}, true, true},
	} {
		pending.Store(c.pending)
		before := spliced.Load()
		conn, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		client := tls.Client(conn, &tls.Config{ServerName: "relay.test", RootCAs: cert.roots, NextProtos: c.protocols})
		client.SetDeadline(time.Now().Add(2 * time.Second))
		_ = client.Handshake()
		client.Close()
		time.Sleep(200 * time.Millisecond)
		if reached := spliced.Load() > before; reached != c.spliced {
			t.Errorf("ALPN %q, challenge pending %v: spliced to the origin %v, want %v", c.protocols, c.pending, reached, c.spliced)
		}
	}
}

// TestTwinBoundsSplicesPerAddress: one address gets at most twinMaxSplicesIP spliced connections; the rest are
// closed, none evicted, and the heap stays small.
func TestTwinBoundsSplicesPerAddress(t *testing.T) {
	cert := newTestCertificate(t)
	var open atomic.Int32
	origin := scriptedOrigin(t, cert, func(c net.Conn) {
		open.Add(1)
		defer open.Add(-1)
		io.Copy(io.Discard, c)
		c.Close()
	})
	twin := twinOptions(t, cert, origin, cert.roots)
	tcpStartRelayWithCert(t, cert, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{Twin: twin})
	addr := twin.Listener.Addr().String()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	n := 3 * twinMaxSplicesIP
	var conns []net.Conn
	for range n {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("GET / HTTP/1.1\r\n")) // not TLS: spliced at once
		conns = append(conns, c)
	}
	t.Cleanup(func() {
		for _, c := range conns {
			c.Close()
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for int(open.Load()) < twinMaxSplicesIP && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got := int(open.Load()); got != twinMaxSplicesIP {
		t.Fatalf("%d connections from one address reached the origin, want %d", got, twinMaxSplicesIP)
	}
	// Which connections are spliced is a race (each accepted connection takes its splice in its own goroutine), not
	// the first ones dialed; the others are closed. Exactly twinMaxSplicesIP stay open, and the same ones are still
	// open later: nothing spliced is evicted by the connections over the bound.
	stillOpen := func() map[int]bool {
		open := map[int]bool{}
		for i, c := range conns {
			c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if _, err := c.Read(make([]byte, 1)); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
				open[i] = true // the read timed out: still open
			}
		}
		return open
	}
	first := stillOpen()
	if len(first) != twinMaxSplicesIP {
		t.Fatalf("%d client connections stay open, want %d", len(first), twinMaxSplicesIP)
	}
	time.Sleep(200 * time.Millisecond)
	if later := stillOpen(); len(later) != len(first) {
		t.Fatalf("%d of %d spliced connections were closed later", len(first)-len(later), len(first))
	} else {
		for i := range first {
			if !later[i] {
				t.Fatalf("spliced connection %d was closed later", i)
			}
		}
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if grown := int64(after.HeapInuse) - int64(before.HeapInuse); grown > 8<<20 {
		t.Errorf("%d connections grew the heap by %d bytes", n, grown)
	}
}

// TestTwinRefusesAPrivateOrigin: a loopback origin needs AllowPrivateOrigin.
func TestTwinRefusesAPrivateOrigin(t *testing.T) {
	cert := newTestCertificate(t)
	twin := twinOptions(t, cert, startOrigin(t, cert), cert.roots)
	twin.AllowPrivateOrigin = false
	if err := twin.Check(); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("a loopback origin was accepted: %v", err)
	}
	twin.AllowPrivateOrigin = true
	if err := twin.Check(); err != nil {
		t.Fatal(err)
	}
}

// TestTwinCompareAsksAsATLS13Client: the certificate comparison asks GetCertificate as an ECDSA-capable TLS 1.3
// client does, so autocert never orders an RSA certificate for it.
func TestTwinCompareAsksAsATLS13Client(t *testing.T) {
	cert := newTestCertificate(t)
	twin := twinOptions(t, cert, startOrigin(t, cert), cert.roots)
	if err := twin.Check(); err != nil {
		t.Fatal(err)
	}
	var asked, served atomic.Int32
	twin.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		asked.Add(1)
		if !slices.Contains(hello.SupportedVersions, tls.VersionTLS13) ||
			!slices.Contains(hello.SignatureSchemes, tls.ECDSAWithP256AndSHA256) ||
			!slices.Contains(hello.SupportedCurves, tls.CurveP256) ||
			!slices.Contains(hello.CipherSuites, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) {
			return nil, errors.New("this hello would make autocert order an RSA certificate")
		}
		served.Add(1)
		return &cert.server.Certificates[0], nil
	}}
	twin.compare()
	if asked.Load() != 1 || served.Load() != 1 {
		t.Fatalf("asked %d, served %d", asked.Load(), served.Load())
	}
}

// TestTwinProxyProtocol: with ProxyProtocol every connection to the origin starts with a PROXY v2 header: the start
// check's is LOCAL (an origin that requires the header accepts the check), a visitor's carries the visitor's address.
func TestTwinProxyProtocol(t *testing.T) {
	cert := newTestCertificate(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	commands := make(chan byte, 8)
	visitor := make(chan []byte, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				head := make([]byte, 16)
				// An origin that requires PROXY protocol: no valid header, no answer.
				if _, err := io.ReadFull(c, head); err != nil || !bytes.Equal(head[:12], proxySignature) {
					return
				}
				body := make([]byte, int(head[14])<<8|int(head[15]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				commands <- head[12]
				if head[12] == 0x20 { // LOCAL: the relay's check
					tls.Server(c, cert.server.Clone()).Handshake()
					return
				}
				rest := make([]byte, 5)
				io.ReadFull(c, rest)
				visitor <- append(append(head, body...), rest...)
			}()
		}
	}()
	twin := twinOptions(t, cert, ln.Addr().String(), cert.roots)
	twin.ProxyProtocol = true
	tcpStartRelayWithCert(t, cert, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{Twin: twin})
	if command := <-commands; command != 0x20 {
		t.Fatalf("the start check sent command %#x, want LOCAL (0x20)", command)
	}
	c, err := net.Dial("tcp4", twin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("HELLO"))
	header := <-visitor
	local := c.LocalAddr().(*net.TCPAddr)
	if header[12] != 0x21 || header[13] != 0x11 || !net.IP(header[16:20]).Equal(local.IP) ||
		int(header[24])<<8|int(header[25]) != local.Port || string(header[28:]) != "HELLO" {
		t.Fatalf("origin received %x", header)
	}
}

// TestTwinRefusesSharedAddressSpace: RFC 6598's 100.64.0.0/10 (CGNAT, Tailscale) is a private origin too.
func TestTwinRefusesSharedAddressSpace(t *testing.T) {
	for addr, private := range map[string]bool{
		"100.64.0.1": true, "100.127.255.254": true, "100.63.255.255": false, "100.128.0.1": false,
		"10.1.2.3": true, "fd00::1": true, "127.0.0.1": true, "203.0.113.7": false, "2001:db8::1": false,
	} {
		if got := privateOrigin(netip.MustParseAddr(addr)); got != private {
			t.Errorf("%s: private %v, want %v", addr, got, private)
		}
	}
}

// fakeConn is a net.Conn with only a remote address, for twinSplices' accounting.
type fakeConn struct {
	net.Conn
	remote net.Addr
}

func (c fakeConn) RemoteAddr() net.Addr { return c.remote }

// TestTwinSplicesBounds: twinMaxSplicesIP per IPv4 address or IPv6 /64 (two addresses of one /64 share it),
// prefixConnectionFactor times that per /24 or /48, and a slot returns when its splice ends.
func TestTwinSplicesBounds(t *testing.T) {
	s := newTwinSplices()
	release := make(chan struct{})
	t.Cleanup(func() { close(release); s.close() })
	hold := func() { <-release }
	start := func(ip string) bool {
		return s.start(fakeConn{remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 1}}, hold)
	}
	fill := func(n int, addr func(i int) string) int {
		started := 0
		for i := range n {
			if start(addr(i)) {
				started++
			}
		}
		return started
	}
	// One IPv4 address.
	if got := fill(twinMaxSplicesIP+5, func(int) string { return "198.51.100.1" }); got != twinMaxSplicesIP {
		t.Fatalf("one IPv4 address: %d splices, want %d", got, twinMaxSplicesIP)
	}
	// One /24: the address above already holds its share.
	perPrefix := prefixConnectionFactor * twinMaxSplicesIP
	if got := fill(perPrefix, func(i int) string { return fmt.Sprintf("198.51.100.%d", 2+i/twinMaxSplicesIP) }); got != perPrefix-twinMaxSplicesIP {
		t.Fatalf("one /24: %d more splices, want %d", got, perPrefix-twinMaxSplicesIP)
	}
	// Two IPv6 addresses of one /64 share its bound.
	if got := fill(twinMaxSplicesIP+5, func(i int) string { return fmt.Sprintf("2001:db8:1:1::%x", 1+i%2) }); got != twinMaxSplicesIP {
		t.Fatalf("one /64: %d splices, want %d", got, twinMaxSplicesIP)
	}
	// One /48 over many /64s.
	if got := fill(perPrefix, func(i int) string { return fmt.Sprintf("2001:db8:1:%x::1", 2+i/twinMaxSplicesIP) }); got != perPrefix-twinMaxSplicesIP {
		t.Fatalf("one /48: %d more splices, want %d", got, perPrefix-twinMaxSplicesIP)
	}
	// Another network is unaffected.
	if !start("203.0.113.9") {
		t.Fatal("another network was refused")
	}
}

// TestTwinSplicesReleaseSlots: a slot returns when its splice ends.
func TestTwinSplicesReleaseSlots(t *testing.T) {
	s := newTwinSplices()
	defer s.close()
	conn := fakeConn{remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 1}}
	for range 3 * twinMaxSplicesIP {
		done := make(chan struct{})
		if !s.start(conn, func() { close(done) }) {
			t.Fatal("a slot was not returned")
		}
		<-done
		// The deferred release runs after f returns: wait for it.
		for deadline := time.Now().Add(time.Second); ; {
			s.mu.Lock()
			n := s.perBucket[addrBucket(conn.RemoteAddr())]
			s.mu.Unlock()
			if n == 0 || time.Now().After(deadline) {
				break
			}
			time.Sleep(time.Millisecond)
		}
	}
}
