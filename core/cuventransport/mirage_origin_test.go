package cuventransport

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/mirage"
)

// mirageOriginOptions is a Mirage origin at origin (on loopback) for the relay's domain relay.test.
func mirageOriginOptions(cert testCertificate, origin string) *TwinOptions {
	return &TwinOptions{Origin: origin, Domain: "relay.test", TLS: cert.server, Roots: cert.roots,
		AllowPrivateOrigin: true}
}

func visit(t *testing.T, addr string, cert testCertificate) (int, string) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cert.client()}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	response, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body)
}

// TestMirageOriginRoutesByToken: on the relay's own TCP port a device with a token reaches the carrier, anyone else
// gets the origin's own page, and a replayed token is spliced like no token (DESIGN19 PROBE-1).
func TestMirageOriginRoutesByToken(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: mirageOriginOptions(cert, startOrigin(t, cert))})

	device := mirageDial(t, f.tcp, f.cert, key)
	if status := mirageCarrier(t, device, key); status != http.StatusOK {
		t.Fatalf("a device with a token got HTTP %d", status)
	}
	if status, body := visit(t, f.tcp, cert); status != http.StatusOK || body != "the origin's own page" {
		t.Fatalf("a visitor without a token got HTTP %d %q", status, body)
	}
	if conn := mirageDial(t, f.tcp, f.cert, nil); conn.ConnectionState().NegotiatedProtocol == "h2" {
		t.Fatal("a connection without a token negotiated the relay's h2")
	}
}

// TestMirageOriginReplay: a device's hello replayed on the relay's port is spliced to the origin.
func TestMirageOriginReplay(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	var spliced atomic.Int32
	origin := scriptedOrigin(t, cert, countSpliced(&spliced))
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: mirageOriginOptions(cert, origin)})
	device := mirageDial(t, f.tcp, f.cert, key)
	if status := mirageCarrier(t, device, key); status != http.StatusOK {
		t.Fatalf("the device got HTTP %d", status)
	}
	time.Sleep(100 * time.Millisecond)
	if spliced.Load() != 0 {
		t.Fatal("the device's connection was spliced")
	}
	replayHello(t, f.tcp, device.HandshakeState.Hello.Raw)
	deadline := time.Now().Add(3 * time.Second)
	for spliced.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if spliced.Load() != 1 {
		t.Fatal("a replayed token was not spliced to the origin")
	}
}

// TestMirageOriginNeedsTheRelaysChain: an origin whose certificate covers the domain but is not the relay's own
// leaves those connections to the decoy-only server.
func TestMirageOriginNeedsTheRelaysChain(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	relayCert, originCert := newTestCertificate(t), newTestCertificate(t)
	origin := mirageOriginOptions(relayCert, startOrigin(t, originCert))
	origin.Roots = originCert.roots
	var warnings atomic.Int32
	origin.Warn = func(string, ...any) { warnings.Add(1) }
	f := tcpStartRelayWithCert(t, relayCert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: origin})
	if origin.active() || warnings.Load() == 0 {
		t.Fatalf("an origin with another chain is active (warnings %d)", warnings.Load())
	}
	if status, body := visit(t, f.tcp, relayCert); status != http.StatusNotFound || strings.Contains(body, "origin") {
		t.Fatalf("a visitor got HTTP %d %q, want the decoy-only server's 404", status, body)
	}
}

func TestMirageOriginNeedsStrict(t *testing.T) {
	cert := newTestCertificate(t)
	for _, mode := range []MirageMode{MirageOff, MirageCompat} {
		udp := localSocket(t)
		tcp, _ := net.Listen("tcp4", "127.0.0.1:0")
		_, err := newHTTPSRelay(udp, tcp, cert.server, cert.server, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize),
			Upstream: socketAddr(localSocket(t))}, HTTPS3Options{Mirage: mode, MirageOrigin: mirageOriginOptions(cert, startOrigin(t, cert))})
		tcp.Close()
		if err == nil {
			t.Fatalf("a Mirage origin with Mirage %v was accepted", mode)
		}
	}
}

// TestOriginDialEarly: the origin sees each connection when it is accepted, before any byte; when the origin ends a
// silent connection (its own handshake timeout), the client's ends then too, not when the relay's peek runs out.
func TestOriginDialEarly(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	accepted := make(chan time.Time, 4)
	const originTimeout = 300 * time.Millisecond
	origin := scriptedOrigin(t, cert, func(c net.Conn) {
		accepted <- time.Now()
		c.SetReadDeadline(time.Now().Add(originTimeout))
		io.Copy(io.Discard, c)
		c.Close()
	})
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: mirageOriginOptions(cert, origin)})
	start := time.Now()
	c, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case at := <-accepted:
		if at.Sub(start) > time.Second {
			t.Fatalf("the origin saw the connection %v after it was made", at.Sub(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the origin did not see a silent connection")
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the silent connection did not end: %v", err)
	}
	// The origin's 300 ms are within originPeekGrace (1 s): the peek ends at the grace, not at the 10 s budget.
	if took := time.Since(start); took < originPeekGrace-50*time.Millisecond || took > originPeekGrace+time.Second {
		t.Fatalf("the silent connection ended after %v, want about originPeekGrace (%v)", took, originPeekGrace)
	}
}

// TestOriginDialDiscarded: a device's connection opens one origin connection, which is closed without a byte.
func TestOriginDialDiscarded(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	accepted, closed := make(chan struct{}, 4), make(chan int, 4)
	origin := scriptedOrigin(t, cert, func(c net.Conn) { // every connection after the start check
		accepted <- struct{}{}
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		closed <- int(n)
		c.Close()
	})
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: mirageOriginOptions(cert, origin)})
	// The device's early dial connects before its hello is sent, so the discard surely meets a connected dial.
	raw, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("the origin never saw the device's early dial")
	}
	time.Sleep(50 * time.Millisecond)
	if status := mirageCarrier(t, mirageClient(t, raw, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("the device got HTTP %d", status)
	}
	select {
	case n := <-closed:
		if n != 0 {
			t.Fatalf("the discarded origin connection carried %d bytes", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the device's early origin connection was not closed")
	}
}

// TestOriginDialProxyHeaderOnSplice: with the PROXY protocol the header naming the client goes to the origin only
// for a spliced connection, first; a device's connection, whose early dial is discarded, leaves the origin with no
// byte at all (its address never reaches the origin).
func TestOriginDialProxyHeaderOnSplice(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	type seen struct {
		command byte
		n       int // bytes read in all (0: none, not even a header)
	}
	conns := make(chan seen, 8)
	accepted := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				head := make([]byte, 16)
				n, err := io.ReadFull(c, head)
				if err != nil || !bytes.Equal(head[:12], proxySignature) {
					conns <- seen{n: n}
					return
				}
				body := make([]byte, int(head[14])<<8|int(head[15]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if head[12] == 0x20 { // LOCAL: the relay's check
					tls.Server(c, cert.server.Clone()).Handshake()
					return
				}
				conns <- seen{command: head[12], n: n + len(body)}
			}()
		}
	}()
	options := mirageOriginOptions(cert, ln.Addr().String())
	options.ProxyProtocol = true
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict, MirageOrigin: options})
	<-accepted // the start check

	// The device's early dial connects before its hello is sent, so the discard surely meets a connected dial.
	raw, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("the origin never saw the device's early dial")
	}
	time.Sleep(50 * time.Millisecond)
	if status := mirageCarrier(t, mirageClient(t, raw, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("the device got HTTP %d", status)
	}
	select {
	case s := <-conns:
		if s.n != 0 {
			t.Fatalf("the device's discarded origin connection carried %d bytes (command %#x)", s.n, s.command)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the device's early origin connection was not closed")
	}

	visitor, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	visitor.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	select {
	case s := <-conns:
		if s.command != 0x21 {
			t.Fatalf("the visitor's splice began with command %#x, want PROXY (0x21)", s.command)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no PROXY header for a spliced visitor")
	}
}

// chunkReader returns data in chunks of the sizes given (cycled), like a TCP stream's reads.
type chunkReader struct {
	data  []byte
	sizes []byte
	i     int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := len(c.data)
	if len(c.sizes) > 0 {
		n = min(n, int(c.sizes[c.i%len(c.sizes)])+1)
		c.i++
	}
	n = copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

// FuzzGreedyPeek: reading the hello through greedyReader parses exactly as reading it directly, and what it keeps
// for the replay is a prefix of the stream that holds every byte the parser consumed.
func FuzzGreedyPeek(f *testing.F) {
	f.Add([]byte{22, 3, 1, 0, 4, 1, 0, 0, 0}, []byte{})
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), []byte{2, 0})
	f.Add(append([]byte{22, 3, 1, 0, 6, 1, 0, 0, 2, 0, 0}, "trailing"...), []byte{4})
	f.Fuzz(func(t *testing.T, data, sizes []byte) {
		raw1, hello1, err1 := mirage.ReadClientHello(&chunkReader{data: data, sizes: sizes})
		g := &greedyReader{r: &chunkReader{data: data, sizes: sizes}}
		raw2, hello2, err2 := mirage.ReadClientHello(g)
		if (err1 == nil) != (err2 == nil) || !bytes.Equal(hello1, hello2) || !bytes.Equal(raw1, raw2) {
			t.Fatalf("direct %x %x %v, greedy %x %x %v", raw1, hello1, err1, raw2, hello2, err2)
		}
		if !bytes.HasPrefix(data, g.buf) || !bytes.HasPrefix(g.buf, raw2) {
			t.Fatalf("kept %x of %x (consumed %x)", g.buf, data, raw2)
		}
	})
}

// TestSpliceEndsLikeTheOrigin: an origin that closes with the client's bytes unread resets the connection, and the
// client sees that reset; after the client ends its side, the origin's answer still reaches it, then a FIN.
func TestSpliceEndsLikeTheOrigin(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	origin := scriptedOrigin(t, cert, func(c net.Conn) {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			c.Close()
			return
		}
		if string(buf) == "RESET" {
			time.Sleep(50 * time.Millisecond) // the rest arrives, unread
			c.Close()
			return
		}
		io.Copy(io.Discard, c) // until the client's FIN
		c.Write([]byte("answer after the client's FIN"))
		c.Close()
	})
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: mirageOriginOptions(cert, origin)})

	c, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("RESET and more bytes the origin never reads"))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(c); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the origin's reset reached the client as %v", err)
	}

	c, err = net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("HELLO"))
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if answer, err := io.ReadAll(c); err != nil || string(answer) != "answer after the client's FIN" {
		t.Fatalf("after the client's FIN it got %q, %v", answer, err)
	}
}

// TestOriginDialSlowDevice: an origin that closes every connection at once (overloaded, restarting) does not cut
// the peek of a device whose hello comes a little later: the device still reaches the relay.
func TestOriginDialSlowDevice(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	origin := scriptedOrigin(t, cert, func(c net.Conn) { c.Close() })
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: mirageOriginOptions(cert, origin)})
	raw, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the origin has closed its side by now
	device := mirageClient(t, raw, f.cert, key)
	if status := mirageCarrier(t, device, key); status != http.StatusOK {
		t.Fatalf("a device with a slow hello got HTTP %d", status)
	}
}

// TestOriginDialRefused: when the origin refuses the connection, a silent client sees a reset at originPeekGrace,
// not a FIN after the 10 s peek.
func TestOriginDialRefused(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	served := make(chan struct{})
	go func() {
		c, err := ln.Accept() // the start check only
		if err != nil {
			return
		}
		tls.Server(c, cert.server.Clone()).Handshake()
		c.Close()
		ln.Close() // from now on the origin refuses
		close(served)
	}()
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: mirageOriginOptions(cert, ln.Addr().String())})
	<-served
	start := time.Now()
	c, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("a refused origin reached the client as %v", err)
	}
	if took := time.Since(start); took > originPeekGrace+time.Second {
		t.Fatalf("the client waited %v", took)
	}
}

// TestSpliceClientReset: a client's reset reaches the origin as a reset.
func TestSpliceClientReset(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	got := make(chan error, 1)
	origin := scriptedOrigin(t, cert, func(c net.Conn) {
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, err := io.ReadAll(c)
		got <- err
	})
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key},
		HTTPS3Options{Mirage: MirageStrict, MirageOrigin: mirageOriginOptions(cert, origin)})
	c, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("HELLO"))
	time.Sleep(100 * time.Millisecond)
	c.(*net.TCPConn).SetLinger(0)
	c.Close()
	select {
	case err := <-got:
		if !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("the client's reset reached the origin as %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the origin never saw the client end")
	}
}

// TestMirageOriginDownAtStart: a relay whose origin is down at start starts, serves its devices, and gives everyone
// else the decoy-only server; a misconfigured origin is still refused.
func TestMirageOriginDownAtStart(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	down := reservedClosedPort(t)
	origin := mirageOriginOptions(cert, down)
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict, MirageOrigin: origin})
	if origin.active() {
		t.Fatal("an unreachable origin is active")
	}
	if status := mirageCarrier(t, mirageDial(t, f.tcp, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("a device got HTTP %d", status)
	}
	if status, _ := visit(t, f.tcp, cert); status != http.StatusNotFound {
		t.Fatalf("a visitor got HTTP %d, want the decoy-only server's 404", status)
	}
	bad := mirageOriginOptions(cert, down)
	bad.AllowPrivateOrigin = false
	if err := bad.CheckMirageOrigin(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}); err == nil {
		t.Fatal("a private origin was accepted")
	}
}

// reservedClosedPort returns a loopback address that refuses connections and that no listener can take while the
// test runs: the local port of an open client connection, whose listener is closed. A closed listener's port alone
// could be handed by the OS to the next listener (the twin's: CI saw "the origin is the twin address itself").
func reservedClosedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client.LocalAddr().String()
}

// TestOriginDownAfterFailedDial: once an early dial fails, the route is down at once (decoy-only, no early dial), so
// a device whose hello comes 1.5 s after its connect, longer than originPeekGrace, still reaches the relay.
func TestOriginDownAfterFailedDial(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	served := make(chan struct{})
	go func() {
		c, err := ln.Accept() // the start check only
		if err != nil {
			return
		}
		tls.Server(c, cert.server.Clone()).Handshake()
		c.Close()
		ln.Close() // from now on the origin refuses
		close(served)
	}()
	options := mirageOriginOptions(cert, ln.Addr().String())
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict, MirageOrigin: options})
	<-served
	visitor, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	visitor.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.ReadAll(visitor) // its early dial fails: the route goes down
	visitor.Close()
	if options.active() {
		t.Fatal("the route is still active after a failed dial")
	}
	raw, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if status := mirageCarrier(t, mirageClient(t, raw, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("a device with a hello 1.5 s late got HTTP %d", status)
	}
}

// TestOriginDownWhenBlackholed: an origin that drops SYNs (its accept queue full) makes the early dial time out;
// that counts as a failure, so the route goes down at once instead of making each visitor wait for the dial.
func TestOriginDownWhenBlackholed(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	saved := twinDialTimeout
	t.Cleanup(func() { twinDialTimeout = saved })
	twinDialTimeout = 300 * time.Millisecond

	// A listener with a backlog of 0 that accepts only the start check: then its queue fills and SYNs are dropped.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "blackhole")
	ln, err := net.FileListener(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept() // the start check
		if err != nil {
			return
		}
		tls.Server(c, cert.server.Clone()).Handshake()
		c.Close()
	}()
	options := mirageOriginOptions(cert, ln.Addr().String())
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict, MirageOrigin: options})
	if !options.active() {
		t.Fatal("not active after the start check")
	}
	for range 3 { // fill the accept queue
		if c, err := net.DialTimeout("tcp4", ln.Addr().String(), 200*time.Millisecond); err == nil {
			defer c.Close()
		}
	}
	visitor, err := net.Dial("tcp4", f.tcp)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	deadline := time.Now().Add(3 * time.Second)
	for options.active() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if options.active() {
		t.Fatal("a blackholed origin's timed-out dial did not take the route down")
	}
}

// TestOriginRecoveryLogged: after a failed early dial took the route down, the next successful check says so in
// the operator log, once.
func TestOriginRecoveryLogged(t *testing.T) {
	cert := newTestCertificate(t)
	origin := startOrigin(t, cert)
	options := mirageOriginOptions(cert, origin)
	var logged []string
	options.Warn = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	tcp, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer tcp.Close()
	if err := options.CheckMirageOrigin(tcp.Addr()); err != nil || !options.active() {
		t.Fatalf("start: %v", err)
	}
	logged = nil
	options.down.Store(true) // an early dial failed
	if err := options.Check(); err != nil || !options.active() {
		t.Fatalf("recheck: %v", err)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "reachable again") {
		t.Fatalf("logged %q", logged)
	}
	logged = nil
	options.Check()
	if len(logged) != 0 {
		t.Fatalf("a steady check logged %q", logged)
	}
}
