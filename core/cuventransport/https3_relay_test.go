package cuventransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type testCertificate struct {
	server *tls.Config
	roots  *x509.CertPool
}

func newTestCertificate(t *testing.T) testCertificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return testCertificate{
		server: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}},
		roots:  roots,
	}
}

func (c testCertificate) client(protocols ...string) *tls.Config {
	return &tls.Config{ServerName: "relay.test", RootCAs: c.roots, MinVersion: tls.VersionTLS13, NextProtos: protocols}
}

type https3Fixture struct {
	cancel   context.CancelFunc // set by startHTTPS3Relay
	cert     testCertificate
	addr     *net.UDPAddr
	upstream *net.UDPConn
}

func startHTTPS3Relay(t *testing.T, cfg RelayConfig, opts HTTPS3Options) *https3Fixture {
	t.Helper()
	f := &https3Fixture{cert: newTestCertificate(t), upstream: localSocket(t)}
	listener := localSocket(t)
	f.addr = listener.LocalAddr().(*net.UDPAddr)
	cfg.Upstream = socketAddr(f.upstream)
	ctx, cancel := context.WithCancel(t.Context())
	f.cancel = cancel
	done := make(chan error, 1)
	go func() { done <- ServeHTTPS3Relay(ctx, listener, f.cert.server, cfg, opts) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("HTTPS/3 relay did not stop after cancel")
		}
	})
	return f
}

// dial opens a QUIC connection from a socket bound to ip.
func (f *https3Fixture) dial(t *testing.T, ip net.IP) (*quic.Conn, error) {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Skipf("cannot bind %s: %v", ip, err)
	}
	transport := &quic.Transport{Conn: socket}
	t.Cleanup(func() { transport.Close(); socket.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := transport.Dial(ctx, f.addr, f.cert.client(http3.NextProtoH3), &quic.Config{
		EnableDatagrams: true, KeepAlivePeriod: 500 * time.Millisecond, MaxIdleTimeout: 30 * time.Second,
	})
	if err == nil {
		t.Cleanup(func() { conn.CloseWithError(0, "") })
	}
	return conn, err
}

func (f *https3Fixture) mustDial(t *testing.T) *quic.Conn {
	t.Helper()
	conn, err := f.dial(t, net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// h3Client is one HTTP/3 client connection; a QUIC connection carries one.
type h3Client struct {
	conn *quic.Conn
	http *http3.ClientConn
}

func newH3Client(t *testing.T, conn *quic.Conn) *h3Client {
	t.Helper()
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	select {
	case <-client.ReceivedSettings():
	case <-conn.Context().Done():
		t.Fatal("connection closed before SETTINGS")
	case <-time.After(3 * time.Second):
		t.Fatal("no SETTINGS from relay")
	}
	return &h3Client{conn: conn, http: client}
}

// connectUDP sends a CONNECT-UDP request and returns the stream and status.
func connectUDP(t *testing.T, client *h3Client, path, authorization string) (*http3.RequestStream, int) {
	t.Helper()
	stream, err := client.http.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}}
	if authorization != "" {
		header.Set("Authorization", authorization)
	}
	if err := stream.SendRequestHeader(&http.Request{
		Method: http.MethodConnect, Proto: ConnectUDPProtocol, Header: header,
		URL: &url.URL{Scheme: "https", Host: "relay.test:443", Path: path},
	}); err != nil {
		t.Fatal(err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	return stream, response.StatusCode
}

// authorize opens an authorized CONNECT-UDP stream and returns its codec.
func authorize(t *testing.T, client *h3Client, key []byte) (*http3.RequestStream, *Codec) {
	t.Helper()
	state := client.conn.ConnectionState().TLS
	authorization, err := HTTPS3Authorization(key, state)
	if err != nil {
		t.Fatal(err)
	}
	stream, status := connectUDP(t, client, ConnectUDPPathForKey(key), authorization)
	if status != http.StatusOK {
		t.Fatalf("authorized CONNECT-UDP got HTTP %d", status)
	}
	codec, err := NewHTTPS3Codec(key, state, stream.StreamID())
	if err != nil {
		t.Fatal(err)
	}
	return stream, codec
}

func exchangeProbe(t *testing.T, stream *http3.RequestStream, codec *Codec) {
	t.Helper()
	token := bytes.Repeat([]byte{5}, TokenSize)
	probe, err := codec.Seal(ClientToServer, Probe, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := SendConnectUDP(stream, probe); err != nil {
		t.Fatal(err)
	}
	kind, payload := receiveEnvelope(t, stream, codec)
	if kind != ProbeAck || !bytes.Equal(payload, token) {
		t.Fatalf("relay answered a probe with kind %v", kind)
	}
}

func receiveEnvelope(t *testing.T, stream *http3.RequestStream, codec *Codec) (Kind, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	data, err := stream.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	envelope, ok := ParseConnectUDPDatagram(data)
	if !ok {
		t.Fatal("invalid CONNECT-UDP datagram")
	}
	kind, payload, err := codec.Open(ServerToClient, envelope)
	if err != nil {
		t.Fatal(err)
	}
	return kind, payload
}

func get(t *testing.T, client *h3Client, method, path string) (*http.Response, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, "https://relay.test"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.http.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response, string(body)
}

func TestHTTPS3RelayCarriesVersion3Envelopes(t *testing.T) {
	key1, key2 := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{9}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key1, Keys: [][]byte{key2}}, HTTPS3Options{})
	conn := newH3Client(t, f.mustDial(t))
	// The path selects the key: the second key's path with the first key's
	// authorization is refused like any other unknown request.
	wrong, err := HTTPS3Authorization(key1, conn.conn.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, status := connectUDP(t, conn, ConnectUDPPathForKey(key2), wrong); status != http.StatusNotFound {
		t.Fatalf("mismatched path and key got HTTP %d", status)
	}
	stream, codec := authorize(t, conn, key2)
	if codec.version != Version3 {
		t.Fatalf("HTTPS/3 codec uses version %d", codec.version)
	}
	exchangeProbe(t, stream, codec)
	data := wireGuardData(0x44)
	envelope, err := codec.Seal(ClientToServer, Data, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := SendConnectUDP(stream, envelope); err != nil {
		t.Fatal(err)
	}
	request, peer := read(t, f.upstream)
	if !bytes.Equal(request, data) {
		t.Fatal("relay forwarded different data")
	}
	write(t, f.upstream, peer, wireGuardData(0x55))
	if kind, payload := receiveEnvelope(t, stream, codec); kind != Data || !bytes.Equal(payload, wireGuardData(0x55)) {
		t.Fatal("relay did not return upstream data")
	}
	// A raw-relay envelope for the same key is not valid on the stream.
	raw := encode(t, testVersionCodec(t, 9, Version3), Data, data)
	if err := SendConnectUDP(stream, raw); err != nil {
		t.Fatal(err)
	}
	expectSilence(t, f.upstream, "HTTPS/3 relay accepted an envelope not bound to the stream")
}

func TestHTTPS3RelayRejectsLegacyVersions(t *testing.T) {
	cert := newTestCertificate(t)
	for _, version := range []Version{Version1, Version2} {
		err := ServeHTTPS3Relay(t.Context(), localSocket(t), cert.server, RelayConfig{
			Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(localSocket(t)), Version: version,
		}, HTTPS3Options{})
		if err == nil {
			t.Fatalf("HTTPS/3 relay accepted envelope version %d", version)
		}
	}
	err := ServeHTTPS3Relay(t.Context(), localSocket(t), cert.server, RelayConfig{
		Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(localSocket(t)),
	}, HTTPS3Options{DecoyURL: "http://a.test", DecoyDir: t.TempDir()})
	if err == nil {
		t.Fatal("HTTPS/3 relay accepted both a decoy URL and a decoy directory")
	}
}

// stockNotFound is http.NotFound's body: the answer with no decoy site and the persona off, as from a stock Go
// server. With the persona (the default) the answer is the reference file server's empty 404 (E1,
// TestServerPersonaNoSite).
const stockNotFound = "404 page not found\n"

func TestHTTPS3DecoyDefaultsTo404(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{})
	conn := newH3Client(t, f.mustDial(t))
	for _, path := range []string{"/", "/healthz", "/index.html", "/robots.txt"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			if response, body := get(t, conn, method, path); response.StatusCode != http.StatusNotFound || body != "" {
				t.Fatalf("persona: %s %s -> %d %q, want the reference's empty 404", method, path, response.StatusCode, body)
			}
		}
	}
	f = startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{NoServerPersona: true})
	conn = newH3Client(t, f.mustDial(t))
	for _, path := range []string{"/", "/healthz", "/index.html", "/robots.txt", ConnectUDPPathForKey(key)} {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			response, body := get(t, conn, method, path)
			want := stockNotFound // the stock server's answer (DESIGN19 PROBE-2)
			if method == http.MethodHead {
				want = ""
			}
			if response.StatusCode != http.StatusNotFound || body != want ||
				response.Header.Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("%s %s -> %d %q %v, want the stock 404", method, path, response.StatusCode, body, response.Header)
			}
			if response.Header.Get("Server") != "" {
				t.Fatalf("decoy sent a Server header %q", response.Header.Get("Server"))
			}
		}
	}
	authorization, err := HTTPS3Authorization(key, conn.conn.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ path, authorization string }{
		{"/.well-known/masque/udp/cuven/51821/", authorization}, // The old fixed path.
		{ConnectUDPPathForKey(key), ""},
		{ConnectUDPPathForKey(key), "Bearer AAAA"},
		{ConnectUDPPathForKey(bytes.Repeat([]byte{8}, KeySize)), authorization},
	} {
		if _, status := connectUDP(t, conn, test.path, test.authorization); status != http.StatusNotFound {
			t.Fatalf("unauthorized CONNECT-UDP %+v got HTTP %d", test, status)
		}
	}
}

func TestHTTPS3DecoyReverseProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":9999"`)
		w.Header().Set("X-Origin", "yes")
		io.WriteString(w, "host="+r.Host+" uri="+r.URL.RequestURI()+" xff="+r.Header.Get("X-Forwarded-For"))
	}))
	defer origin.Close()
	originURL, _ := url.Parse(origin.URL)
	f := startHTTPS3Relay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{DecoyURL: origin.URL + "/site"})
	conn := newH3Client(t, f.mustDial(t))
	response, body := get(t, conn, http.MethodGet, "/a/b?x=1")
	if response.StatusCode != http.StatusOK || response.Header.Get("X-Origin") != "yes" {
		t.Fatalf("reverse proxy returned %d %v", response.StatusCode, response.Header)
	}
	if want := "host=" + originURL.Host + " uri=/site/a/b?x=1 xff="; body != want {
		t.Fatalf("origin saw %q, want %q", body, want)
	}
	if response.Header.Get("Alt-Svc") != "" {
		t.Fatal("reverse proxy passed the origin's Alt-Svc header through")
	}
	if _, status := connectUDP(t, conn, "/x", ""); status != http.StatusNotFound {
		t.Fatalf("CONNECT through the decoy got HTTP %d", status)
	}
}

func TestHTTPS3DecoyDirectory(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"index.html": "<p>welcome</p>", "file.txt": "plain file", "sub/x.txt": "nested", ".secret": "hidden",
		".git/config": "hidden", "docs/index.html": "docs index",
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	f := startHTTPS3Relay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{DecoyDir: dir})
	conn := newH3Client(t, f.mustDial(t))
	for _, test := range []struct {
		method, path string
		status       int
		body         string
	}{
		{http.MethodGet, "/", http.StatusOK, "<p>welcome</p>"},
		{http.MethodGet, "/file.txt", http.StatusOK, "plain file"},
		{http.MethodGet, "/sub/x.txt", http.StatusOK, "nested"},
		{http.MethodGet, "/docs/", http.StatusOK, "docs index"},
		{http.MethodGet, "/sub/", http.StatusNotFound, ""},
		{http.MethodGet, "/.secret", http.StatusNotFound, ""},
		{http.MethodGet, "/.git/config", http.StatusNotFound, ""},
		{http.MethodGet, "/escape.txt", http.StatusNotFound, ""},
		{http.MethodGet, "/missing", http.StatusNotFound, ""},
		{http.MethodPost, "/", http.StatusMethodNotAllowed, ""},
	} {
		response, body := get(t, conn, test.method, test.path)
		if response.StatusCode != test.status || (test.body != "" && body != test.body) {
			t.Fatalf("%s %s -> %d %q", test.method, test.path, response.StatusCode, body)
		}
		if strings.Contains(body, "sub/") || strings.Contains(body, "outside") {
			t.Fatalf("%s %s leaked a listing or a file outside the root: %q", test.method, test.path, body)
		}
	}
}

// TestHTTPS3IdleTimeoutFreesSlots is the regression test for H1: idle
// unauthenticated QUIC connections used to hold the connection cap forever.
// The HTTP idle timeout now closes them.
func TestHTTPS3IdleTimeoutFreesSlots(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	const preAuth = 2 * time.Second
	setPreAuthEvictAfter(t, time.Hour) // Isolate the idle timeout from eviction at the budget.
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{
		IdleTimeout: preAuth, MaxConnectionsPerIP: 1000, // Isolate the idle timeout from the per-IP limit.
	})
	// The room of unauthorized connections (C A8): 40 at MaxPeers 64. One address holds at most a quarter of it
	// (PROBE-D), so the connections come from several.
	budget := preAuthBudget + min(64, defaultMaxPeers/8)
	share := (budget/2 - 1) / 2 // each from its own /24, so the network limit (4 × share) does not apply
	address := func(i int) net.IP { return net.IPv4(127, 0, byte(1+i/share), 1) }
	var held []*quic.Conn
	start := time.Now()
	for i := range budget + 8 {
		if conn, err := f.dial(t, address(i)); err == nil {
			held = append(held, conn)
		}
	}
	alive := 0
	for deadline := time.Now().Add(time.Second); ; time.Sleep(20 * time.Millisecond) {
		// A newcomer beyond a full room is admitted into the overflow and closed when its handshake completes if
		// nothing can give way (closes are asynchronous).
		alive = 0
		for _, conn := range held {
			if conn.Context().Err() == nil {
				alive++
			}
		}
		if alive <= budget || time.Now().After(deadline) {
			break
		}
	}
	t.Logf("relay admitted %d of %d idle unauthenticated connections in %v", len(held), budget+8, time.Since(start))
	if len(held) < budget*2/3 || alive > budget {
		t.Fatalf("relay admitted %d idle connections, %d alive, want at least %d and at most %d alive",
			len(held), alive, budget*2/3, budget)
	}
	// Unless dialing was slow enough for the first connections to expire,
	// the budget is exactly full now (an address that already had
	// connections there replaced its own youngest, PROBE-D, so more were
	// admitted than are alive), and an address with none is refused.
	if time.Since(start) < preAuth/2 {
		for deadline := time.Now().Add(time.Second); alive != budget && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond) // evictions close asynchronously
			alive = 0
			for _, conn := range held {
				if conn.Context().Err() == nil {
					alive++
				}
			}
		}
		if alive != budget {
			t.Fatalf("%d connections alive, want the budget %d", alive, budget)
		}
		if conn, err := f.dial(t, net.IPv4(127, 0, 200, 1)); err == nil && !closedSoon(conn) {
			t.Fatal("relay kept a connection beyond its budget")
		}
	}
	deadline := time.After(5 * time.Second)
	for _, conn := range held {
		select {
		case <-conn.Context().Done():
		case <-deadline:
			t.Fatal("unauthenticated connection outlived the idle timeout")
		}
	}
	conn := newH3Client(t, f.mustDial(t))
	stream, codec := authorize(t, conn, key)
	exchangeProbe(t, stream, codec)
	time.Sleep(preAuth + 500*time.Millisecond) // Authorized connections are not closed.
	if conn.conn.Context().Err() != nil {
		t.Fatal("authorized connection was closed by the idle timeout")
	}
	exchangeProbe(t, stream, codec)
}

// A decoy visitor that keeps making requests stays connected well beyond the
// idle timeout: nothing closes an active connection at a fixed age (O §12.4 a).
func TestHTTPS3BusyDecoyVisitorStaysConnected(t *testing.T) {
	const idle = 2 * time.Second
	f := startHTTPS3Relay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{IdleTimeout: idle})
	conn := newH3Client(t, f.mustDial(t))
	for end := time.Now().Add(3 * idle); time.Now().Before(end); time.Sleep(time.Second) {
		if response, _ := get(t, conn, http.MethodGet, "/"); response.StatusCode != http.StatusNotFound {
			t.Fatal("decoy did not answer")
		}
	}
	if conn.conn.Context().Err() != nil {
		t.Fatalf("busy decoy visitor was closed: %v", context.Cause(conn.conn.Context()))
	}
}

// An idle decoy visitor is closed by the HTTP idle timer with H3_NO_ERROR, as
// an ordinary HTTP/3 server does (O §12.4 b).
func TestHTTPS3IdleDecoyVisitorClosed(t *testing.T) {
	const idle = 500 * time.Millisecond
	f := startHTTPS3Relay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{IdleTimeout: idle})
	conn := newH3Client(t, f.mustDial(t))
	if response, _ := get(t, conn, http.MethodGet, "/"); response.StatusCode != http.StatusNotFound {
		t.Fatal("decoy did not answer")
	}
	select {
	case <-conn.conn.Context().Done():
	case <-time.After(idle + 3*time.Second):
		t.Fatal("idle decoy visitor outlived the idle timeout")
	}
	closeErr, ok := errors.AsType[*quic.ApplicationError](context.Cause(conn.conn.Context()))
	if !ok || !closeErr.Remote || closeErr.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeNoError) {
		t.Fatalf("idle visitor closed with %v, want H3_NO_ERROR from the relay", context.Cause(conn.conn.Context()))
	}
}

func TestHTTPS3PerIPConnectionLimit(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{IdleTimeout: 10 * time.Second, MaxConnectionsPerIP: 2})
	var conns []*quic.Conn
	for range 4 {
		if conn, err := f.dial(t, net.IPv4(127, 0, 0, 1)); err == nil {
			conns = append(conns, conn)
		}
	}
	time.Sleep(300 * time.Millisecond)
	alive := 0
	for _, conn := range conns {
		if conn.Context().Err() == nil {
			alive++
		}
	}
	if alive != 2 {
		t.Fatalf("%d connections from one IP alive, want 2", alive)
	}
	other, err := f.dial(t, net.IPv4(127, 0, 0, 2))
	if err != nil {
		t.Fatalf("per-IP limit blocked another IP: %v", err)
	}
	stream, codec := authorize(t, newH3Client(t, other), key)
	exchangeProbe(t, stream, codec)
}

func TestHTTPS3AdmissionAccounting(t *testing.T) {
	a := newHTTPS3Admission(8, 2)
	victim := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1000}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Two spoofed Initials with the victim's address are pending.
	for range 2 {
		if a.requireRetry(victim) {
			t.Fatal("Retry required below the load threshold")
		}
		if _, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: victim}); err != nil {
			t.Fatal(err)
		}
	}
	// The victim is asked for Retry and, once validated, is admitted.
	if !a.requireRetry(victim) {
		t.Fatal("no Retry for an address at its per-IP limit")
	}
	if _, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: victim, AddrVerified: true}); err != nil {
		t.Fatal("spoofed handshakes used up the validated allowance of an address")
	}
	// Below half the budget, a new address needs no Retry (PROBE-D: global load only); at half, every one does.
	newcomer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 1}
	if a.total != 3 || a.requireRetry(newcomer) {
		t.Fatalf("total %d, Retry below half the budget", a.total)
	}
	if _, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: victim, AddrVerified: true}); err != nil {
		t.Fatal(err)
	}
	if a.total != 4 || !a.requireRetry(newcomer) {
		t.Fatalf("total %d, Retry threshold not applied at half the budget", a.total)
	}
	if _, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: victim, AddrVerified: true}); err == nil {
		t.Fatal("validated connections exceeded the per-IP limit")
	}
	cancel()
	waitAdmissionEmpty(t, a)
}

// Authorized connections neither count toward Retry nor toward the
// unauthorized cap of 32 + min(64, MaxPeers/8) (C A8).
func TestHTTPS3PreAuthCap(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(512+preAuthBudget, 1024)
	if a.preAuthCap != 96 || newHTTPS3Admission(64+preAuthBudget, 16).preAuthCap != 40 {
		t.Fatalf("pre-auth cap %d", a.preAuthCap)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted := make(map[*https3Slot]bool)
	admit := func(ip net.IP, verified bool, age time.Duration) *https3Slot {
		t.Helper()
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: verified})
		if err != nil {
			return nil
		}
		slot := slotCtx.Value(https3SlotKey{}).(*https3Slot)
		if verified && !slot.serve(nil, time.Now().Add(-age), func() { evicted[slot] = true }, true) {
			t.Fatal("served connection refused")
		}
		return slot
	}
	newcomer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1}
	for i := range 300 {
		if slot := admit(net.IPv4(10, 0, byte(i>>8), byte(i)), true, 0); slot == nil || !slot.authorize() {
			t.Fatalf("authorized connection %d refused", i)
		}
	}
	if a.requireRetry(newcomer) {
		t.Fatal("Retry required with only authorized connections")
	}
	var unauthorized []*https3Slot
	for i := range 96 {
		// Retry at half the unauthorized room (PROBE-D: global load only).
		if i == 47 && a.requireRetry(newcomer) {
			t.Fatal("Retry required at 47 unauthorized connections")
		}
		if i == 48 && !a.requireRetry(newcomer) {
			t.Fatal("no Retry at 48 unauthorized connections")
		}
		slot := admit(net.IPv4(10, 1, byte(i), 1), true, time.Duration(200-i)*time.Second) // one per /24
		if slot == nil {
			t.Fatalf("unauthorized connection %d refused below the cap", i)
		}
		unauthorized = append(unauthorized, slot)
	}
	if admit(net.IPv4(203, 0, 113, 1), false, 0) != nil {
		t.Fatal("an unvalidated connection was admitted at the cap")
	}
	if admit(net.IPv4(203, 0, 113, 2), true, 0) == nil || !evicted[unauthorized[0]] || len(evicted) != 1 {
		t.Fatal("the 97th unauthorized connection did not evict the oldest one")
	}
	a.mu.Lock()
	total, authorized := a.total, a.authorized
	a.mu.Unlock()
	if total != 396 || authorized != 300 {
		t.Fatalf("total %d, authorized %d", total, authorized)
	}
	cancel()
	waitAdmissionEmpty(t, a)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authorized != 0 {
		t.Fatalf("authorized count %d after release", a.authorized)
	}
}

func waitAdmissionEmpty(t *testing.T, a *https3Admission) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		a.mu.Lock()
		total, pending, validated, preAuth, slots := a.total, len(a.pending), len(a.validated), len(a.preAuth), len(a.slots)
		verifiedPending, overflow, authorized := len(a.verifiedPending), a.overflow, a.authorized
		a.mu.Unlock()
		if total == 0 && pending == 0 && validated == 0 && preAuth == 0 && slots == 0 &&
			verifiedPending == 0 && overflow == 0 && authorized == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("slots not released: total %d, pending %d, verified pending %d, validated %d, pre-auth %d, "+
				"overflow %d, authorized %d, slots %d", total, pending, verifiedPending, validated, preAuth, overflow,
				authorized, slots)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// closedSoon reports whether conn is closed within a second (a newcomer the relay admitted into the overflow and then
// could not serve).
func closedSoon(conn *quic.Conn) bool {
	select {
	case <-conn.Context().Done():
		return true
	case <-time.After(time.Second):
		return false
	}
}

func setPreAuthEvictAfter(t *testing.T, d time.Duration) {
	t.Helper()
	old := preAuthEvictAfter
	preAuthEvictAfter = d
	t.Cleanup(func() { preAuthEvictAfter = old })
}

// TestHTTPS3AdmissionEviction is the regression test for clients that kept
// the connection budget full by reconnecting faster than others, from many
// addresses of one network, while the relay refused every newcomer.
func TestHTTPS3AdmissionEviction(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(20, 2) // Eight unauthorized connections per network.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted := make(map[*https3Slot]bool)
	admit := func(ip net.IP, verified bool) *https3Slot {
		t.Helper()
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: verified})
		if err != nil {
			return nil
		}
		return slotCtx.Value(https3SlotKey{}).(*https3Slot)
	}
	serve := func(slot *https3Slot, age time.Duration) {
		t.Helper()
		if !slot.serve(nil, time.Now().Add(-age), func() { evicted[slot] = true }, true) {
			t.Fatal("served connection refused")
		}
	}
	old, young := 2*time.Second, time.Duration(0)

	// Per IP: a validated newcomer replaces the oldest unauthorized
	// connection of its own address that has been served long enough.
	ip := net.IPv4(192, 0, 2, 1)
	first, second := admit(ip, true), admit(ip, true)
	serve(first, old+time.Second)
	serve(second, old)
	// The newcomer is an unfinished handshake until served; its place is made then (the lead's PROBE-D review).
	third := admit(ip, true)
	if third == nil || evicted[first] || evicted[second] {
		t.Fatal("an unfinished handshake evicted a served connection, or was refused")
	}
	serve(third, young)
	if !evicted[first] || evicted[second] {
		t.Fatal("per-IP limit did not evict the oldest unauthorized connection")
	}
	if !second.authorize() || !third.authorize() || first.authorize() {
		t.Fatal("authorization accounting is wrong")
	}
	// Authorized connections are not counted per address (CGNAT): a newcomer from the same address is admitted,
	// and evicts neither.
	if newcomer := admit(ip, true); newcomer == nil || evicted[second] || evicted[third] {
		t.Fatal("authorized connections kept their address's newcomer out, or were evicted")
	} else {
		newcomer.release()
	}

	// Per network: eight unauthorized connections fill 192.0.2.0/24; the
	// authorized ones above do not count.
	var network []*https3Slot
	for host := byte(2); host <= 5; host++ {
		for range 2 {
			slot := admit(net.IPv4(192, 0, 2, host), true)
			if slot == nil {
				t.Fatalf("192.0.2.%d refused below the network limit", host)
			}
			serve(slot, young)
			network = append(network, slot)
		}
	}
	// The network limit applies when a handshake completes (an unfinished one counts per address only).
	tryServe := func(slot *https3Slot) bool {
		return slot != nil && slot.serve(nil, time.Now(), func() { evicted[slot] = true }, true)
	}
	if blocked := admit(net.IPv4(192, 0, 2, 6), true); tryServe(blocked) {
		t.Fatal("network limit not enforced while no connection could be evicted")
	} else if blocked != nil {
		blocked.release()
	}
	if other := admit(net.IPv4(198, 51, 100, 1), true); !tryServe(other) {
		t.Fatal("network limit blocked another network")
	}
	a.mu.Lock()
	network[3].served = time.Now().Add(-old)
	a.mu.Unlock()
	if !tryServe(admit(net.IPv4(192, 0, 2, 6), true)) || !evicted[network[3]] {
		t.Fatal("network limit did not evict the oldest unauthorized connection")
	}

	// Total: 2 authorized + 8 + 1 = 11 of 20. Fill the budget from other
	// networks with connections served just now (too young to evict).
	var fill []*https3Slot
	for i := range 9 {
		slot := admit(net.IPv4(203, 0, byte(i), 1), true)
		if slot == nil {
			t.Fatal("refused below the budget")
		}
		serve(slot, young)
		fill = append(fill, slot)
	}
	// A full budget: an unvalidated newcomer is refused; a validated one is admitted into the overflow and served
	// only if a served connection can give way when its handshake completes.
	if admit(net.IPv4(203, 0, 100, 1), false) != nil {
		t.Fatal("an unvalidated connection was admitted beyond the budget")
	}
	if overflow := admit(net.IPv4(203, 0, 101, 1), true); tryServe(overflow) {
		t.Fatal("served beyond the budget with nothing to evict")
	} else if overflow != nil {
		overflow.release()
	}
	a.mu.Lock()
	network[0].served = time.Now().Add(-old)
	a.mu.Unlock()
	if admit(net.IPv4(203, 0, 100, 1), false) != nil {
		t.Fatal("an unvalidated connection displaced another")
	}
	if !tryServe(admit(net.IPv4(203, 0, 101, 1), true)) || !evicted[network[0]] {
		t.Fatal("budget did not evict the oldest unauthorized connection")
	}

	// A handshake that validates its address can also make room for itself.
	for _, slot := range fill[:3] {
		slot.release()
	}
	pending := admit(net.IPv4(198, 51, 100, 9), false)
	if pending == nil {
		t.Fatal("unvalidated handshake refused")
	}
	blocker := admit(net.IPv4(198, 51, 100, 9), true)
	other := admit(net.IPv4(198, 51, 100, 9), true)
	serve(blocker, old)
	serve(other, young)
	serve(pending, young)
	if !evicted[blocker] || evicted[other] {
		t.Fatal("a newly validated handshake did not evict at its per-IP limit")
	}
	a.mu.Lock()
	if a.total > a.budget || a.validated[ipBucket(netip.MustParseAddr("198.51.100.9"))] != 2 {
		t.Fatalf("accounting: total %d", a.total)
	}
	a.mu.Unlock()
	cancel()
	waitAdmissionEmpty(t, a)
}

// At a full budget a new validated connection evicts an idle unauthorized
// connection before a busy one, and a busy one when no idle one is old enough
// (O §12.4 c and d; d is the H1 regression).
func TestHTTPS3EvictionPrefersIdleConnections(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(3, 10)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted := make(map[*https3Slot]bool)
	admit := func(ip net.IP) *https3Slot {
		t.Helper()
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: ip, Port: 1}, AddrVerified: true})
		if err != nil {
			return nil
		}
		return slotCtx.Value(https3SlotKey{}).(*https3Slot)
	}
	serve := func(slot *https3Slot, age time.Duration) {
		t.Helper()
		if !slot.serve(nil, time.Now().Add(-age), func() { evicted[slot] = true }, true) {
			t.Fatal("served connection refused")
		}
	}
	oldBusy := admit(net.IPv4(192, 0, 2, 1))
	serve(oldBusy, 4*time.Second)
	oldBusy.active.Add(1)
	idle := admit(net.IPv4(198, 51, 100, 1))
	serve(idle, 2*time.Second)
	busy := admit(net.IPv4(203, 0, 113, 1))
	serve(busy, 3*time.Second)
	busy.active.Add(1)
	// The newcomer takes its place when its handshake completes (serve).
	newcomer := admit(net.IPv4(203, 0, 114, 1))
	if newcomer == nil || evicted[idle] {
		t.Fatal("a newcomer was refused, or evicted at admission")
	}
	serve(newcomer, 0) // Idle, but too young to be evicted.
	if !evicted[idle] || evicted[oldBusy] || evicted[busy] {
		t.Fatal("eviction did not prefer the idle connection over older busy ones")
	}
	last := admit(net.IPv4(203, 0, 115, 1))
	serve(last, 0)
	if !evicted[oldBusy] || evicted[busy] || evicted[newcomer] {
		t.Fatal("a busy connection was not evicted when no idle one could be")
	}
	cancel()
	waitAdmissionEmpty(t, a)
}

// TestHTTPS3EvictsOldestUnauthorizedConnection checks eviction at the budget
// end to end: a new client gets in while idle connections hold every slot.
func TestHTTPS3EvictsOldestUnauthorizedConnection(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	const evictAfter = 1500 * time.Millisecond
	setPreAuthEvictAfter(t, evictAfter)
	f := startHTTPS3Relay(t, RelayConfig{Key: key, MaxPeers: 1}, HTTPS3Options{
		IdleTimeout: time.Minute, MaxConnectionsPerIP: 1000,
	})
	// The room of unauthorized connections (C A8): 32 at MaxPeers 1, from several addresses (one holds at most a
	// quarter of it, PROBE-D).
	budget := preAuthBudget + min(64, 1/8)
	address := func(i int) net.IP { return net.IPv4(127, 0, byte(1+i/((budget/2-1)/2)), 1) }
	start := time.Now()
	var held []*quic.Conn
	for i := range budget {
		conn, err := f.dial(t, address(i))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
	}
	if time.Since(start) < evictAfter/2 {
		// From an address with no connections there: another address's young connections are not evictable, so
		// the newcomer (admitted into the overflow) is closed when its handshake completes.
		if conn, err := f.dial(t, net.IPv4(127, 0, 200, 1)); err == nil && !closedSoon(conn) {
			t.Fatal("a connection served for less than the eviction age was evicted")
		}
	}
	time.Sleep(time.Until(start.Add(evictAfter + 200*time.Millisecond)))
	client := newH3Client(t, f.mustDial(t))
	// TestHTTPS3AdmissionEviction checks which connection is chosen; here
	// one idle connection must give way.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		alive := 0
		for _, conn := range held {
			if conn.Context().Err() == nil {
				alive++
			}
		}
		if alive == budget-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d idle connections alive after an eviction", alive, budget)
		}
	}
	stream, codec := authorize(t, client, key)
	exchangeProbe(t, stream, codec)
}

// TestHTTPS3FailedConnectClosesConnection is the regression test for an
// authorized CONNECT-UDP request whose response could not be sent: the
// connection stayed open and exempt from the pre-auth timeout.
func TestHTTPS3FailedConnectClosesConnection(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{IdleTimeout: 300 * time.Millisecond})
	for range 3 {
		client := newH3Client(t, f.mustDial(t))
		authorization, err := HTTPS3Authorization(key, client.conn.ConnectionState().TLS)
		if err != nil {
			t.Fatal(err)
		}
		stream, err := client.http.OpenRequestStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		header := http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}, "Authorization": {authorization}}
		if err := stream.SendRequestHeader(&http.Request{
			Method: http.MethodConnect, Proto: ConnectUDPProtocol, Header: header,
			URL: &url.URL{Scheme: "https", Host: "relay.test:443", Path: ConnectUDPPathForKey(key)},
		}); err != nil {
			t.Fatal(err)
		}
		// STOP_SENDING right behind the request makes the response fail.
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		// Whether or not the response got out, the connection must close:
		// at once on failure, or when no envelope follows the response.
		select {
		case <-client.conn.Context().Done():
		case <-time.After(https3RequestTimeout + 2*time.Second):
			t.Fatal("connection outlived a CONNECT-UDP request that failed")
		}
	}
}

func TestServeHTTPSDecoyAdvertisesHTTP3(t *testing.T) {
	cert := newTestCertificate(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("home"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, opts := range []HTTPS3Options{{}, {DecoyDir: dir}} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- ServeHTTPSDecoy(ctx, listener, cert.server, opts, 8443) }()
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: cert.client()}, Timeout: 3 * time.Second}
		response, err := client.Get("https://" + listener.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if got := response.Header.Get("Alt-Svc"); got != `h3=":8443"; ma=2592000` { // the server persona (persona.go)
			t.Fatalf("Alt-Svc = %q", got)
		}
		wantStatus, wantBody := http.StatusNotFound, "" // the persona's empty 404 (E1)
		if opts.DecoyDir != "" {
			wantStatus, wantBody = http.StatusOK, "home"
		}
		if response.StatusCode != wantStatus || string(body) != wantBody {
			t.Fatalf("decoy over TCP returned %d %q", response.StatusCode, body)
		}
		client.CloseIdleConnections()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("HTTPS decoy did not stop after cancel")
		}
	}
	if err := ServeHTTPSDecoy(t.Context(), nil, cert.server, HTTPS3Options{}, 443); err == nil {
		t.Fatal("decoy accepted a nil listener")
	}
}

// The decoy negotiates the ACME TLS-ALPN-01 protocol only when its TLS
// configuration offers it, and never any other protocol from it.
func TestServeHTTPSDecoyALPN(t *testing.T) {
	cert := newTestCertificate(t)
	for _, test := range []struct {
		name   string
		offer  []string
		accept map[string]bool
	}{
		{name: "default", accept: map[string]bool{"h2": true, "http/1.1": true}},
		{name: "ACME", offer: []string{"h2", "http/1.1", acmeTLSProtocol}, accept: map[string]bool{"h2": true, "http/1.1": true, acmeTLSProtocol: true}},
		{name: "other protocols dropped", offer: []string{"h3", "spdy/3", acmeTLSProtocol}, accept: map[string]bool{"h2": true, "http/1.1": true, acmeTLSProtocol: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := cert.server.Clone()
			server.NextProtos = test.offer
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- ServeHTTPSDecoy(ctx, listener, server, HTTPS3Options{}, 443) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			for _, protocol := range []string{"h2", "http/1.1", acmeTLSProtocol, "h3", "spdy/3"} {
				conn, err := tls.Dial("tcp", listener.Addr().String(), cert.client(protocol))
				if !test.accept[protocol] {
					if err == nil {
						conn.Close()
						t.Fatalf("negotiated %q", protocol)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s: %v", protocol, err)
				}
				got := conn.ConnectionState().NegotiatedProtocol
				conn.Close()
				if got != protocol {
					t.Fatalf("negotiated %q, want %q", got, protocol)
				}
			}
		})
	}
}

// drainingRoute holds an HTTP/3 handler in cleanup while the relay stops.
type drainingRoute chan struct{}

func (release drainingRoute) ServeRoute(w http.ResponseWriter, _ *http.Request) bool {
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	<-release
	return true
}

// Once HTTP/3 starts closing its connections a reconnect must not finish
// a handshake with the old listener. Nothing would send it SETTINGS.
func TestHTTPS3ShutdownStopsNewHandshakes(t *testing.T) {
	release := make(drainingRoute)
	defer close(release)
	f := startHTTPS3Relay(t, RelayConfig{}, HTTPS3Options{Routes: release})
	client := newH3Client(t, f.mustDial(t))
	reqCtx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://relay.test/hold", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.http.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	f.cancel()
	select {
	case <-client.conn.Context().Done():
	case <-reqCtx.Done():
		t.Fatal("the first connection stayed open")
	}
	dialCtx, stopDial := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer stopDial()
	conn, err := quic.DialAddr(dialCtx, f.addr.String(), f.cert.client(http3.NextProtoH3), &quic.Config{EnableDatagrams: true})
	if err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("the draining relay completed a new handshake after HTTP/3 stopped accepting")
	}
}
