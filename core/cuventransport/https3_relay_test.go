package cuventransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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

func TestHTTPS3DecoyDefaultsTo404(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{})
	conn := newH3Client(t, f.mustDial(t))
	for _, path := range []string{"/", "/healthz", "/index.html", "/robots.txt", ConnectUDPPathForKey(key)} {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			response, body := get(t, conn, method, path)
			if response.StatusCode != http.StatusNotFound || body != "" {
				t.Fatalf("%s %s -> %d %q, want an empty 404", method, path, response.StatusCode, body)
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

// TestHTTPS3PreAuthTimeoutFreesSlots is the regression test for H1: idle
// unauthenticated QUIC connections used to hold the connection cap forever.
func TestHTTPS3PreAuthTimeoutFreesSlots(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	const preAuth = 2 * time.Second
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{
		PreAuthTimeout: preAuth, MaxConnectionsPerIP: 1000, // Isolate the pre-auth timeout from the per-IP limit.
	})
	budget := defaultMaxPeers + preAuthBudget
	var held []*quic.Conn
	start := time.Now()
	for range budget + 8 {
		if conn, err := f.dial(t, net.IPv4(127, 0, 0, 1)); err == nil {
			held = append(held, conn)
		}
	}
	alive := 0
	for _, conn := range held {
		if conn.Context().Err() == nil {
			alive++
		}
	}
	t.Logf("relay admitted %d of %d idle unauthenticated connections in %v", len(held), budget+8, time.Since(start))
	if len(held) < 64 || alive > budget {
		t.Fatalf("relay admitted %d idle connections, %d alive, want at least 64 and at most %d alive", len(held), alive, budget)
	}
	// Unless dialing was slow enough for the first connections to expire,
	// the budget is exactly full now.
	if time.Since(start) < preAuth/2 {
		if len(held) != budget {
			t.Fatalf("relay admitted %d connections, want %d", len(held), budget)
		}
		if _, err := f.dial(t, net.IPv4(127, 0, 0, 1)); err == nil {
			t.Fatal("relay admitted a connection beyond its budget")
		}
	}
	deadline := time.After(5 * time.Second)
	for _, conn := range held {
		select {
		case <-conn.Context().Done():
		case <-deadline:
			t.Fatal("unauthenticated connection outlived the pre-auth timeout")
		}
	}
	conn := newH3Client(t, f.mustDial(t))
	stream, codec := authorize(t, conn, key)
	exchangeProbe(t, stream, codec)
	time.Sleep(1500 * time.Millisecond) // Authorized connections are not closed.
	if conn.conn.Context().Err() != nil {
		t.Fatal("authorized connection was closed by the pre-auth timeout")
	}
	exchangeProbe(t, stream, codec)
}

func TestHTTPS3PreAuthTimeoutClosesDecoyVisitors(t *testing.T) {
	f := startHTTPS3Relay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{PreAuthTimeout: 300 * time.Millisecond})
	conn := newH3Client(t, f.mustDial(t))
	if response, _ := get(t, conn, http.MethodGet, "/"); response.StatusCode != http.StatusNotFound {
		t.Fatal("decoy did not answer")
	}
	select {
	case <-conn.conn.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("connection with only decoy requests outlived the pre-auth timeout")
	}
}

func TestHTTPS3PerIPConnectionLimit(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{PreAuthTimeout: 10 * time.Second, MaxConnectionsPerIP: 2})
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
	a := &https3Admission{budget: 8, perIP: 2, pending: make(map[netip.Addr]int), validated: make(map[netip.Addr]int)}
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
	// A quarter of the budget is in use, so every new address needs Retry.
	if a.total != 3 || !a.requireRetry(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 1}) {
		t.Fatalf("total %d, Retry threshold not applied", a.total)
	}
	if _, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: victim, AddrVerified: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: victim, AddrVerified: true}); err == nil {
		t.Fatal("validated connections exceeded the per-IP limit")
	}
	cancel()
	deadline := time.Now().Add(time.Second)
	for {
		a.mu.Lock()
		total, pending, validated := a.total, len(a.pending), len(a.validated)
		a.mu.Unlock()
		if total == 0 && pending == 0 && validated == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slots not released: total %d, pending %d, validated %d", total, pending, validated)
		}
		time.Sleep(10 * time.Millisecond)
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
		if got := response.Header.Get("Alt-Svc"); got != `h3=":8443"; ma=86400` {
			t.Fatalf("Alt-Svc = %q", got)
		}
		wantStatus, wantBody := http.StatusNotFound, ""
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
