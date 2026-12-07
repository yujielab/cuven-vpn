package cuventransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

// tcpRelayFixture is a relay serving HTTP/3 and the TCP port with one hub.
type tcpRelayFixture struct {
	cert     testCertificate
	relay    *httpsRelay
	udp      *net.UDPAddr
	tcp      string
	upstream *net.UDPConn
}

func tcpStartRelay(t *testing.T, cfg RelayConfig, opts HTTPS3Options) *tcpRelayFixture {
	t.Helper()
	return tcpStartRelayWithCert(t, newTestCertificate(t), cfg, opts)
}

// tcpStartRelayProduction is tcpStartRelay with the production TLS configuration of a relay without -acme-domain
// (cmd/cuven-wg-relay serverTLSConfigs): TLS 1.3 only, before the persona's own changes.
func tcpStartRelayProduction(t *testing.T, cfg RelayConfig, opts HTTPS3Options) *tcpRelayFixture {
	t.Helper()
	cert := newTestCertificate(t)
	cert.server = cert.server.Clone()
	cert.server.MinVersion = tls.VersionTLS13
	return tcpStartRelayWithCert(t, cert, cfg, opts)
}

// tcpStartRelayWithCert is tcpStartRelay with a given certificate (shape T's tests share it with the origin).
func tcpStartRelayWithCert(t *testing.T, cert testCertificate, cfg RelayConfig, opts HTTPS3Options) *tcpRelayFixture {
	t.Helper()
	f := &tcpRelayFixture{cert: cert, upstream: localSocket(t)}
	udp := localSocket(t)
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.udp, f.tcp = udp.LocalAddr().(*net.UDPAddr), tcp.Addr().String()
	cfg.Upstream = socketAddr(f.upstream)
	// CUVEN_H2LITE_RELAY=1 runs these tests with h2lite's server on the TCP port.
	opts.H2liteRelay = opts.H2liteRelay || os.Getenv("CUVEN_H2LITE_RELAY") == "1"
	f.relay, err = newHTTPSRelay(udp, tcp, f.cert.server, f.cert.server, cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.relay.serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("HTTPS relay did not stop after cancel")
		}
	})
	return f
}

// h3 returns an HTTP/3 fixture for the same relay, for the helpers of
// https3_relay_test.go.
func (f *tcpRelayFixture) h3() *https3Fixture {
	return &https3Fixture{cert: f.cert, addr: f.udp, upstream: f.upstream}
}

// tcpClient is one TLS connection to the relay's TCP port with HTTP/2.
type tcpClient struct {
	conn *tls.Conn
	http *http2.ClientConn
}

func (f *tcpRelayFixture) dialTCP(t *testing.T) *tcpClient {
	t.Helper()
	conn, err := tls.Dial("tcp4", f.tcp, f.cert.client("h2"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	client, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	return &tcpClient{conn: conn, http: client}
}

// tcpStream is one carrier stream as the test sees it.
type tcpStream struct {
	response *http.Response
	body     *io.PipeWriter
	codec    *Codec
	received chan []byte
}

// post opens a POST stream with header and returns the response.
func (c *tcpClient) post(t *testing.T, path string, header http.Header) (*http.Response, *io.PipeWriter) {
	t.Helper()
	body, writer := io.Pipe()
	t.Cleanup(func() { writer.Close() })
	request := &http.Request{
		Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: path},
		Host: "relay.test", Header: header, Body: body, ContentLength: -1,
	}
	response, err := c.http.RoundTrip(request.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response, writer
}

// carrierHeader returns the header of a carrier request for key.
func (c *tcpClient) carrierHeader(t *testing.T, key []byte, features string) http.Header {
	t.Helper()
	authorization, err := HTTPS2Authorization(key, TLSSessionFromState(c.conn.ConnectionState()))
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{"Authorization": {authorization}, http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}}
	if features != "" {
		header.Set(ClientHeader, features)
	}
	return header
}

// open starts an authorized carrier stream.
func (c *tcpClient) open(t *testing.T, key []byte, features string) *tcpStream {
	t.Helper()
	response, body := c.post(t, StreamPathForKey(key), c.carrierHeader(t, key, features))
	if response.StatusCode != http.StatusOK || response.Header.Get(http3.CapsuleProtocolHeader) != ConnectUDPCapsuleValue {
		t.Fatalf("authorized carrier request got HTTP %d", response.StatusCode)
	}
	codec, err := NewHTTPS2Codec(key, TLSSessionFromState(c.conn.ConnectionState()))
	if err != nil {
		t.Fatal(err)
	}
	s := &tcpStream{response: response, body: body, codec: codec, received: make(chan []byte, 64)}
	go func() {
		defer close(s.received)
		parser := http3.NewCapsuleParser(response.Body)
		var scratch [MaxDatagramSize]byte
		for {
			envelope, err := ReadConnectUDPCapsule(parser, scratch[:])
			if err != nil {
				return
			}
			s.received <- bytes.Clone(envelope)
		}
	}()
	return s
}

func (s *tcpStream) send(t *testing.T, kind Kind, payload []byte) {
	t.Helper()
	envelope, err := s.codec.Seal(ClientToServer, kind, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.body.Write(appendDatagramCapsule(nil, envelope)); err != nil {
		t.Fatal(err)
	}
}

func (s *tcpStream) receive(t *testing.T) (Kind, []byte) {
	t.Helper()
	select {
	case envelope, ok := <-s.received:
		if !ok {
			t.Fatal("carrier stream ended")
		}
		kind, payload, err := s.codec.Open(ServerToClient, envelope)
		if err != nil {
			t.Fatal(err)
		}
		return kind, payload
	case <-time.After(3 * time.Second):
		t.Fatal("no envelope from the relay")
	}
	return 0, nil
}

func (s *tcpStream) exchangeProbe(t *testing.T) {
	t.Helper()
	token := bytes.Repeat([]byte{5}, TokenSize)
	s.send(t, Probe, token)
	if kind, payload := s.receive(t); kind != ProbeAck || !bytes.Equal(payload, token) {
		t.Fatalf("relay answered a probe with kind %v", kind)
	}
}

// ended reports whether the relay ended the stream within wait.
func (s *tcpStream) ended(wait time.Duration) bool {
	deadline := time.After(wait)
	for {
		select {
		case _, ok := <-s.received:
			if !ok {
				return true
			}
		case <-deadline:
			return false
		}
	}
}

func TestTCPCarrierForwardsBothWays(t *testing.T) {
	key1, key2 := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{9}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key1, Keys: [][]byte{key2}}, HTTPS3Options{})
	stream := f.dialTCP(t).open(t, key2, "")
	if got := stream.response.Header.Get(RelayHeader); got != "v=1, tcp=1, takeover=1, cover=0" {
		t.Fatalf("Cuven-Relay %q", got)
	}
	stream.exchangeProbe(t)
	data := wireGuardData(0x44)
	stream.send(t, Data, data)
	request, peer := read(t, f.upstream)
	if !bytes.Equal(request, data) {
		t.Fatal("relay forwarded different data")
	}
	write(t, f.upstream, peer, wireGuardData(0x55))
	if kind, payload := stream.receive(t); kind != Data || !bytes.Equal(payload, wireGuardData(0x55)) {
		t.Fatal("relay did not return upstream data")
	}
	// An HTTP/3 envelope for the same key is not valid on the stream.
	raw := encode(t, testVersionCodec(t, 9, Version3), Data, data)
	if _, err := stream.body.Write(appendDatagramCapsule(nil, raw)); err != nil {
		t.Fatal(err)
	}
	expectSilence(t, f.upstream, "TCP carrier accepted an envelope not bound to the connection")
	// A capsule of an unknown type is skipped.
	if _, err := stream.body.Write([]byte{0x21, 2, 0xaa, 0xbb}); err != nil {
		t.Fatal(err)
	}
	stream.exchangeProbe(t)
}

func TestTCPCarrierFeatures(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	sid := ClientFeatures{SessionID: [SessionIDSize]byte{1}, CoverLevel: 2}.Header()
	for _, test := range []struct {
		opts     HTTPS3Options
		features string
		want     string
	}{
		{HTTPS3Options{MaxCoverLevel: 1}, sid, "v=1, tcp=1, takeover=1, cover=1"},
		{HTTPS3Options{MaxCoverLevel: 2}, sid, "v=1, tcp=1, takeover=1, cover=2"},
		{HTTPS3Options{MaxCoverLevel: 2}, "v=1, sid=bad, cover=2", "v=1, tcp=1, takeover=1, cover=0"},
		{HTTPS3Options{}, sid, "v=1, tcp=1, takeover=1, cover=0"},
	} {
		f := tcpStartRelay(t, RelayConfig{Key: key}, test.opts)
		stream := f.dialTCP(t).open(t, key, test.features)
		if got := stream.response.Header.Get(RelayHeader); got != test.want {
			t.Fatalf("%+v: Cuven-Relay %q, want %q", test.opts, got, test.want)
		}
		// HTTP/3 answers the same; it announces the TCP carrier too.
		client := newH3Client(t, f.h3().mustDial(t))
		_, response := tcpConnectUDP(t, client, key, test.features)
		if got := response.Header.Get(RelayHeader); got != test.want {
			t.Fatalf("%+v: HTTP/3 Cuven-Relay %q, want %q", test.opts, got, test.want)
		}
	}
	// Without the TCP carrier, HTTP/3 announces tcp=0.
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{MaxCoverLevel: 2})
	_, response := tcpConnectUDP(t, newH3Client(t, f.mustDial(t)), key, sid)
	if got := response.Header.Get(RelayHeader); got != "v=1, tcp=0, takeover=1, cover=2" {
		t.Fatalf("HTTP/3 only: Cuven-Relay %q", got)
	}
}

// tcpConnectUDP opens an authorized CONNECT-UDP stream with a ClientHeader.
func tcpConnectUDP(t *testing.T, client *h3Client, key []byte, features string) (*http3.RequestStream, *http.Response) {
	t.Helper()
	authorization, err := HTTPS3Authorization(key, client.conn.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := client.http.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}, "Authorization": {authorization}}
	if features != "" {
		header.Set(ClientHeader, features)
	}
	if err := stream.SendRequestHeader(&http.Request{
		Method: http.MethodConnect, Proto: ConnectUDPProtocol, Header: header,
		URL: &url.URL{Scheme: "https", Host: "relay.test:443", Path: ConnectUDPPathForKey(key)},
	}); err != nil {
		t.Fatal(err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("authorized CONNECT-UDP got HTTP %d", response.StatusCode)
	}
	return stream, response
}

// probeAnswer is what a prober sees of one response.
type probeAnswer struct {
	status int
	header http.Header // Without Date.
	body   string
}

// probeRelay sends one request through rt and returns the answer.
func probeRelay(t *testing.T, rt http.RoundTripper, rawURL string, header http.Header) probeAnswer {
	t.Helper()
	target, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	request := &http.Request{
		Method: http.MethodPost, URL: target, Host: target.Host, Header: header.Clone(),
		Body: io.NopCloser(strings.NewReader("x")), ContentLength: 1,
	}
	response, err := rt.RoundTrip(request.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	response.Header.Del("Date")
	return probeAnswer{status: response.StatusCode, header: response.Header, body: string(body)}
}

// TestTCPCarrierDecoyHygiene covers the requests that are not admitted (C T5)
// and active probing: a carrier-shaped request gets exactly what the decoy
// gives the same request without Capsule-Protocol (status, headers and body),
// over HTTP/2, HTTP/1.1 and HTTP/3, for every kind of decoy, so one request
// cannot tell the relay from its origin. The origin never sees a carrier
// header.
func TestTCPCarrierDecoyHygiene(t *testing.T) {
	var mu sync.Mutex
	var seen []http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<html>origin 404 page</html>")
			return
		}
		io.WriteString(w, "<html>origin home</html>")
	}))
	defer origin.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("static home"), 0o644); err != nil {
		t.Fatal(err)
	}
	key, other := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{8}, KeySize)
	features := ClientFeatures{SessionID: [SessionIDSize]byte{1}}.Header()
	for name, opts := range map[string]HTTPS3Options{
		"decoy URL":       {DecoyURL: origin.URL},
		"decoy directory": {DecoyDir: dir},
		"no decoy":        {},
	} {
		f := tcpStartRelay(t, RelayConfig{Key: key}, opts)
		h2 := f.dialTCP(t)
		h1 := &http.Transport{TLSClientConfig: f.cert.client("http/1.1")}
		defer h1.CloseIdleConnections()
		h3 := newH3Client(t, f.h3().mustDial(t))
		good := h2.carrierHeader(t, key, features)
		wrongKey := h2.carrierHeader(t, other, features)
		for test, probe := range map[string]struct {
			path   string
			header http.Header
		}{
			"wrong key":          {StreamPathForKey(key), wrongKey},
			"other key's path":   {StreamPathForKey(other), wrongKey},
			"wrong path":         {"/x", good},
			"home":               {"/", good},
			"query":              {StreamPathForKey(key) + "?a=1", good},
			"no authorization":   {StreamPathForKey(key), http.Header{http3.CapsuleProtocolHeader: {"?1"}, ClientHeader: {features}}},
			"bad capsule header": {StreamPathForKey(key), http.Header{http3.CapsuleProtocolHeader: {"?0"}, "Authorization": good["Authorization"]}},
			"any capsule value":  {"/", http.Header{http3.CapsuleProtocolHeader: {"x"}, "Cuven-Other": {"x"}}},
		} {
			plain := probe.header.Clone()
			plain.Del(http3.CapsuleProtocolHeader)
			var answers []probeAnswer
			for transport, send := range map[string]struct {
				rt   http.RoundTripper
				base string
			}{
				"HTTP/2":   {h2.http, "https://relay.test"},
				"HTTP/1.1": {h1, "https://" + f.tcp},
				"HTTP/3":   {h3.http, "https://relay.test"},
			} {
				carrierShaped := probeRelay(t, send.rt, send.base+probe.path, probe.header)
				decoy := probeRelay(t, send.rt, send.base+probe.path, plain)
				if !reflect.DeepEqual(carrierShaped, decoy) {
					t.Fatalf("%s, %s over %s: carrier-shaped request got %+v, the same without Capsule-Protocol %+v",
						name, test, transport, carrierShaped, decoy)
				}
				if carrierShaped.header.Get(RelayHeader) != "" {
					t.Fatalf("%s, %s over %s: Cuven-Relay sent without authorization", name, test, transport)
				}
				answers = append(answers, carrierShaped)
			}
			// HTTP/3 and TCP answer alike, apart from Alt-Svc on TCP.
			for _, answer := range answers[1:] {
				if answer.status != answers[0].status || answer.body != answers[0].body {
					t.Fatalf("%s, %s: answers differ between transports: %+v", name, test, answers)
				}
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("the origin received no request")
	}
	for _, header := range seen {
		for name := range header {
			if strings.HasPrefix(strings.ToLower(name), "cuven-") || name == "Authorization" || name == http3.CapsuleProtocolHeader {
				t.Fatalf("the origin received the header %s", name)
			}
		}
	}
}

func TestTCPCarrierOneStreamPerConnection(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	client := f.dialTCP(t)
	stream := client.open(t, key, "")
	response, _ := client.post(t, StreamPathForKey(key), client.carrierHeader(t, key, ""))
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("second carrier stream got HTTP %d", response.StatusCode)
	}
	stream.exchangeProbe(t)
}

func TestTCPCarrierBusy(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key, MaxPeers: 1}, HTTPS3Options{})
	first := f.dialTCP(t).open(t, key, "")
	client := f.dialTCP(t)
	if response, _ := client.post(t, StreamPathForKey(key), client.carrierHeader(t, key, "")); response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("carrier beyond MaxPeers got HTTP %d", response.StatusCode)
	}
	first.exchangeProbe(t)
}

// An authorized stream clears the decoy's read and write timeouts.
func TestTCPCarrierOutlivesDecoyTimeouts(t *testing.T) {
	for _, timeout := range []*time.Duration{&decoyReadTimeout, &decoyWriteTimeout, &decoyIdleTimeout} {
		old := *timeout
		*timeout = 300 * time.Millisecond
		t.Cleanup(func() { *timeout = old })
	}
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	stream := f.dialTCP(t).open(t, key, "")
	stream.exchangeProbe(t)
	stream.send(t, Data, wireGuardData(0x44)) // Starts the session's idle timeout.
	read(t, f.upstream)
	time.Sleep(time.Second)
	stream.exchangeProbe(t)
}

// Every end of a session closes its TCP connection.
func TestTCPCarrierSessionEndClosesConnection(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	client := f.dialTCP(t)
	stream := client.open(t, key, "")
	stream.exchangeProbe(t)
	stream.body.Close() // END_STREAM from the client.
	if !stream.ended(3 * time.Second) {
		t.Fatal("relay did not end the stream")
	}
	client.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("TCP connection still open after the session ended")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("TCP connection still open after the session ended")
	}
	if waitSlots(f.relay.hub, 0) != 0 {
		t.Fatal("session slot not released")
	}
}

// waitSlots waits up to two seconds for the hub's used slots to reach want and
// returns the last count.
func waitSlots(hub *relayHub, want int) int {
	deadline := time.Now().Add(2 * time.Second)
	for len(hub.slots) != want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return len(hub.slots)
}

// Unauthenticated connections cannot keep the TCP carrier out (regression):
// from four networks they fill all 512 connections of the TCP port, but a
// newcomer takes the slot of the oldest connection that never carried an
// authorized stream, and an authorized carrier is never displaced.
func TestTCPCarrierOutlastsConnectionFlood(t *testing.T) {
	setPreAuthEvictAfter(t, 50*time.Millisecond)
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key, MaxPeers: 64}, HTTPS3Options{})
	flood := func(network, hosts int) int {
		t.Helper()
		var held sync.WaitGroup
		var mu sync.Mutex
		count := 0
		for host := 1; host <= hosts; host++ {
			for range decoyMaxConnectionsIP {
				held.Go(func() {
					dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, byte(network), byte(host))}}
					conn, err := tls.DialWithDialer(dialer, "tcp4", f.tcp, f.cert.client("h2"))
					if err != nil {
						return
					}
					t.Cleanup(func() { conn.Close() })
					if _, err := (&http2.Transport{}).NewClientConn(conn); err != nil {
						return
					}
					mu.Lock()
					count++
					mu.Unlock()
				})
			}
		}
		held.Wait()
		return count
	}
	// Each network holds decoyMaxConnectionsPrefix: two addresses of decoyMaxConnectionsIP.
	admitted := 0
	for network := 1; network <= decoyMaxConnections/decoyMaxConnectionsPrefix; network++ {
		admitted += flood(network, decoyMaxConnectionsPrefix/decoyMaxConnectionsIP)
	}
	if admitted != decoyMaxConnections {
		t.Fatalf("the flood holds %d connections, want all %d", admitted, decoyMaxConnections)
	}
	time.Sleep(2 * preAuthEvictAfter)
	stream := f.dialTCP(t).open(t, key, "")
	stream.exchangeProbe(t)
	// More newcomers take the flood's slots, never the carrier's.
	time.Sleep(2 * preAuthEvictAfter)
	if got := flood(5, 2); got != 2*decoyMaxConnectionsIP {
		t.Fatalf("%d of %d newcomers admitted", got, 2*decoyMaxConnectionsIP)
	}
	stream.exchangeProbe(t)
	f.relay.tcpAdmission.mu.Lock()
	count := f.relay.tcpAdmission.count
	f.relay.tcpAdmission.mu.Unlock()
	if count > decoyMaxConnections {
		t.Fatalf("%d connections admitted", count)
	}
}

// One TCP connection runs at most 16 decoy requests at a time, as on QUIC
// (regression: Go's default of 250 let one unauthenticated connection hold
// every connection of the proxy to the origin). The proxy forwards a request
// once its body is complete (holdBodies), so the prober's requests carry
// whole bodies to an origin that never answers.
func TestTCPDecoyConcurrentStreams(t *testing.T) {
	var inflight, peak atomic.Int32
	stalled := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inflight.Add(1)
		defer inflight.Add(-1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/upload" {
			<-stalled // The origin never answers an upload.
		}
	}))
	defer origin.Close()
	defer close(stalled)
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{DecoyURL: origin.URL})
	client := f.dialTCP(t)
	// A first request, so the client knows the relay's SETTINGS.
	first := &http.Request{
		Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: "/"},
		Host: "relay.test", Header: http.Header{},
	}
	response, err := client.http.RoundTrip(first.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("decoy request got HTTP %d", response.StatusCode)
	}
	var writers []*io.PipeWriter
	defer func() {
		for _, w := range writers {
			w.Close()
		}
	}()
	for range 40 {
		body, w := io.Pipe()
		writers = append(writers, w)
		request := &http.Request{
			Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: "/upload"},
			Host: "relay.test", Header: http.Header{}, Body: body, ContentLength: -1,
		}
		go func() {
			if response, err := client.http.RoundTrip(request.WithContext(t.Context())); err == nil {
				response.Body.Close()
			}
		}()
		go func() {
			w.Write([]byte("x"))
			w.Close()
		}()
	}
	deadline := time.Now().Add(3 * time.Second)
	for inflight.Load() < decoyMaxStreams && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if got := peak.Load(); got != decoyMaxStreams {
		t.Fatalf("%d origin requests in flight from one connection, want at most %d", got, decoyMaxStreams)
	}
}
