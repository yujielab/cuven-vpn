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
	"strings"
	"sync"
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
	f := &tcpRelayFixture{cert: newTestCertificate(t), upstream: localSocket(t)}
	udp := localSocket(t)
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.udp, f.tcp = udp.LocalAddr().(*net.UDPAddr), tcp.Addr().String()
	cfg.Upstream = socketAddr(f.upstream)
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

// TestTCPCarrierDecoyHygiene covers the requests that are not admitted: a
// carrier-shaped one gets a local 404 at once, everything else the decoy,
// and the origin never sees a carrier header (C T5).
func TestTCPCarrierDecoyHygiene(t *testing.T) {
	var mu sync.Mutex
	var seen []http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		io.WriteString(w, "origin")
	}))
	defer origin.Close()
	key, other := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{8}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{DecoyURL: origin.URL})
	client := f.dialTCP(t)
	features := ClientFeatures{SessionID: [SessionIDSize]byte{1}}.Header()
	good := client.carrierHeader(t, key, features)
	wrongKey := client.carrierHeader(t, other, features)
	for name, test := range map[string]struct {
		path   string
		header http.Header
	}{
		"wrong key":          {StreamPathForKey(key), wrongKey},
		"other key's path":   {StreamPathForKey(other), wrongKey},
		"wrong path":         {"/x", good},
		"query":              {StreamPathForKey(key) + "?a=1", good},
		"no authorization":   {StreamPathForKey(key), http.Header{http3.CapsuleProtocolHeader: {"?1"}, ClientHeader: {features}}},
		"bad capsule header": {StreamPathForKey(key), http.Header{http3.CapsuleProtocolHeader: {"?0"}, "Authorization": good["Authorization"]}},
	} {
		start := time.Now()
		path, query, _ := strings.Cut(test.path, "?")
		request := &http.Request{
			Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: path, RawQuery: query},
			Host: "relay.test", Header: test.header, Body: http.NoBody,
		}
		response, err := client.http.RoundTrip(request.WithContext(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound || len(body) != 0 || time.Since(start) > time.Second {
			t.Fatalf("%s: HTTP %d %q after %v, want an immediate empty 404", name, response.StatusCode, body, time.Since(start))
		}
		if response.Header.Get(RelayHeader) != "" {
			t.Fatalf("%s: Cuven-Relay sent without authorization", name)
		}
	}
	mu.Lock()
	if len(seen) != 0 {
		t.Fatalf("the origin received %d carrier-shaped requests", len(seen))
	}
	mu.Unlock()
	// Requests that are not carrier-shaped reach the decoy, without carrier
	// headers.
	for name, request := range map[string]*http.Request{
		"GET":                  {Method: http.MethodGet, Header: good.Clone()},
		"POST without capsule": {Method: http.MethodPost, Header: http.Header{"Authorization": good["Authorization"], ClientHeader: {features}, "Cuven-Other": {"x"}}},
	} {
		request.URL = &url.URL{Scheme: "https", Host: "relay.test", Path: StreamPathForKey(key)}
		request.Host, request.Body = "relay.test", http.NoBody
		response, err := client.http.RoundTrip(request.WithContext(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || string(body) != "origin" {
			t.Fatalf("%s: HTTP %d %q, want the decoy", name, response.StatusCode, body)
		}
	}
	// HTTP/1.1 is never a carrier: carrier-shaped gets the local 404.
	h1 := &http.Client{Transport: &http.Transport{TLSClientConfig: f.cert.client("http/1.1")}, Timeout: 3 * time.Second}
	defer h1.CloseIdleConnections()
	request, _ := http.NewRequest(http.MethodPost, "https://"+f.tcp+StreamPathForKey(key), strings.NewReader("x"))
	request.Header = good.Clone()
	response, err := h1.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.ProtoMajor != 1 || response.StatusCode != http.StatusNotFound {
		t.Fatalf("HTTP/1.1 carrier request: HTTP/%d %d", response.ProtoMajor, response.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("the origin received %d requests, want 2", len(seen))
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
