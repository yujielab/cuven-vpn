package cuventransport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

// personaResidual says why a field of the reference may differ from the relay, or "" when it must be equal.
// TestServerPersona fails on any other difference, and on a residual that has disappeared (so the list stays honest).
// persona.go explains each.
func personaResidual(key string) string {
	switch {
	case strings.HasSuffix(key, "/chain_length"):
		return "certificate chain length (P4c)"
	case key == "/h1/HTTP/1.0/body_length", key == "/h1/HTTP/1.0/headers":
		return "the reference's site addressing: a Host-less request matches no site there"
	case key == "/quic/datagrams", key == "/quic/tp/max_datagram_frame_size":
		return "QUIC datagrams (old clients)"
	case key == "/quic/tp/initial_max_data", strings.HasPrefix(key, "/quic/tp/initial_max_stream_data_"),
		key == "/quic/tp/initial_max_streams_bidi", key == "/quic/tp/initial_max_streams_uni":
		return "QUIC windows and stream limits (unauthenticated bound)"
	case key == "/quic/h3_settings":
		return "HTTP/3 header limit (unauthenticated bound) and H3_DATAGRAM (old clients)"
	case strings.HasSuffix(key, "/frames") && strings.HasPrefix(key, "/h2/"):
		return "HTTP/2 windows, stream limit and NO_RFC7540_PRIORITIES"
	}
	return ""
}

// personaNormalize removes exactly the stated residuals from a value, so the rest of it is still compared: the
// reference's Server header; in HTTP/2 SETTINGS the values of MAX_CONCURRENT_STREAMS and INITIAL_WINDOW_SIZE and the
// NO_RFC7540_PRIORITIES setting, and the connection WINDOW_UPDATE's increment; HTTP/3's MAX_FIELD_SECTION_SIZE value
// and H3_DATAGRAM.
func personaNormalize(key, value string) string { return personaNormalizeFor(key, value, false) }

// personaNormalizeFor is personaNormalize; with h2lite's relay server only HTTP/2's stream limit stays a residual.
func personaNormalizeFor(key, value string, h2lite bool) string {
	value = strings.ReplaceAll(value, `,"server: Caddy"`, "")
	value = strings.ReplaceAll(value, `"server: Caddy",`, "")
	var list []string
	if json.Unmarshal([]byte(value), &list) != nil {
		return value
	}
	for i, item := range list {
		switch {
		case strings.HasPrefix(item, "SETTINGS "):
			var kept []string
			for _, setting := range strings.Split(strings.TrimPrefix(item, "SETTINGS "), ",") {
				name, _, _ := strings.Cut(setting, "=")
				switch {
				case name == "NO_RFC7540_PRIORITIES" && !h2lite:
					continue
				case name == "MAX_CONCURRENT_STREAMS", name == "INITIAL_WINDOW_SIZE" && !h2lite:
					setting = name + "=*"
				}
				kept = append(kept, setting)
			}
			list[i] = "SETTINGS " + strings.Join(kept, ",")
		case strings.HasPrefix(item, "WINDOW_UPDATE stream=0 ") && !h2lite:
			list[i] = "WINDOW_UPDATE stream=0 increment=*"
		case key == "/quic/h3_settings" && strings.HasPrefix(item, "0x6="):
			list[i] = "0x6=*"
		}
	}
	if key == "/quic/h3_settings" {
		list = slices.DeleteFunc(list, func(item string) bool { return item == "0x33=1" })
	}
	data, _ := json.Marshal(list)
	return string(data)
}

func loadPersona(t *testing.T, data []byte) map[string]string {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	flatten("", v, out)
	return out
}

// TestServerPersona is D14-P4b's oracle: every deterministic field a prober sees of the relay (TLS hello matrix,
// tickets, HTTP/2 and HTTP/1.1 responses, QUIC transport parameters, HTTP/3 SETTINGS and responses) equals the
// reference server's, except the stated residuals.
func TestServerPersona(t *testing.T) { testServerPersona(t, false) }

// TestServerPersonaH2lite: with h2lite's relay server the HTTP/2 opening matches the reference too, all but the
// stream limit (D14-P5b relay, P4b).
func TestServerPersonaH2lite(t *testing.T) { testServerPersona(t, true) }

func testServerPersona(t *testing.T, h2lite bool) {
	reference, err := os.ReadFile("testdata/persona/reference.json")
	if err != nil {
		t.Fatal(err)
	}
	f := tcpStartRelayProduction(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)},
		HTTPS3Options{DecoyDir: "testdata/persona/site", H2liteRelay: h2lite})
	probed, err := json.Marshal(probeAll(f.tcp, f.udp.String()))
	if err != nil {
		t.Fatal(err)
	}
	want, got := loadPersona(t, reference), loadPersona(t, probed)
	keys := slices.Sorted(func(yield func(string) bool) {
		for k := range want {
			yield(k)
		}
		for k := range got {
			if _, ok := want[k]; !ok {
				yield(k)
			}
		}
	})
	residuals := 0
	for _, key := range keys {
		a, b := personaNormalizeFor(key, want[key], h2lite), personaNormalizeFor(key, got[key], h2lite)
		why := personaResidual(key)
		switch {
		case a != b && why == "":
			t.Errorf("%s:\n  reference %s\n  relay     %s", key, want[key], got[key])
		case a != b:
			residuals++
		case why != "" && want[key] == got[key]:
			t.Errorf("%s is listed as a residual (%s) but now matches; remove it from the list", key, why)
		}
	}
	t.Logf("%d fields compared, %d stated residuals", len(keys), residuals)
	// The unauthenticated bound (P4b): what a prober may make the relay hold stays today's.
	for key, value := range map[string]string{
		"/quic/tp/initial_max_data": "131072", "/quic/tp/initial_max_stream_data_br": "65536",
		"/quic/tp/initial_max_stream_data_u": "65536", "/quic/tp/initial_max_streams_bidi": "16",
		"/quic/tp/initial_max_streams_uni": "8", "/quic/h3_settings": `["0x6=8192","0x33=1","0x8=1"]`,
	} {
		if got[key] != value {
			t.Errorf("%s = %s, want today's %s", key, got[key], value)
		}
	}
}

// TestServerPersonaOff: with the persona off, everything a prober sees equals the relay before the persona
// (testdata/persona/off*.json, captured at aa6d65a with the same production TLS configuration), with and without a
// decoy directory; in particular TLS 1.2 is refused. One deliberate change since: without a decoy directory every
// 404 is the stock server's (http.NotFound, DESIGN19 PROBE-2), so off-nodir.json was recaptured, and it differs
// from the aa6d65a capture only in those 404 answers' bodies, headers and frames.
func TestServerPersonaOff(t *testing.T) {
	if os.Getenv("CUVEN_H2LITE_RELAY") == "1" {
		t.Skip("h2lite's relay server always has the persona's HTTP/2 opening")
	}
	for dir, snapshot := range map[string]string{
		"testdata/persona/site": "testdata/persona/off.json", "": "testdata/persona/off-nodir.json",
	} {
		want, err := os.ReadFile(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		f := tcpStartRelayProduction(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)},
			HTTPS3Options{DecoyDir: dir, NoServerPersona: true})
		got, err := json.MarshalIndent(probeAll(f.tcp, f.udp.String()), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			a, b := loadPersona(t, want), loadPersona(t, got)
			for _, key := range slices.Sorted(maps.Keys(a)) {
				if a[key] != b[key] {
					t.Errorf("%s: before the persona %s, now %s", key, a[key], b[key])
				}
			}
			for key := range b {
				if _, ok := a[key]; !ok {
					t.Errorf("%s: new field %s", key, b[key])
				}
			}
			t.Errorf("decoy dir %q: probe output differs from %s", dir, snapshot)
		}
		config := f.cert.client("h2")
		config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		if conn, err := tls.Dial("tcp4", f.tcp, config); err == nil {
			conn.Close()
			t.Errorf("decoy dir %q: the persona-off relay accepted TLS 1.2", dir)
		}
	}
}

// TestTLS12OnlyReachesTheDecoy: with the persona the TCP port speaks TLS 1.2, but nothing past the decoy answers it.
// The bearer sent is the real exporter-derived one of the TLS 1.2 session (what a relay that skipped its version
// checks would accept), over HTTP/2 and HTTP/1.1; the carrier, the speed test and the routes all answer with the
// decoy, and the routes are never offered the request. On the same relay a TLS 1.3 connection gets all three.
func TestTLS12OnlyReachesTheDecoy(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	routes := &testRoutes{}
	f := tcpStartRelayProduction(t, RelayConfig{Key: key}, HTTPS3Options{SpeedTest: true, Routes: routes})
	type request struct {
		name, method, path string
		header             http.Header
	}
	requests := func(bearer string) []request {
		return []request{
			{"carrier", http.MethodPost, StreamPathForKey(key),
				http.Header{"Authorization": {bearer}, "Capsule-Protocol": {ConnectUDPCapsuleValue}}},
			{"speed ping", http.MethodGet, SpeedPathForKey(key) + SpeedPingRoute, http.Header{"Authorization": {bearer}}},
			{"route", http.MethodGet, "/route", http.Header{"Authorization": {bearer}}},
		}
	}
	for _, alpn := range []string{"h2", "http/1.1"} {
		config := f.cert.client(alpn)
		config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		for _, r := range requests("") {
			conn, err := tls.Dial("tcp4", f.tcp, config)
			if err != nil {
				t.Fatal(err)
			}
			state := conn.ConnectionState()
			if state.Version != tls.VersionTLS12 || state.NegotiatedProtocol != alpn {
				t.Fatalf("negotiated %x %q", state.Version, state.NegotiatedProtocol)
			}
			// The bearer a TLS 1.3 h2 session with this exporter would have.
			bearer, err := HTTPS2Authorization(key, TLSSession{Version: tls.VersionTLS13, NegotiatedProtocol: h2Protocol,
				HandshakeComplete: true, ExportKeyingMaterial: state.ExportKeyingMaterial})
			if err != nil {
				t.Fatal(err)
			}
			r.header.Set("Authorization", bearer)
			offered := routes.offered.Load()
			status := tls12Request(t, conn, alpn, r.method, r.path, r.header)
			conn.Close()
			if status != http.StatusNotFound || routes.offered.Load() != offered {
				t.Errorf("%s over TLS 1.2 %s: HTTP %d (routes offered %d times), want the decoy's 404", r.name, alpn,
					status, routes.offered.Load()-offered)
			}
		}
	}
	// Positive control: TLS 1.3 on the same relay.
	client := f.dialTCP(t)
	client.open(t, key, "").exchangeProbe(t)
	speed := tcpSpeedClient(t, f)
	if response, _ := speed.speed(t, key, http.MethodGet, SpeedPingRoute, nil); response.StatusCode != http.StatusNoContent {
		t.Errorf("speed ping over TLS 1.3: HTTP %d", response.StatusCode)
	}
	routeRequest := &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: "/route"},
		Host: "relay.test", Header: http.Header{}, Body: http.NoBody}
	response, err := client.http.RoundTrip(routeRequest.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusTeapot {
		t.Errorf("route over TLS 1.3: HTTP %d", response.StatusCode)
	}
}

// tls12Request sends one request on conn with HTTP/2 or HTTP/1.1 and returns the status.
func tls12Request(t *testing.T, conn *tls.Conn, alpn, method, path string, header http.Header) int {
	t.Helper()
	request := &http.Request{
		Method: method, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: path},
		Host: "relay.test", Header: header, Body: http.NoBody, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
	}
	if header == nil {
		request.Header = http.Header{}
	}
	var response *http.Response
	var err error
	if alpn == "h2" {
		var h2 *http2.ClientConn
		if h2, err = (&http2.Transport{}).NewClientConn(conn); err != nil {
			t.Fatal(err)
		}
		response, err = h2.RoundTrip(request.WithContext(t.Context()))
	} else {
		if err = request.Write(conn); err == nil {
			response, err = http.ReadResponse(bufio.NewReader(conn), request)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	return response.StatusCode
}

// TestPersonaStatic checks the static decoy's rules that the loopback reference capture cannot reach.
func TestPersonaStatic(t *testing.T) {
	now := time.Unix(1_700_000_000, 5)
	files := fstest.MapFS{
		"index.html":  {Data: []byte("home"), ModTime: now},
		"old.html":    {Data: []byte("old"), ModTime: time.Unix(1, 0)},
		"blob.zzz":    {Data: []byte("<html>"), ModTime: now},
		"empty/a.txt": {Data: []byte("a"), ModTime: now},
	}
	handler := personaStatic(decoyFS{files})
	get := func(method, target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, target, nil))
		return w
	}
	if w := get("GET", "/"); w.Code != 200 || w.Header().Get("Etag") != `"`+strconv.FormatInt(now.UnixNano(), 36)+`-4"` {
		t.Errorf("index: %d %v", w.Code, w.Header())
	}
	if w := get("GET", "/old.html"); w.Code != 200 || w.Header().Get("Etag") != "" || w.Header().Get("Last-Modified") != "" {
		t.Errorf("a useless modification time still gave validators: %v", w.Header())
	}
	if w := get("GET", "/blob.zzz"); w.Header().Get("Content-Type") != "" {
		t.Errorf("unknown extension sniffed as %q", w.Header().Get("Content-Type"))
	}
	for target, code := range map[string]int{
		"/../../etc/passwd": 404, "/empty/": 404, "/empty": 404, "/.hidden": 404, "/missing": 404,
		"/index.html/": 308, "//index.html/": 308,
	} {
		if w := get("GET", target); w.Code != code {
			t.Errorf("%s: %d, want %d", target, w.Code, code)
		}
	}
	if w := get("GET", "//index.html/"); w.Header().Get("Location") != "/index.html" {
		t.Errorf("redirect of //index.html/ to %q", w.Header().Get("Location"))
	}
	if w := get("POST", "/"); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" || w.Header().Get("Vary") != "Accept-Encoding" {
		t.Errorf("POST: %d %v", w.Code, w.Header())
	}
}

// TestRelayPaddingHeader: with FirstFlightPadding the carrier's 200 response carries Cuven-Relay-P of varying
// length; without it, none.
func TestRelayPaddingHeader(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	for _, on := range []bool{false, true} {
		f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{FirstFlightPadding: on})
		lengths := map[int]bool{}
		for range 6 {
			client := f.dialTCP(t)
			response, _ := client.post(t, StreamPathForKey(key), client.carrierHeader(t, key, ""))
			if response.StatusCode != http.StatusOK {
				t.Fatalf("HTTP %d", response.StatusCode)
			}
			value, present := response.Header[RelayPaddingHeader]
			if present != on {
				t.Fatalf("padding %v: header present %v", on, present)
			}
			if present {
				lengths[len(value[0])] = true
			}
		}
		if on && len(lengths) < 2 {
			t.Fatalf("padding lengths %v do not vary", lengths)
		}
	}
}

// countingFS counts the files open at once.
type countingFS struct {
	fs.FS
	open *atomic.Int64
}

type countedFile struct {
	fs.File
	open   *atomic.Int64
	closed bool
}

func (c countingFS) Open(name string) (fs.File, error) {
	file, err := c.FS.Open(name)
	if err != nil {
		return nil, err
	}
	c.open.Add(1)
	return &countedFile{File: file, open: c.open}, nil
}

func (f *countedFile) Close() error {
	if !f.closed {
		f.closed = true
		f.open.Add(-1)
	}
	return f.File.Close()
}

func (f *countedFile) Seek(offset int64, whence int) (int64, error) {
	return f.File.(io.Seeker).Seek(offset, whence)
}

// TestPersonaStaticClosesFiles: every answer, including a directory whose index.html is itself a directory, closes
// every file it opened (a prober could otherwise exhaust the relay's descriptors).
func TestPersonaStaticClosesFiles(t *testing.T) {
	var open atomic.Int64
	files := fstest.MapFS{
		"index.html":              {Data: []byte("home")},
		"x/index.html/index.html": {Data: []byte("deep")},
		"y/a.txt":                 {Data: []byte("a")},
	}
	handler := personaStatic(decoyFS{countingFS{FS: files, open: &open}})
	for _, target := range []string{"/", "/x/", "/x", "/x/index.html/", "/y/", "/index.html", "/index.html/", "/missing"} {
		for _, method := range []string{"GET", "POST"} {
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, target, nil))
			if n := open.Load(); n != 0 {
				t.Fatalf("%s %s left %d files open", method, target, n)
			}
		}
	}
}

// TestRelayPaddingHeaderHTTP3: P5c on the HTTP/3 carrier's response, as on the TCP carrier's: Cuven-Relay-P of
// varying length with FirstFlightPadding, none without (the default).
func TestRelayPaddingHeaderHTTP3(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	for _, on := range []bool{false, true} {
		f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{FirstFlightPadding: on})
		lengths := map[int]bool{}
		for range 6 {
			client := newH3Client(t, f.mustDial(t))
			authorization, err := HTTPS3Authorization(key, client.conn.ConnectionState().TLS)
			if err != nil {
				t.Fatal(err)
			}
			stream, err := client.http.OpenRequestStream(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := stream.SendRequestHeader(&http.Request{
				Method: http.MethodConnect, Proto: ConnectUDPProtocol,
				Header: http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}, "Authorization": {authorization}},
				URL:    &url.URL{Scheme: "https", Host: "relay.test:443", Path: ConnectUDPPathForKey(key)},
			}); err != nil {
				t.Fatal(err)
			}
			response, err := stream.ReadResponse()
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("HTTP %v, %v", response, err)
			}
			value, present := response.Header[RelayPaddingHeader]
			if present != on {
				t.Fatalf("padding %v: header present %v", on, present)
			}
			if present {
				lengths[len(value[0])] = true
			}
			stream.CancelRead(0)
			client.conn.CloseWithError(0, "")
		}
		if on && len(lengths) < 2 {
			t.Fatalf("padding lengths %v do not vary", lengths)
		}
	}
}

// TestPersonaOldClientsHoldTheTunnel is the compatibility gate of the persona's 30 s QUIC idle timeout: clients
// released before it announce their own idle and keepalive (the cuven tag's HTTPS/3 carrier: 60 s and 25 s; v0.2.0
// and later: 30 s and 10 s), and with each the tunnel survives 45 s without traffic after its first WireGuard frame. CUVEN_COMPAT=1 only (45 s).
func TestPersonaOldClientsHoldTheTunnel(t *testing.T) {
	if os.Getenv("CUVEN_COMPAT") != "1" {
		t.Skip("CUVEN_COMPAT=1 runs the 45 s compatibility gate")
	}
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{})
	for name, config := range map[string]*quic.Config{
		"cuven tag": {EnableDatagrams: true, MaxIdleTimeout: 60 * time.Second, KeepAlivePeriod: 25 * time.Second},
		"v0.2.0":    {EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			transport := &quic.Transport{Conn: socket}
			t.Cleanup(func() { transport.Close(); socket.Close() })
			conn, err := transport.Dial(t.Context(), f.addr, f.cert.client(http3.NextProtoH3), config)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			client := newH3Client(t, conn)
			stream, codec := authorize(t, client, key)
			exchangeProbe(t, stream, codec)
			// The first WireGuard frame, which every client sends at once (the session waits 5 s for it). After it
			// the WireGuard session's idle limit (60 s by default) is longer than the 45 s here: only QUIC's
			// keepalives hold the connection.
			data, err := codec.Seal(ClientToServer, Data, wireGuardData(1))
			if err != nil {
				t.Fatal(err)
			}
			if err := SendConnectUDP(stream, data); err != nil {
				t.Fatal(err)
			}
			select {
			case <-conn.Context().Done():
				t.Fatalf("the tunnel closed while idle: %v", context.Cause(conn.Context()))
			case <-time.After(45 * time.Second):
			}
			exchangeProbe(t, stream, codec)
		})
	}
}

// TestServerPersonaNoSite (E1): with the persona and no decoy site (the default install), a missing path gets the
// reference file server's answer byte for byte, and so does "/" (an empty site has no index).
func TestServerPersonaNoSite(t *testing.T) {
	reference, err := os.ReadFile("testdata/persona/reference.json")
	if err != nil {
		t.Fatal(err)
	}
	f := tcpStartRelayProduction(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{})
	probed, err := json.Marshal(probeAll(f.tcp, f.udp.String()))
	if err != nil {
		t.Fatal(err)
	}
	want, got := loadPersona(t, reference), loadPersona(t, probed)
	compared := 0
	for key, value := range want {
		if !strings.Contains(key, "GET /missing") {
			continue
		}
		compared++
		if a, b := personaNormalizeFor(key, value, false), personaNormalizeFor(key, got[key], false); a != b {
			t.Errorf("%s:\n  reference %s\n  relay     %s", key, value, got[key])
		}
		root := strings.Replace(key, "GET /missing", "GET /", 1)
		if got[root] != got[key] {
			t.Errorf("%s: %s, but the missing path's %s", root, got[root], got[key])
		}
	}
	if compared == 0 {
		t.Fatal("no missing-path field in the reference")
	}
}
