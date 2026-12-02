package cuventransport

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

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
	f := tcpStartRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)},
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

// TestServerPersonaOff keeps the earlier stack values when the persona is off.
func TestServerPersonaOff(t *testing.T) {
	f := tcpStartRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)},
		HTTPS3Options{DecoyDir: "testdata/persona/site", NoServerPersona: true})
	probeAuthority, probeUDP = f.tcp, f.udp.String()
	if r := probeH2(f.tcp, "/cuven-probe-missing", "GET"); !slices.Contains(r["headers"].([]string), `alt-svc: h3=":PORT"; ma=86400`) {
		t.Errorf("headers with the persona off: %v", r["headers"])
	}
	if r := probeQUICTransport(f.udp.String()); r["tp"].(map[string]any)["max_idle_timeout"] != "1m0s" {
		t.Errorf("QUIC parameters with the persona off: %v", r["tp"])
	}
}

// TestTLS12OnlyReachesTheDecoy: with the persona the TCP port speaks TLS 1.2, but a carrier request over TLS 1.2 gets
// the decoy. (Its authorization cannot even be computed: every exporter-bound authorization requires TLS 1.3, so
// serveTCP's own TLS 1.3 gate is a second fence.)
func TestTLS12OnlyReachesTheDecoy(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{SpeedTest: true})
	config := f.cert.client("h2")
	config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	conn, err := tls.Dial("tcp4", f.tcp, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if conn.ConnectionState().Version != tls.VersionTLS12 {
		t.Fatal("not TLS 1.2")
	}
	h2, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	client := &tcpClient{conn: conn, http: h2}
	if _, err := HTTPS2Authorization(key, TLSSessionFromState(conn.ConnectionState())); err == nil {
		t.Fatal("an HTTP/2 carrier authorization was computed over TLS 1.2")
	}
	header := http.Header{"Authorization": {"x"}, "Capsule-Protocol": {ConnectUDPCapsuleValue}}
	response, _ := client.post(t, StreamPathForKey(key), header)
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("a carrier-shaped request over TLS 1.2 got HTTP %d, want the decoy's 404", response.StatusCode)
	}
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
