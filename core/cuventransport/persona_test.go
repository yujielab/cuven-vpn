package cuventransport

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/http2"
)

// personaResidual says why a field of the reference may differ from the relay, or "" when it must be equal.
// TestServerPersona fails on any other difference, and on a residual that has disappeared (so the list stays honest).
func personaResidual(key string) string {
	switch {
	case strings.HasSuffix(key, "/chain_length"):
		return "certificate chain length: P4c pads it (EXP, with Mirage S)"
	case strings.HasPrefix(key, "/h1/CONNECT/"), strings.HasPrefix(key, "/h1/HTTP/1.0/"):
		return "the reference's site addressing (host matcher), a configuration and not a stack field"
	case key == "/quic/datagrams", key == "/quic/tp/max_datagram_frame_size":
		return "QUIC datagrams: old clients need them; hidden only by Mirage strict"
	case strings.HasPrefix(key, "/quic/tp/initial_max_data"), strings.HasPrefix(key, "/quic/tp/initial_max_stream_data_"):
		return "QUIC receive windows: the reference's would raise unauthenticated fill (P4b bound); h2lite/Mirage"
	}
	return ""
}

// personaNormalize removes the deliberate residuals inside otherwise comparable values: the reference's Server
// header (no parity claim, so none is sent), HTTP/2's SETTINGS values and connection window (stdlib server limits;
// h2lite's announce-then-raise, P5b) and HTTP/3's H3_DATAGRAM setting.
func personaNormalize(key, value string) string {
	value = strings.ReplaceAll(value, `,"server: Caddy"`, "")
	value = strings.ReplaceAll(value, `"server: Caddy",`, "")
	if strings.HasSuffix(key, "/frames") {
		var frames []string
		if json.Unmarshal([]byte(value), &frames) == nil {
			for i, frame := range frames {
				if strings.HasPrefix(frame, "SETTINGS ") || strings.HasPrefix(frame, "WINDOW_UPDATE stream=0 ") {
					frames[i], _, _ = strings.Cut(frame, " ")
				}
			}
			data, _ := json.Marshal(frames)
			value = string(data)
		}
	}
	if key == "/quic/h3_settings" {
		value = strings.ReplaceAll(value, `,"0x33=1"`, "")
	}
	return value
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
func TestServerPersona(t *testing.T) {
	reference, err := os.ReadFile("testdata/persona/reference.json")
	if err != nil {
		t.Fatal(err)
	}
	f := tcpStartRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{DecoyDir: "testdata/persona/site"})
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
		a, b := personaNormalize(key, want[key]), personaNormalize(key, got[key])
		why := personaResidual(key)
		switch {
		case a != b && why == "":
			t.Errorf("%s:\n  reference %s\n  relay     %s", key, want[key], got[key])
		case a != b:
			residuals++
		case why != "" && !strings.HasPrefix(key, "/h1/"):
			t.Errorf("%s is listed as a residual (%s) but now matches; remove it from the list", key, why)
		}
	}
	t.Logf("%d fields compared, %d stated residuals", len(keys), residuals)
	// The unauthenticated fill bound (P4b): the windows a prober may fill stay today's.
	for key, value := range map[string]string{
		"/quic/tp/initial_max_data": "131072", "/quic/tp/initial_max_stream_data_br": "65536",
		"/quic/tp/initial_max_stream_data_u": "65536",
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
