package cuventransport

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/mirage"
	"golang.org/x/net/http2"
)

// mirageDial opens a TLS 1.3 h2 connection to addr with a Chrome ClientHello, carrying key's Mirage token when key is
// set (what X1's client hook does).
func mirageDial(t *testing.T, addr string, cert testCertificate, key []byte) *utls.UConn {
	t.Helper()
	raw, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn := utls.UClient(raw, &utls.Config{ServerName: "relay.test", RootCAs: cert.roots, NextProtos: []string{"h2"}, Renegotiation: utls.RenegotiateNever},
		utls.HelloCustom)
	// As chrometls does: Chrome's hello with renegotiation_info in its RenegotiateNever form, so the exporter works.
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		t.Fatal(err)
	}
	for i, extension := range spec.Extensions {
		if _, ok := extension.(*utls.RenegotiationInfoExtension); ok {
			spec.Extensions[i] = &utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateNever}
		}
	}
	if err := conn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := conn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	if key != nil {
		k, err := mirage.NewKey(key)
		if err != nil {
			t.Fatal(err)
		}
		_, digest, err := mirage.Digest(conn.HandshakeState.Hello.Raw)
		if err != nil {
			t.Fatal(err)
		}
		random, err := k.Random(digest, time.Now(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetClientRandom(random[:]); err != nil {
			t.Fatal(err)
		}
		if err := conn.MarshalClientHello(); err != nil {
			t.Fatal(err)
		}
		if _, after, _ := mirage.Digest(conn.HandshakeState.Hello.Raw); after != digest {
			t.Fatal("re-marshalling changed the hello")
		}
	}
	if err := conn.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// mirageCarrier sends an authorized carrier request on conn and returns the status.
func mirageCarrier(t *testing.T, conn *utls.UConn, key []byte) int {
	t.Helper()
	state := conn.ConnectionState()
	session := TLSSession{Version: state.Version, NegotiatedProtocol: state.NegotiatedProtocol,
		HandshakeComplete: state.HandshakeComplete, ExportKeyingMaterial: state.ExportKeyingMaterial}
	authorization, err := HTTPS2Authorization(key, session)
	if err != nil {
		t.Fatal(err)
	}
	client, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	body, writer := io.Pipe()
	t.Cleanup(func() { writer.Close() })
	request := (&http.Request{
		Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: StreamPathForKey(key)},
		Host: "relay.test", Body: body, ContentLength: -1,
		Header: http.Header{"Authorization": {authorization}, "Capsule-Protocol": {ConnectUDPCapsuleValue}},
	}).WithContext(t.Context())
	response, err := client.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode
}

func TestMirageCompat(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key, Keys: [][]byte{bytes.Repeat([]byte{8}, KeySize)}}, HTTPS3Options{Mirage: MirageCompat})
	if status := mirageCarrier(t, mirageDial(t, f.tcp, f.cert, nil), key); status != http.StatusOK {
		t.Fatalf("compat: a device without a token got HTTP %d", status)
	}
	if status := mirageCarrier(t, mirageDial(t, f.tcp, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("compat: a device with a token got HTTP %d", status)
	}
	if got := f.relay.mirage.coverage(); got.Covered != 1 || got.Keys != 2 || got.Valid != 1 || got.Invalid != 1 {
		t.Fatalf("coverage %+v", got)
	}
}

func TestMirageStrict(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict})
	if status := mirageCarrier(t, mirageDial(t, f.tcp, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("strict: a device with a token got HTTP %d", status)
	}
	// Without a token, even a holder of the relay key reaches only the decoy-only server.
	if status := mirageCarrier(t, mirageDial(t, f.tcp, f.cert, nil), key); status != http.StatusNotFound {
		t.Fatalf("strict: a device without a token got HTTP %d, want the decoy's 404", status)
	}
	// A token under another key is no token.
	if status := mirageCarrier(t, mirageDial(t, f.tcp, f.cert, bytes.Repeat([]byte{9}, KeySize)), key); status != http.StatusNotFound {
		t.Fatalf("strict: a foreign token got HTTP %d", status)
	}
}

// TestMirageStrictProberSeesNoCarrier: a prober's HTTP/2 SETTINGS come from the decoy-only server (no carrier
// windows), and a non-TLS start gets the same answer as from a relay without Mirage.
func TestMirageStrictProberSeesNoCarrier(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	strict := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict})
	off := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	probeAuthority, probeUDP = strict.tcp, strict.udp.String()
	frames := probeH2(strict.tcp, "/", "GET")["frames"].([]string)
	if !strings.Contains(frames[0], "INITIAL_WINDOW_SIZE=") || strings.Contains(frames[0], "INITIAL_WINDOW_SIZE=8388608") {
		t.Fatalf("a prober saw the carrier's SETTINGS: %v", frames)
	}
	plain := func(addr string) string {
		conn, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		line, _ := bufio.NewReader(conn).ReadString('\n')
		return line
	}
	if a, b := plain(strict.tcp), plain(off.tcp); a != b {
		t.Fatalf("a plain HTTP start: strict %q, off %q", a, b)
	}
}

// fakeRoutes is an enrollment router with n open codes.
type fakeRoutes struct{ n int }

func (fakeRoutes) ServeRoute(http.ResponseWriter, *http.Request) bool { return false }
func (r fakeRoutes) Len() int                                         { return r.n }

func TestMirageStrictWhileEnrollmentOpen(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict, Routes: fakeRoutes{n: 1}})
	if status := mirageCarrier(t, mirageDial(t, f.tcp, f.cert, nil), key); status != http.StatusOK {
		t.Fatalf("strict with an open code behaves as compat, got HTTP %d", status)
	}
	closed := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict, Routes: fakeRoutes{n: 0}})
	if status := mirageCarrier(t, mirageDial(t, closed.tcp, closed.cert, nil), key); status != http.StatusNotFound {
		t.Fatalf("strict without an open code, got HTTP %d", status)
	}
}
