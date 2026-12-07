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
	return mirageClient(t, raw, cert, key)
}

// mirageClient runs mirageDial's handshake on raw.
func mirageClient(t *testing.T, raw net.Conn, cert testCertificate, key []byte) *utls.UConn {
	t.Helper()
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
	response := mirageCarrierStream(t, conn, key)
	response.Body.Close()
	return response.StatusCode
}

// mirageCarrierStream is mirageCarrier with the carrier stream left open: the caller closes the response body. A
// stream cancelled right after its 200 can end before the relay's flush of that 200 returns, and then no session
// starts (TestRelayCounters).
func mirageCarrierStream(t *testing.T, conn *utls.UConn, key []byte) *http.Response {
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
	return response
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

// fakeRoutes serves one enrollment path, as cuvenenroll's router serves a code's path.
type fakeRoutes struct{}

func (fakeRoutes) ServeRoute(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/enroll-code-path" {
		return false
	}
	w.WriteHeader(http.StatusAccepted)
	return true
}

// TestMirageStrictKeepsEnrollment: without a token, strict still serves the enrollment routes (so an app without
// Mirage can enroll) but never the carrier.
func TestMirageStrictKeepsEnrollment(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{Mirage: MirageStrict, Routes: fakeRoutes{}})
	conn := mirageDial(t, f.tcp, f.cert, nil)
	if status := mirageCarrier(t, conn, key); status != http.StatusNotFound {
		t.Fatalf("strict without a token: carrier HTTP %d", status)
	}
	client, err := (&http2.Transport{}).NewClientConn(mirageDial(t, f.tcp, f.cert, nil))
	if err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest(http.MethodPost, "https://relay.test/enroll-code-path", nil)
	response, err := client.RoundTrip(request)
	if err != nil || response.StatusCode != http.StatusAccepted {
		t.Fatalf("strict without a token: enrollment route %v %v", response, err)
	}
	response.Body.Close()
}

// TestMirageSilentClientTimeout: a client that never sends its ClientHello is closed when it would be without Mirage
// (the peek and the handshake share one budget).
func TestMirageSilentClientTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the handshake timeout")
	}
	key := bytes.Repeat([]byte{7}, KeySize)
	measure := func(opts HTTPS3Options) chan time.Duration {
		f := tcpStartRelay(t, RelayConfig{Key: key}, opts)
		result := make(chan time.Duration, 1)
		go func() {
			conn, err := net.Dial("tcp4", f.tcp)
			if err != nil {
				result <- 0
				return
			}
			defer conn.Close()
			start := time.Now()
			conn.SetReadDeadline(start.Add(30 * time.Second))
			conn.Read(make([]byte, 1))
			result <- time.Since(start)
		}()
		return result
	}
	off, strict := measure(HTTPS3Options{}), measure(HTTPS3Options{Mirage: MirageStrict})
	a, b := <-off, <-strict
	if b > a+time.Second || b < a-time.Second {
		t.Fatalf("a silent client was closed after %v with Mirage, %v without", b, a)
	}
}

// flakyListener returns one temporary error, then the real listener's connections.
type flakyListener struct {
	net.Listener
	failed bool
}

type temporaryError struct{}

func (temporaryError) Error() string   { return "too many open files" }
func (temporaryError) Timeout() bool   { return false }
func (temporaryError) Temporary() bool { return true }

func (l *flakyListener) Accept() (net.Conn, error) {
	if !l.failed {
		l.failed = true
		return nil, temporaryError{}
	}
	return l.Listener.Accept()
}

// TestMirageSplitSurvivesTemporaryErrors: a temporary Accept error (EMFILE) is waited out, not fatal for the port.
func TestMirageSplitSurvivesTemporaryErrors(t *testing.T) {
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	split := newMirageSplit(&flakyListener{Listener: inner}, newMirageRouter(MirageCompat, mustRing(t), newTokenCache()), nil)
	defer split.Close()
	go func() {
		if conn, err := net.Dial("tcp4", inner.Addr().String()); err == nil {
			conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
			time.Sleep(time.Second)
			conn.Close()
		}
	}()
	accepted := make(chan error, 1)
	go func() {
		conn, err := split.relay.Accept()
		if conn != nil {
			conn.Close()
		}
		accepted <- err
	}()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("no connection after a temporary Accept error")
	}
}

func mustRing(t *testing.T) *KeyRing {
	ring, err := NewKeyRing([][]byte{bytes.Repeat([]byte{7}, KeySize)})
	if err != nil {
		t.Fatal(err)
	}
	return ring
}
