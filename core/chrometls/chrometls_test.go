package chrometls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const testLabel = "EXPORTER-Cuven-Test"

type testServer struct {
	addr  string
	roots *x509.CertPool
	pin   []byte
}

// newServerTLS returns a TLS configuration with a new certificate for
// relay.test and 127.0.0.1, the roots that trust it and its pin.
func newServerTLS(t *testing.T) (*tls.Config, *x509.CertPool, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	config := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	pin := sha256.Sum256(der)
	return config, roots, pin[:]
}

// startServer serves HTTP over crypto/tls. The handler answers 200 only when
// the request carries the connection's exporter value.
func startServer(t *testing.T, configure func(*tls.Config)) testServer {
	t.Helper()
	config, roots, pin := newServerTLS(t)
	if configure != nil {
		configure(config)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		ErrorLog:  log.New(io.Discard, "", 0),
		TLSConfig: config,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ekm, err := r.TLS.ExportKeyingMaterial(testLabel, nil, 32)
			if err != nil || r.ProtoMajor != 2 || r.Header.Get("Ekm") != hex.EncodeToString(ekm) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
	}
	go server.ServeTLS(listener, "", "")
	t.Cleanup(func() { server.Close() })
	return testServer{addr: listener.Addr().String(), roots: roots, pin: pin}
}

func dial(t *testing.T, s testServer, o Options) (*utls.UConn, error) {
	t.Helper()
	conn, err := net.Dial("tcp4", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return Client(ctx, conn, o)
}

// request runs one HTTP/2 request that proves both sides export the same
// keying material. It also reads the session ticket the server sent.
func request(t *testing.T, c *utls.UConn) {
	t.Helper()
	ekm, err := Session(c).ExportKeyingMaterial(testLabel, nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewHTTP2ClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://relay.test/", nil)
	req.Header.Set("Ekm", hex.EncodeToString(ekm))
	response, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("server saw a different exporter or protocol: HTTP %d", response.StatusCode)
	}
}

func TestClientNegotiatesTLS13HTTP2AndResumes(t *testing.T) {
	s := startServer(t, nil)
	cache := utls.NewLRUClientSessionCache(4)
	for round := range 2 {
		c, err := dial(t, s, Options{ServerName: "relay.test", RootCAs: s.roots, SessionCache: cache})
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		state := c.ConnectionState()
		session := Session(c)
		if state.Version != utls.VersionTLS13 || session.Version != tls.VersionTLS13 || session.NegotiatedProtocol != "h2" || !session.HandshakeComplete {
			t.Fatalf("round %d: version %x, ALPN %q", round, state.Version, session.NegotiatedProtocol)
		}
		if round == 1 && !state.DidResume {
			t.Fatal("second connection with a session cache did not resume")
		}
		if group := KeyExchange(c); group != tls.X25519MLKEM768 {
			t.Fatalf("round %d: negotiated group %v, want X25519MLKEM768", round, group)
		}
		request(t, c)
		c.Close()
	}
}

func TestClientPin(t *testing.T) {
	s := startServer(t, nil)
	cache := utls.NewLRUClientSessionCache(4)
	// A pin alone authenticates, without roots and for an IP literal.
	c, err := dial(t, s, Options{ServerName: "127.0.0.1", Pin: s.pin, SessionCache: cache})
	if err != nil {
		t.Fatal(err)
	}
	request(t, c)
	c.Close()
	c, err = dial(t, s, Options{ServerName: "127.0.0.1", Pin: s.pin, SessionCache: cache})
	if err != nil || !c.ConnectionState().DidResume {
		t.Fatalf("pinned connection did not resume: %v", err)
	}
	c.Close()
	wrong := bytes.Repeat([]byte{1}, sha256.Size)
	// The pin is checked on resumption too.
	if _, err := dial(t, s, Options{ServerName: "127.0.0.1", Pin: wrong, SessionCache: cache}); !errors.Is(err, errCertificatePin) {
		t.Fatalf("wrong pin on resumption: %v", err)
	}
	if _, err := dial(t, s, Options{ServerName: "127.0.0.1", Pin: wrong}); !errors.Is(err, errCertificatePin) {
		t.Fatalf("wrong pin: %v", err)
	}
	// Without a pin the roots decide.
	if _, err := dial(t, s, Options{ServerName: "relay.test", RootCAs: x509.NewCertPool()}); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
}

func TestClientRequiresTLS13AndHTTP2(t *testing.T) {
	old := startServer(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	if _, err := dial(t, old, Options{ServerName: "relay.test", RootCAs: old.roots}); !errors.Is(err, errNotTLS13) {
		t.Fatalf("TLS 1.2 server: %v", err)
	}
	http1 := startServer(t, func(c *tls.Config) { c.NextProtos = []string{"http/1.1"} })
	if _, err := dial(t, http1, Options{ServerName: "relay.test", RootCAs: http1.roots}); !errors.Is(err, errNotHTTP2) {
		t.Fatalf("HTTP/1.1 server: %v", err)
	}
}

// captureHello returns the ClientHello's extensions, type to data, and the
// number of times each type occurs.
func captureHello(t *testing.T, handshake func(net.Conn)) (map[uint16][]byte, map[uint16]int) {
	t.Helper()
	return captureHelloWith(t, handshake, nil)
}

// captureHelloWith is captureHello that also hands the raw ClientHello body
// (from the version on) to raw.
func captureHelloWith(t *testing.T, handshake func(net.Conn), raw func([]byte)) (map[uint16][]byte, map[uint16]int) {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		handshake(client)
		client.Close()
	}()
	server.SetDeadline(time.Now().Add(5 * time.Second))
	var header [5]byte
	if _, err := io.ReadFull(server, header[:]); err != nil || header[0] != 22 {
		t.Fatalf("no handshake record: %v", err)
	}
	record := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(server, record); err != nil {
		t.Fatal(err)
	}
	if record[0] != 1 {
		t.Fatal("first handshake message is not a ClientHello")
	}
	hello := record[4:]
	if raw != nil {
		raw(hello)
	}
	skip := func(n int) {
		if len(hello) < n {
			t.Fatal("truncated ClientHello")
		}
		hello = hello[n:]
	}
	skip(2 + 32)                                  // Version, random.
	skip(1 + int(hello[0]))                       // Session ID.
	skip(2 + int(binary.BigEndian.Uint16(hello))) // Cipher suites.
	skip(1 + int(hello[0]))                       // Compression methods.
	extensions := hello[2 : 2+binary.BigEndian.Uint16(hello)]
	data, count := make(map[uint16][]byte), make(map[uint16]int)
	for len(extensions) >= 4 {
		kind, length := binary.BigEndian.Uint16(extensions), binary.BigEndian.Uint16(extensions[2:])
		data[kind] = extensions[4 : 4+length]
		count[kind]++
		extensions = extensions[4+length:]
	}
	return data, count
}

func TestClientHelloKeepsChromeBytes(t *testing.T) {
	const renegotiationInfo, serverName, alpn, preSharedKey = 0xff01, 0, 16, 41
	ours, count := captureHello(t, func(conn net.Conn) {
		Client(t.Context(), conn, Options{ServerName: "relay.test"})
	})
	chrome, _ := captureHello(t, func(conn net.Conn) {
		utls.UClient(conn, &utls.Config{ServerName: "relay.test"}, utls.HelloChrome_133).HandshakeContext(t.Context())
	})
	if count[renegotiationInfo] != 1 || !bytes.Equal(ours[renegotiationInfo], chrome[renegotiationInfo]) {
		t.Fatalf("renegotiation_info %d times, %x, Chrome sends %x", count[renegotiationInfo], ours[renegotiationInfo], chrome[renegotiationInfo])
	}
	if !bytes.Contains(ours[alpn], []byte("\x02h2")) || !bytes.Contains(ours[alpn], []byte("\x08http/1.1")) {
		t.Fatalf("ALPN offers %q", ours[alpn])
	}
	if _, ok := ours[preSharedKey]; ok {
		t.Fatal("empty pre_shared_key sent without a stored session")
	}
	if !bytes.Contains(ours[serverName], []byte("relay.test")) {
		t.Fatal("no SNI for a server name")
	}
	for kind := range chrome {
		if _, ok := ours[kind]; !ok && kind&0x0f0f != 0x0a0a { // GREASE values differ per connection.
			t.Fatalf("extension %d of Chrome's ClientHello is missing", kind)
		}
	}
	literal, _ := captureHello(t, func(conn net.Conn) {
		Client(t.Context(), conn, Options{ServerName: "192.0.2.1", Pin: make([]byte, 32)})
	})
	if _, ok := literal[serverName]; ok {
		t.Fatal("SNI sent for an IP literal")
	}
}

// windowServer accepts one HTTP/2 connection, reports the client's SETTINGS
// and connection WINDOW_UPDATE, and answers the first request with size bytes
// of body without waiting for any WINDOW_UPDATE. sent receives the result of
// writing them.
func windowServer(t *testing.T, size int) (addr string, roots *x509.CertPool, seen <-chan []http2.Setting,
	update <-chan uint32, sent <-chan error) {
	t.Helper()
	config, roots, _ := newServerTLS(t)
	config.NextProtos = []string{"h2"}
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	settingsSeen, updateSeen, bodySent := make(chan []http2.Setting, 1), make(chan uint32, 1), make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != http2.ClientPreface {
			return
		}
		framer := http2.NewFramer(conn, conn)
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if f.IsAck() {
					continue
				}
				var settings []http2.Setting
				f.ForeachSetting(func(s http2.Setting) error {
					settings = append(settings, s)
					return nil
				})
				settingsSeen <- settings
				framer.WriteSettings()
				framer.WriteSettingsAck()
			case *http2.WindowUpdateFrame:
				if f.StreamID == 0 {
					select {
					case updateSeen <- f.Increment:
					default:
					}
				}
			case *http2.HeadersFrame:
				var block bytes.Buffer
				hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: block.Bytes(), EndHeaders: true})
				chunk := make([]byte, 16<<10)
				for left := size; left > 0 && err == nil; left -= len(chunk) {
					err = framer.WriteData(f.StreamID, false, chunk[:min(left, len(chunk))])
				}
				if err == nil {
					err = framer.WriteData(f.StreamID, true, nil)
				}
				bodySent <- err
			}
		}
	}()
	return listener.Addr().String(), roots, settingsSeen, updateSeen, bodySent
}

// The client grants the TCP carrier's window per stream and per connection,
// still in four settings, so the relay can have almost a full window of
// download in flight before the client reads any of it.
func TestHTTP2ClientWindow(t *testing.T) {
	size := cuventransport.TCPCarrierWindow - 64<<10
	addr, roots, seen, update, sent := windowServer(t, size)
	raw, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := Client(t.Context(), raw, Options{ServerName: "relay.test", RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client, err := NewHTTP2ClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	settings := <-seen
	if len(settings) != 4 {
		t.Fatalf("SETTINGS carries %d settings, want 4 (the record length): %v", len(settings), settings)
	}
	window := false
	for _, s := range settings {
		if s.ID == http2.SettingInitialWindowSize {
			window = s.Val == cuventransport.TCPCarrierWindow
		}
	}
	if !window {
		t.Fatalf("SETTINGS %v lack INITIAL_WINDOW_SIZE %d", settings, cuventransport.TCPCarrierWindow)
	}
	if increment := <-update; increment != cuventransport.TCPCarrierWindow {
		t.Fatalf("connection WINDOW_UPDATE %d, want %d", increment, cuventransport.TCPCarrierWindow)
	}
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://relay.test/", nil)
	response, err := client.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server could not send the body")
	}
	if n, err := io.Copy(io.Discard, response.Body); err != nil || n != int64(size) {
		t.Fatalf("read %d of %d bytes sent within the window: %v", n, size, err)
	}
}
