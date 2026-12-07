package cuvenenroll

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func codeKey(n int) []byte {
	key := bytes.Repeat([]byte{0x33}, 32)
	key[0] = byte(n)
	return key
}

func TestRouterCodeLimits(t *testing.T) {
	keys := make([][]byte, MaxCodes+1)
	for i := range keys {
		keys[i] = codeKey(i)
	}
	router, err := NewRouter(keys[:MaxCodes], RouterOptions{})
	if err != nil || router.Len() != MaxCodes {
		t.Fatalf("64 codes: %v", err)
	}
	empty, err := NewRouter(nil, RouterOptions{})
	if err != nil || empty.Len() != 0 {
		t.Fatalf("no code: %v", err)
	}
	for name, bad := range map[string][][]byte{
		"65 codes":  keys,
		"duplicate": {codeKey(1), codeKey(1)},
		"short":     {codeKey(1)[:31]},
		"zero":      {make([]byte, 32)},
	} {
		if _, err := NewRouter(bad, RouterOptions{}); err == nil {
			t.Errorf("NewRouter %s: accepted", name)
		}
		if err := router.Replace(bad); err == nil {
			t.Errorf("Replace %s: accepted", name)
		}
	}
	if router.Len() != MaxCodes {
		t.Fatal("a failed Replace changed the codes")
	}
	if err := router.Replace(keys[:2]); err != nil || router.Len() != 2 {
		t.Fatalf("Replace: %v", err)
	}
}

// Removed codes stay as retired routes, at most MaxCodes, oldest dropped; a
// code that comes back is current again.
func TestRouterRetiredRoutes(t *testing.T) {
	router, err := NewRouter([][]byte{codeKey(1), codeKey(2)}, RouterOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Replace([][]byte{codeKey(2)}); err != nil {
		t.Fatal(err)
	}
	if _, _, retired, ok := router.lookup(Path(codeKey(1))); !ok || !retired {
		t.Fatal("removed code is not a retired route")
	}
	if _, _, retired, ok := router.lookup(Path(codeKey(2))); !ok || retired {
		t.Fatal("kept code is not current")
	}
	if err := router.Replace([][]byte{codeKey(1)}); err != nil {
		t.Fatal(err)
	}
	if _, _, retired, ok := router.lookup(Path(codeKey(1))); !ok || retired || router.Len() != 1 || len(router.retired) != 1 {
		t.Fatal("a code that came back is not current")
	}
	for i := range MaxCodes + 5 {
		if err := router.Replace([][]byte{codeKey(100 + i)}); err != nil {
			t.Fatal(err)
		}
	}
	if len(router.retired) != MaxCodes || len(router.routes) != MaxCodes+1 {
		t.Fatalf("%d retired routes", len(router.retired))
	}
	if _, _, _, ok := router.lookup(Path(codeKey(1))); ok {
		t.Fatal("the oldest retired route was not dropped")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(func() time.Time { return now })
	ip := netip.MustParseAddr("192.0.2.1")
	kid := [8]byte{1}
	for i := range limitPerIPBurst {
		if _, ok := l.allow(ip, kid); !ok {
			t.Fatalf("request %d refused", i)
		}
	}
	retryAfter, ok := l.allow(ip, kid)
	if ok || retryAfter != 10*time.Second {
		t.Fatalf("per-IP limit: ok %v, Retry-After %v", ok, retryAfter)
	}
	// An IPv6 /64 is one bucket; another address is not limited.
	v6 := netip.MustParseAddr("2001:db8::1")
	for range limitPerIPBurst {
		l.allow(v6, kid)
	}
	if _, ok := l.allow(netip.MustParseAddr("2001:db8::ffff"), kid); ok {
		t.Fatal("an IPv6 /64 is not one bucket")
	}
	if _, ok := l.allow(netip.MustParseAddr("192.0.2.2"), kid); !ok {
		t.Fatal("another IP was limited")
	}
	now = now.Add(10 * time.Second)
	if _, ok := l.allow(ip, kid); !ok {
		t.Fatal("no token after 10 s")
	}
	// Per code: 20, from many addresses.
	now = now.Add(time.Hour)
	other := [8]byte{2}
	for i := range limitPerCodeBurst {
		if _, ok := l.allow(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), other); !ok {
			t.Fatalf("code request %d refused", i)
		}
	}
	if retryAfter, ok := l.allow(netip.MustParseAddr("198.51.100.200"), other); ok || retryAfter != 3*time.Second {
		t.Fatalf("per-code limit: ok %v, Retry-After %v", ok, retryAfter)
	}
	// Globally: 30.
	now = now.Add(time.Hour)
	for i := range limitGlobalBurst {
		if _, ok := l.allow(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), [8]byte{byte(10 + i)}); !ok {
			t.Fatalf("global request %d refused", i)
		}
	}
	if retryAfter, ok := l.allow(netip.MustParseAddr("203.0.113.200"), [8]byte{99}); ok || retryAfter != time.Second {
		t.Fatalf("global limit: ok %v, Retry-After %v", ok, retryAfter)
	}
	// The IP table keeps the most recently used 4096 entries.
	for i := range maxLimitedIPs + 10 {
		l.allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), kid)
	}
	if l.lru.Len() != maxLimitedIPs || len(l.ips) != maxLimitedIPs {
		t.Fatalf("IP table holds %d entries", l.lru.Len())
	}
	l.retain([][8]byte{kid})
	if len(l.codes) != 1 {
		t.Fatal("retain kept other codes")
	}
}

// --- An in-process HTTPS relay with the router and a fake helper. ---

// fakeHelper registers devices the way the root helper does, in memory,
// with the vector's code secret and server key.
type fakeHelper struct {
	t          testing.TB
	code       CodeKeys
	serverPriv []byte

	mu         sync.Mutex
	calls      int
	devices    map[string]Registration // By device key.
	transport  error                   // Returned instead of an answer.
	refuse     ErrorCode               // Answered with ok:false.
	block      chan struct{}           // Closed to let calls finish.
	relayKeys  [][]byte                // Of every registration.
	registered chan Registration
}

func newFakeHelper(t testing.TB) *fakeHelper {
	v := loadVectors(t)
	code, err := DeriveCode(v.bytes(t, "codeSecret"))
	if err != nil {
		t.Fatal(err)
	}
	return &fakeHelper{
		t: t, code: code, serverPriv: v.bytes(t, "serverPrivateKey"),
		devices: make(map[string]Registration), registered: make(chan Registration, 16),
	}
}

func (h *fakeHelper) Enroll(ctx context.Context, req HelperRequest) (HelperResponse, error) {
	h.mu.Lock()
	h.calls++
	block, transport, refuse := h.block, h.transport, h.refuse
	h.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return HelperResponse{}, ctx.Err()
		}
	}
	if transport != nil {
		return HelperResponse{}, transport
	}
	if refuse != "" {
		return HelperResponse{Error: refuse}, nil
	}
	if req.KID != h.code.KID {
		return HelperResponse{Error: ErrClosed}, nil
	}
	dh, err := DH(h.serverPriv, req.DK)
	if err != nil {
		return HelperResponse{Error: ErrBadRequest}, nil
	}
	proofKey, sealKey, err := SessionKeys(dh, h.code.EnrollKey)
	if err != nil || !VerifyProof(proofKey, req.KID, req.X, req.DK, req.Model, req.Proof) {
		return HelperResponse{Error: ErrBadProof}, nil
	}
	h.mu.Lock()
	registration, known := h.devices[string(req.DK)]
	if !known {
		n := len(h.devices) + 1
		registration = Registration{
			Name: fmt.Sprintf("home.%d", n),
			Addresses: []netip.Prefix{
				netip.MustParsePrefix(fmt.Sprintf("10.66.66.%d/32", n+2)),
				netip.MustParsePrefix(fmt.Sprintf("fd66:66::%d/128", n+2)),
			},
			PresharedKey: randomKey(h.t), RelayKey: randomKey(h.t),
		}
		h.devices[string(req.DK)] = registration
		h.relayKeys = append(h.relayKeys, registration.RelayKey)
	}
	h.mu.Unlock()
	sealed, err := Seal(sealKey, req.KID, req.X, req.DK, registration, rand.Reader)
	if err != nil {
		return HelperResponse{}, err
	}
	return HelperResponse{OK: true, New: !known, Sealed: sealed}, nil
}

func (h *fakeHelper) set(f func(h *fakeHelper)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(h)
}

func (h *fakeHelper) callCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls
}

func randomKey(t testing.TB) []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

// device is a device's X25519 key with its session keys for the vector's
// code and server.
type device struct {
	public            []byte
	proofKey, sealKey []byte
}

func newDevice(t testing.TB) device {
	v := loadVectors(t)
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := DH(private.Bytes(), v.bytes(t, "serverPublicKey"))
	if err != nil {
		t.Fatal(err)
	}
	code, _ := DeriveCode(v.bytes(t, "codeSecret"))
	proofKey, sealKey, err := SessionKeys(dh, code.EnrollKey)
	if err != nil {
		t.Fatal(err)
	}
	return device{public: private.PublicKey().Bytes(), proofKey: proofKey, sealKey: sealKey}
}

type relayFixture struct {
	addr   netip.AddrPort // UDP and TCP.
	pin    []byte
	ring   *cuventransport.KeyRing
	router *Router
	helper *fakeHelper
	code   CodeKeys
	// reloads counts Reload calls; reloadErr is its answer.
	reloads   atomic.Int32
	reloadErr atomic.Pointer[error]
	reloaded  atomic.Int64 // Unix nanoseconds of the last Reload.
	routeHits atomic.Int32 // ServeRoute calls.
}

// recordingRoutes counts the requests offered to the router.
type recordingRoutes struct{ f *relayFixture }

func (r recordingRoutes) ServeRoute(w http.ResponseWriter, req *http.Request) bool {
	r.f.routeHits.Add(1)
	return r.f.router.ServeRoute(w, req)
}

func selfSigned(t testing.TB) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin[:]
}

// startRelay serves an HTTPS relay on 127.0.0.1 with relayKeys, the router
// of the vector's code and helper. Reload adds the relay keys the helper
// handed out to the ring.
func startRelay(t *testing.T, helper Helper, relayKeys ...[]byte) *relayFixture {
	t.Helper()
	f := &relayFixture{}
	if fake, ok := helper.(*fakeHelper); ok {
		f.helper = fake
	}
	v := loadVectors(t)
	f.code, _ = DeriveCode(v.bytes(t, "codeSecret"))
	var err error
	if f.ring, err = cuventransport.NewKeyRing(relayKeys); err != nil {
		t.Fatal(err)
	}
	f.router, err = NewRouter([][]byte{f.code.RelayKey}, RouterOptions{Helper: helper, Reload: func() error {
		f.reloads.Add(1)
		f.reloaded.Store(time.Now().UnixNano())
		if err := f.reloadErr.Load(); err != nil {
			return *err
		}
		keys := append([][]byte(nil), relayKeys...)
		if f.helper != nil {
			f.helper.mu.Lock()
			keys = append(keys, f.helper.relayKeys...)
			f.helper.mu.Unlock()
		}
		_, _, err := f.ring.Replace(keys)
		return err
	}})
	if err != nil {
		t.Fatal(err)
	}
	cert, pin := selfSigned(t)
	f.pin = pin
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	tcp, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		udp.Close()
		t.Skipf("TCP port %d is taken: %v", port, err)
	}
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	f.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	config := &tls.Config{Certificates: []tls.Certificate{cert}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, config, config,
			cuventransport.RelayConfig{KeyRing: f.ring, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort()},
			cuventransport.HTTPS3Options{Routes: recordingRoutes{f}, IdleTimeout: 10 * time.Second})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("relay did not stop")
		}
	})
	return f
}

// pinConfig authenticates the relay by its pin.
func (f *relayFixture) pinConfig(protocols ...string) *tls.Config {
	pin := f.pin
	return &tls.Config{
		InsecureSkipVerify: true, NextProtos: protocols, MinVersion: tls.VersionTLS13,
		VerifyConnection: func(state tls.ConnectionState) error {
			digest := sha256.Sum256(state.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
				return errors.New("pin")
			}
			return nil
		},
	}
}

// h3Client is an HTTP/3 connection to the relay.
type h3Client struct {
	qc     *quic.Conn
	client *http3.ClientConn
}

func (f *relayFixture) dialH3(t *testing.T, from net.IP) *h3Client {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: from})
	if err != nil {
		t.Skipf("cannot bind %s: %v", from, err)
	}
	transport := &quic.Transport{Conn: socket}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	qc, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(f.addr), f.pinConfig(http3.NextProtoH3), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		qc.CloseWithError(0, "")
		transport.Close()
		socket.Close()
	})
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	select {
	case <-client.ReceivedSettings():
	case <-time.After(3 * time.Second):
		t.Fatal("no SETTINGS")
	}
	return &h3Client{qc: qc, client: client}
}

func (c *h3Client) session() cuventransport.TLSSession {
	return cuventransport.TLSSessionFromState(c.qc.ConnectionState().TLS)
}

// answer is a response with its body.
type answer struct {
	status int
	header http.Header
	body   []byte
}

type roundTripper interface {
	RoundTrip(*http.Request) (*http.Response, error)
}

func do(t *testing.T, rt roundTripper, method, path string, header http.Header, body []byte) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, "https://127.0.0.1"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body == nil {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	for name, values := range header {
		req.Header[name] = values
	}
	response, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	return answer{status: response.StatusCode, header: response.Header, body: data}
}

func (f *relayFixture) bearer(t *testing.T, s cuventransport.TLSSession) http.Header {
	t.Helper()
	authorization, err := Authorization(f.code.RelayKey, s)
	if err != nil {
		t.Fatal(err)
	}
	return http.Header{"Authorization": {authorization}}
}

// enrollBody returns the POST body of d on session s.
func (f *relayFixture) enrollBody(t *testing.T, s cuventransport.TLSSession, d device, model string) (body, x []byte) {
	t.Helper()
	x, err := ProofExporter(s)
	if err != nil {
		t.Fatal(err)
	}
	body, err = EncodeRequest(Request{DK: d.public, Model: model, Proof: Proof(d.proofKey, f.code.KID, x, d.public, model)})
	if err != nil {
		t.Fatal(err)
	}
	return body, x
}

// post sends d's enrollment POST on c.
func (f *relayFixture) post(t *testing.T, c *h3Client, d device) (answer, []byte) {
	t.Helper()
	body, x := f.enrollBody(t, c.session(), d, "iPhone")
	header := f.bearer(t, c.session())
	header.Set("Content-Type", "application/json; charset=utf-8")
	return do(t, c.client, http.MethodPost, Path(f.code.RelayKey), header, body), x
}

// captureLog collects what the standard logger prints during the test.
func captureLog(t *testing.T) *lockedBuffer {
	// quic-go logs once per process when the kernel will not raise a UDP
	// receive buffer to 7 MiB (small CI runners). That is quic-go's warning,
	// not a per-request log line of ours, so keep it out of the capture.
	t.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	buffer := &lockedBuffer{}
	old, flags := log.Writer(), log.Flags()
	log.SetOutput(buffer)
	t.Cleanup(func() { log.SetOutput(old); log.SetFlags(flags) })
	return buffer
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRouterHello(t *testing.T) {
	logs := captureLog(t)
	f := startRelay(t, newFakeHelper(t), codeKey(9))
	c := f.dialH3(t, net.IPv4(127, 0, 0, 1))
	got := do(t, c.client, http.MethodGet, Path(f.code.RelayKey), f.bearer(t, c.session()), nil)
	want, _ := Hello(f.code.RelayKey, c.session())
	hello, err := DecodeHello(bytes.NewReader(got.body))
	if got.status != http.StatusOK || err != nil || hello.Hello != want || hello.Revoked ||
		got.header.Get("Content-Type") != "application/json" || got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("hello: %d %q %v", got.status, got.body, err)
	}

	// The retired route answers 410 revoked with a valid hello, and its
	// POST never reaches the helper.
	if err := f.router.Replace(nil); err != nil {
		t.Fatal(err)
	}
	got = do(t, c.client, http.MethodGet, Path(f.code.RelayKey), f.bearer(t, c.session()), nil)
	hello, err = DecodeHello(bytes.NewReader(got.body))
	if got.status != http.StatusGone || err != nil || hello.Hello != want || !hello.Revoked {
		t.Fatalf("retired hello: %d %q %v", got.status, got.body, err)
	}
	posted, _ := f.post(t, c, newDevice(t))
	if code, err := DecodeError(bytes.NewReader(posted.body)); posted.status != http.StatusGone || err != nil || code != ErrRevoked ||
		f.helper.callCount() != 0 {
		t.Fatalf("retired POST: %d %q", posted.status, posted.body)
	}
	if logs.String() != "" {
		t.Fatalf("logged %q", logs.String())
	}
}

// A wrong bearer, a wrong path, a query or another method gets the decoy's
// answer, byte for byte the one a probe without a bearer gets.
func TestRouterDecoyForStrangers(t *testing.T) {
	f := startRelay(t, newFakeHelper(t), codeKey(9))
	c := f.dialH3(t, net.IPv4(127, 0, 0, 1))
	path := Path(f.code.RelayKey)
	probe := do(t, c.client, http.MethodGet, path, nil, nil)
	if probe.status != http.StatusNotFound {
		t.Fatalf("probe got %d", probe.status)
	}
	other := do(t, c.client, http.MethodGet, Path(codeKey(5)), nil, nil)
	wrongBearer := http.Header{"Authorization": {"Bearer " + string(bytes.Repeat([]byte{'A'}, 43))}}
	for name, got := range map[string]answer{
		"wrong bearer":      do(t, c.client, http.MethodGet, path, wrongBearer, nil),
		"wrong bearer POST": do(t, c.client, http.MethodPost, path, wrongBearer, []byte("{}")),
		"wrong path":        do(t, c.client, http.MethodGet, Path(codeKey(5)), f.bearer(t, c.session()), nil),
		"query":             do(t, c.client, http.MethodGet, path+"?a", f.bearer(t, c.session()), nil),
		"PUT":               do(t, c.client, http.MethodPut, path, f.bearer(t, c.session()), []byte("{}")),
	} {
		if got.status != probe.status || !bytes.Equal(got.body, probe.body) || len(got.header) != len(probe.header) ||
			got.header.Get("Content-Type") != probe.header.Get("Content-Type") {
			t.Errorf("%s: %d %q %v, probe %d %q %v", name, got.status, got.body, got.header, probe.status, probe.body, probe.header)
		}
	}
	if other.status != probe.status {
		t.Fatal("another path answers differently")
	}
	if f.helper.callCount() != 0 {
		t.Fatal("the helper was called")
	}
}

// Over TCP only TLS 1.3 reaches the routes; TLS 1.2 gets the decoy.
func TestRouterOverTCP(t *testing.T) {
	f := startRelay(t, newFakeHelper(t), codeKey(9))
	dial := func(maxVersion uint16) (*http2.ClientConn, *tls.Conn) {
		config := f.pinConfig("h2")
		config.MinVersion, config.MaxVersion = tls.VersionTLS12, maxVersion
		conn, err := tls.Dial("tcp", f.addr.String(), config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		client, err := (&http2.Transport{}).NewClientConn(conn)
		if err != nil {
			t.Fatal(err)
		}
		return client, conn
	}
	client, conn := dial(tls.VersionTLS13)
	session := cuventransport.TLSSessionFromState(conn.ConnectionState())
	got := do(t, client, http.MethodGet, Path(f.code.RelayKey), f.bearer(t, session), nil)
	if want, _ := Hello(f.code.RelayKey, session); got.status != http.StatusOK || !bytes.Contains(got.body, []byte(want)) {
		t.Fatalf("hello over TCP: %d %q", got.status, got.body)
	}
	hits := f.routeHits.Load()
	old, conn12 := dial(tls.VersionTLS12)
	if conn12.ConnectionState().Version != tls.VersionTLS12 {
		t.Fatal("not TLS 1.2")
	}
	got = do(t, old, http.MethodGet, Path(f.code.RelayKey), http.Header{"Authorization": {"Bearer x"}}, nil)
	// The relay's default decoy (no decoy site, the server persona on) answers as the persona's file server over an
	// empty site: an empty 404 (E1).
	if got.status != http.StatusNotFound || len(got.body) != 0 || got.header.Get("Alt-Svc") == "" ||
		f.routeHits.Load() != hits {
		t.Fatalf("TLS 1.2: %d %q, routes offered %d times", got.status, got.body, f.routeHits.Load()-hits)
	}
}

func TestRouterEnroll(t *testing.T) {
	logs := captureLog(t)
	f := startRelay(t, newFakeHelper(t), codeKey(9))
	d := newDevice(t)
	c := f.dialH3(t, net.IPv4(127, 0, 0, 1))
	got, x := f.post(t, c, d)
	answered := time.Now()
	success, err := DecodeSuccess(bytes.NewReader(got.body))
	if got.status != http.StatusCreated || err != nil || !success.New || got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("first POST: %d %q", got.status, got.body)
	}
	if f.reloads.Load() != 1 || time.Unix(0, f.reloaded.Load()).After(answered) {
		t.Fatal("Reload did not run before the answer")
	}
	registration, err := Open(d.sealKey, f.code.KID, x, d.public, success.Sealed)
	if err != nil || registration.Name != "home.1" {
		t.Fatalf("open: %v", err)
	}
	// The new device's relay key works at once.
	carrier := f.dialH3(t, net.IPv4(127, 0, 0, 1))
	if status := connectUDP(t, carrier, registration.RelayKey); status != http.StatusOK {
		t.Fatalf("CONNECT-UDP of the new device: %d", status)
	}
	// A repeat on a new connection is 200 with the same registration.
	again := f.dialH3(t, net.IPv4(127, 0, 0, 1))
	got, x = f.post(t, again, d)
	success, err = DecodeSuccess(bytes.NewReader(got.body))
	if got.status != http.StatusOK || err != nil || success.New {
		t.Fatalf("repeat POST: %d %q", got.status, got.body)
	}
	if same, err := Open(d.sealKey, f.code.KID, x, d.public, success.Sealed); err != nil || same.Name != "home.1" ||
		!bytes.Equal(same.RelayKey, registration.RelayKey) {
		t.Fatalf("repeat registration differs: %v", err)
	}
	// A helper refusal maps to its status; a wrong proof never registers.
	f.helper.set(func(h *fakeHelper) { h.refuse = ErrFull })
	got, _ = f.post(t, f.dialH3(t, net.IPv4(127, 0, 0, 1)), newDevice(t))
	if code, _ := DecodeError(bytes.NewReader(got.body)); got.status != http.StatusConflict || code != ErrFull || got.header.Get("Retry-After") != "" {
		t.Fatalf("full: %d %q", got.status, got.body)
	}
	f.helper.set(func(h *fakeHelper) { h.refuse = "" })
	wrong := newDevice(t)
	wrong.proofKey = randomKey(t)
	got, _ = f.post(t, f.dialH3(t, net.IPv4(127, 0, 0, 1)), wrong)
	if code, _ := DecodeError(bytes.NewReader(got.body)); got.status != http.StatusForbidden || code != ErrBadProof {
		t.Fatalf("bad proof: %d %q", got.status, got.body)
	}
	if logs.String() != "" {
		t.Fatalf("logged %q", logs.String())
	}
}

// connectUDP opens a CONNECT-UDP stream with key and returns its status.
func connectUDP(t *testing.T, c *h3Client, key []byte) int {
	t.Helper()
	authorization, err := cuventransport.HTTPS3Authorization(key, c.qc.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := c.client.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := stream.SendRequestHeader(&http.Request{
		Method: http.MethodConnect, Proto: cuventransport.ConnectUDPProtocol,
		Header: http.Header{http3.CapsuleProtocolHeader: {cuventransport.ConnectUDPCapsuleValue}, "Authorization": {authorization}},
		URL:    &url.URL{Scheme: "https", Host: "127.0.0.1", Path: cuventransport.ConnectUDPPathForKey(key)},
	}); err != nil {
		t.Fatal(err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode
}

// The POST's failure answers: bad requests, an unreachable helper, a
// failed reload, the rate limits and the helper call in flight.
func TestRouterEnrollFailures(t *testing.T) {
	logs := captureLog(t)
	helper := newFakeHelper(t)
	f := startRelay(t, helper, codeKey(9))
	path := Path(f.code.RelayKey)
	expect := func(name string, got answer, status int, code ErrorCode, retryAfter string) {
		t.Helper()
		decoded, err := DecodeError(bytes.NewReader(got.body))
		if got.status != status || err != nil || decoded != code || got.header.Get("Retry-After") != retryAfter {
			t.Fatalf("%s: %d %q Retry-After %q", name, got.status, got.body, got.header.Get("Retry-After"))
		}
	}

	c := f.dialH3(t, net.IPv4(127, 0, 0, 1))
	body, _ := f.enrollBody(t, c.session(), newDevice(t), "")
	header := f.bearer(t, c.session())
	expect("no content type", do(t, c.client, http.MethodPost, path, header, body), 400, ErrBadRequest, "")
	header.Set("Content-Type", "text/plain")
	expect("wrong content type", do(t, c.client, http.MethodPost, path, header, body), 400, ErrBadRequest, "")
	header.Set("Content-Type", "application/json")
	expect("bad body", do(t, c.client, http.MethodPost, path, header, []byte(`{"v":1}`)), 400, ErrBadRequest, "")
	expect("oversize body", do(t, c.client, http.MethodPost, path, header, bytes.Repeat([]byte(" "), 2000)), 400, ErrBadRequest, "")

	helper.set(func(h *fakeHelper) { h.transport = errors.New("unreachable") })
	got, _ := f.post(t, c, newDevice(t))
	expect("helper unreachable", got, 503, ErrBusy, "5")
	helper.set(func(h *fakeHelper) { h.transport = nil })

	failure := errors.New("reload failed")
	f.reloadErr.Store(&failure)
	got, _ = f.post(t, c, newDevice(t))
	expect("reload failed", got, 503, ErrBusy, "2")
	f.reloadErr.Store(nil)

	// The helper call in flight: a second POST waits about a second, then
	// gets 503. It comes from another IP, which the hold allows.
	block := make(chan struct{})
	helper.set(func(h *fakeHelper) { h.block = block })
	first := make(chan answer, 1)
	calls := helper.callCount()
	blocked := f.dialH3(t, net.IPv4(127, 0, 0, 1))
	blockedDevice := newDevice(t)
	go func() {
		got, _ := f.post(t, blocked, blockedDevice)
		first <- got
	}()
	for helper.callCount() == calls {
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	got, _ = f.post(t, f.dialH3(t, net.IPv4(127, 0, 0, 2)), newDevice(t))
	expect("helper busy", got, 503, ErrBusy, "2")
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Fatalf("the second POST waited only %v", elapsed)
	}
	// A third POST from the first IP is refused its hold at once.
	start = time.Now()
	got, _ = f.post(t, f.dialH3(t, net.IPv4(127, 0, 0, 1)), newDevice(t))
	expect("hold refused", got, 503, ErrBusy, "2")
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("the hold refusal waited")
	}
	close(block)
	if got := <-first; got.status != http.StatusCreated {
		t.Fatalf("blocked POST: %d %q", got.status, got.body)
	}
	helper.set(func(h *fakeHelper) { h.block = nil })

	// 127.0.0.1 has 8 tokens, refilled at 6 a minute: a few more POSTs
	// reach its limit.
	limited := false
	for range 8 {
		calls = helper.callCount()
		got, _ = f.post(t, c, newDevice(t))
		if got.status == http.StatusCreated {
			continue
		}
		retryAfter, _ := strconv.Atoi(got.header.Get("Retry-After"))
		expect("rate limited", got, 429, ErrRateLimited, got.header.Get("Retry-After"))
		if retryAfter < 1 || retryAfter > 10 || helper.callCount() != calls {
			t.Fatalf("rate limited: Retry-After %d, helper called %d times", retryAfter, helper.callCount()-calls)
		}
		limited = true
		break
	}
	if !limited {
		t.Fatal("the per-IP rate limit was not applied")
	}
	if logs.String() != "" {
		t.Fatalf("logged %q", logs.String())
	}
}

// A code holder that sends POSTs whose bodies never arrive, one from each of
// eight addresses, holds no connection: a device's POST is still served.
func TestRouterStalledBodiesHoldNothing(t *testing.T) {
	f := startRelay(t, newFakeHelper(t), codeKey(9))
	path := Path(f.code.RelayKey)
	for i := range 8 {
		c := f.dialH3(t, net.IPv4(127, 0, 0, byte(2+i)))
		header := f.bearer(t, c.session())
		header.Set("Content-Type", "application/json")
		body, stall := io.Pipe()
		t.Cleanup(func() { stall.Close() })
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://127.0.0.1"+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header, req.ContentLength = header, -1
		go func() {
			if response, err := c.client.RoundTrip(req); err == nil {
				response.Body.Close()
			}
		}()
		go stall.Write([]byte("{"))
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.routeHits.Load() < 8 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d stalled POSTs reached the router", f.routeHits.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	got, _ := f.post(t, f.dialH3(t, net.IPv4(127, 0, 0, 1)), newDevice(t))
	if got.status != http.StatusCreated {
		t.Fatalf("a device behind eight stalled POSTs: %d %q", got.status, got.body)
	}
}

// At most two POSTs of one code hold their connections at once, whatever
// their addresses.
func TestRouterHoldsPerCode(t *testing.T) {
	old := helperWait
	helperWait = 2 * time.Second
	t.Cleanup(func() { helperWait = old })
	helper := newFakeHelper(t)
	f := startRelay(t, helper, codeKey(9))
	block := make(chan struct{})
	helper.set(func(h *fakeHelper) { h.block = block })
	answers := make(chan answer, 2)
	for i := range 2 {
		c := f.dialH3(t, net.IPv4(127, 0, 0, byte(1+i)))
		d := newDevice(t)
		go func() {
			got, _ := f.post(t, c, d)
			answers <- got
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.router.mu.Lock()
		held := f.router.held[f.code.KID]
		f.router.mu.Unlock()
		if held == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d POSTs hold their connections, want 2", held)
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	got, _ := f.post(t, f.dialH3(t, net.IPv4(127, 0, 0, 3)), newDevice(t))
	if code, _ := DecodeError(bytes.NewReader(got.body)); got.status != http.StatusServiceUnavailable || code != ErrBusy ||
		got.header.Get("Retry-After") != "2" || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("a third POST of the code: %d %q after %v", got.status, got.body, time.Since(start))
	}
	close(block)
	for range 2 {
		if got := <-answers; got.status != http.StatusCreated {
			t.Fatalf("a held POST: %d %q", got.status, got.body)
		}
	}
	// The handlers release their holds just after the answers.
	deadline = time.Now().Add(5 * time.Second)
	for {
		f.router.mu.Lock()
		left := len(f.router.held)
		f.router.mu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("holds of %d codes are left", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An unreachable helper socket gives 503 busy.
func TestRouterUnixHelperUnreachable(t *testing.T) {
	f := startRelay(t, UnixHelper{Path: t.TempDir() + "/none.sock", Timeout: time.Second}, codeKey(9))
	got, _ := f.post(t, f.dialH3(t, net.IPv4(127, 0, 0, 1)), newDevice(t))
	if code, _ := DecodeError(bytes.NewReader(got.body)); got.status != http.StatusServiceUnavailable || code != ErrBusy ||
		got.header.Get("Retry-After") != "5" {
		t.Fatalf("%d %q", got.status, got.body)
	}
}
