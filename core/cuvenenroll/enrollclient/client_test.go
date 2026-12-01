package enrollclient

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// Every error Enroll returns is a *cuvenenroll.Error.
func TestEnrollErrorType(t *testing.T) {
	_, err := Enroll(t.Context(), Params{})
	var enrollErr *cuvenenroll.Error
	if !errors.As(err, &enrollErr) || enrollErr.Code == "" {
		t.Fatalf("error %v", err)
	}
}

// vector returns a value of the reference vector.
func vector(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]string
	if err := json.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(values[name])
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// fakeHelper registers devices in memory with the vector's code and server
// key, as the root helper does.
type fakeHelper struct {
	code       cuvenenroll.CodeKeys
	serverPriv []byte

	mu        sync.Mutex
	devices   map[string]cuvenenroll.Registration
	relayKeys [][]byte
	block     chan struct{}
	calls     atomic.Int32
}

func newFakeHelper(t testing.TB) *fakeHelper {
	code, err := cuvenenroll.DeriveCode(vector(t, "codeSecret"))
	if err != nil {
		t.Fatal(err)
	}
	return &fakeHelper{code: code, serverPriv: vector(t, "serverPrivateKey"), devices: make(map[string]cuvenenroll.Registration)}
}

func (h *fakeHelper) Enroll(ctx context.Context, req cuvenenroll.HelperRequest) (cuvenenroll.HelperResponse, error) {
	h.calls.Add(1)
	h.mu.Lock()
	block := h.block
	h.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return cuvenenroll.HelperResponse{}, ctx.Err()
		}
	}
	dh, err := cuvenenroll.DH(h.serverPriv, req.DK)
	if err != nil {
		return cuvenenroll.HelperResponse{Error: cuvenenroll.ErrBadRequest}, nil
	}
	proofKey, sealKey, err := cuvenenroll.SessionKeys(dh, h.code.EnrollKey)
	if err != nil || req.KID != h.code.KID || !cuvenenroll.VerifyProof(proofKey, req.KID, req.X, req.DK, req.Model, req.Proof) {
		return cuvenenroll.HelperResponse{Error: cuvenenroll.ErrBadProof}, nil
	}
	h.mu.Lock()
	registration, known := h.devices[string(req.DK)]
	if !known {
		n := len(h.devices) + 1
		psk, rk := make([]byte, 32), make([]byte, 32)
		rand.Read(psk)
		rand.Read(rk)
		registration = cuvenenroll.Registration{
			Name: fmt.Sprintf("home.%d", n),
			Addresses: []netip.Prefix{
				netip.MustParsePrefix(fmt.Sprintf("10.66.66.%d/32", n+2)),
				netip.MustParsePrefix(fmt.Sprintf("fd66:66::%d/128", n+2)),
			},
			PresharedKey: psk, RelayKey: rk,
		}
		h.devices[string(req.DK)] = registration
		h.relayKeys = append(h.relayKeys, rk)
	}
	h.mu.Unlock()
	sealed, err := cuvenenroll.Seal(sealKey, req.KID, req.X, req.DK, registration, rand.Reader)
	if err != nil {
		return cuvenenroll.HelperResponse{}, err
	}
	return cuvenenroll.HelperResponse{OK: true, New: !known, Sealed: sealed}, nil
}

// interceptor answers or aborts chosen requests before the router does.
type interceptor struct {
	router *cuvenenroll.Router
	// post decides a POST: true when it answered or aborted it. It is
	// guarded by mu.
	post     func(w http.ResponseWriter, r *http.Request, n int) bool
	gets     atomic.Int32
	posts    atomic.Int32
	mu       sync.Mutex
	remotes  map[string]bool // Client addresses of route requests.
	tcpConns atomic.Int32
}

func (i *interceptor) ServeRoute(w http.ResponseWriter, r *http.Request) bool {
	i.mu.Lock()
	i.remotes[r.RemoteAddr] = true
	i.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		i.gets.Add(1)
	case http.MethodPost:
		n := int(i.posts.Add(1))
		i.mu.Lock()
		post := i.post
		i.mu.Unlock()
		if post != nil && post(w, r, n) {
			return true
		}
	}
	return i.router.ServeRoute(w, r)
}

// setPost replaces the POST hook.
func (i *interceptor) setPost(post func(w http.ResponseWriter, r *http.Request, n int) bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.post = post
}

func (i *interceptor) connections() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.remotes)
}

// countingListener counts accepted TCP connections.
type countingListener struct {
	net.Listener
	accepted *atomic.Int32
}

func (l countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

type relayFixture struct {
	addr   netip.AddrPort
	pin    []byte
	helper *fakeHelper
	routes *interceptor
	ring   *cuventransport.KeyRing
}

func selfSigned(t testing.TB) (tls.Certificate, []byte, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"relay.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	pin := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin[:], pool
}

// startRelay serves an HTTPS relay with the vector's code on 127.0.0.1,
// UDP and TCP on one port.
func startRelay(t *testing.T) *relayFixture {
	t.Helper()
	f := &relayFixture{helper: newFakeHelper(t)}
	var err error
	if f.ring, err = cuventransport.NewKeyRing(nil); err != nil {
		t.Fatal(err)
	}
	router, err := cuvenenroll.NewRouter([][]byte{f.helper.code.RelayKey}, cuvenenroll.RouterOptions{
		Helper: f.helper,
		Reload: func() error {
			f.helper.mu.Lock()
			keys := append([][]byte(nil), f.helper.relayKeys...)
			f.helper.mu.Unlock()
			_, _, err := f.ring.Replace(keys)
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.routes = &interceptor{router: router, remotes: make(map[string]bool)}
	cert, pin, pool := selfSigned(t)
	f.pin = pin
	oldRoots := roots
	roots = pool
	t.Cleanup(func() { roots = oldRoots })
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
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, countingListener{tcp, &f.routes.tcpConns}, config, config,
			cuventransport.RelayConfig{KeyRing: f.ring, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort()},
			cuventransport.HTTPS3Options{Routes: f.routes})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("relay did not stop")
		}
	})
	return f
}

// params returns the parameters of a new device for the relay.
func (f *relayFixture) params(t testing.TB, transport Transport) Params {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := cuvenenroll.DH(private.Bytes(), vector(t, "serverPublicKey"))
	if err != nil {
		t.Fatal(err)
	}
	proofKey, sealKey, err := cuvenenroll.SessionKeys(dh, f.helper.code.EnrollKey)
	if err != nil {
		t.Fatal(err)
	}
	return Params{
		Host: f.addr.Addr(), Port: f.addr.Port(), Pin: f.pin, CodeRelayKey: f.helper.code.RelayKey,
		DevicePublicKey: private.PublicKey().Bytes(), ProofKey: proofKey, SealKey: sealKey, Model: "iPhone", Transport: transport,
	}
}

func errorCode(err error) cuvenenroll.ErrorCode {
	var enrollErr *cuvenenroll.Error
	if errors.As(err, &enrollErr) {
		return enrollErr.Code
	}
	return ""
}

// The client registers over QUIC and over TCP, and a repeat is idempotent.
func TestEnrollAgainstRelay(t *testing.T) {
	f := startRelay(t)
	for _, transport := range []Transport{TransportQUIC, TransportTCP, TransportAuto} {
		tcpBefore := f.routes.tcpConns.Load()
		p := f.params(t, transport)
		result, err := Enroll(t.Context(), p)
		if err != nil || !result.New || len(result.Registration.Addresses) != 2 || len(result.Registration.RelayKey) != 32 {
			t.Fatalf("transport %d: %+v, %v", transport, result, err)
		}
		again, err := Enroll(t.Context(), p)
		if err != nil || again.New || again.Registration.Name != result.Registration.Name {
			t.Fatalf("transport %d repeat: %+v, %v", transport, again, err)
		}
		if usedTCP := f.routes.tcpConns.Load() != tcpBefore; usedTCP != (transport == TransportTCP) {
			t.Fatalf("transport %d used TCP: %v", transport, usedTCP)
		}
	}
	// sni with system roots (here the test's pool) instead of a pin.
	p := f.params(t, TransportTCP)
	p.Pin, p.ServerName = nil, "relay.test"
	if _, err := Enroll(t.Context(), p); err != nil {
		t.Fatalf("sni over TCP: %v", err)
	}
	p.Transport = TransportQUIC
	if _, err := Enroll(t.Context(), p); err != nil {
		t.Fatalf("sni over QUIC: %v", err)
	}
	p.ServerName = "other.test"
	if _, err := Enroll(t.Context(), p); errorCode(err) != cuvenenroll.ErrTLS {
		t.Fatalf("wrong name: %v", err)
	}
}

// A relay that answers the hello with 200 {"v":1} never gets the POST (C A4).
func TestEnrollRequiresVerifiedHello(t *testing.T) {
	cert, pin, _ := selfSigned(t)
	var posts, gets atomic.Int32
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				posts.Add(1)
			} else {
				gets.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"v":1}`))
		}),
	}
	go server.Serve(udp)
	t.Cleanup(func() { server.Close(); udp.Close() })
	f := &relayFixture{helper: newFakeHelper(t), pin: pin, addr: udp.LocalAddr().(*net.UDPAddr).AddrPort()}
	_, err = Enroll(t.Context(), f.params(t, TransportQUIC))
	if errorCode(err) != cuvenenroll.ErrNotFound || posts.Load() != 0 || gets.Load() != 1 {
		t.Fatalf("error %v, %d GETs, %d POSTs", err, gets.Load(), posts.Load())
	}
}

// After 503 the client retries on a new connection with a new hello.
func TestEnrollRetriesBusy(t *testing.T) {
	f := startRelay(t)
	f.routes.setPost(func(w http.ResponseWriter, r *http.Request, n int) bool {
		if n > 1 {
			return false
		}
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"v":1,"error":"busy"}`))
		return true
	})
	start := time.Now()
	result, err := Enroll(t.Context(), f.params(t, TransportQUIC))
	if err != nil || !result.New {
		t.Fatalf("%+v, %v", result, err)
	}
	if time.Since(start) < time.Second || f.routes.gets.Load() != 2 || f.routes.posts.Load() != 2 || f.routes.connections() != 2 {
		t.Fatalf("%v, %d hellos, %d POSTs on %d connections", time.Since(start), f.routes.gets.Load(), f.routes.posts.Load(),
			f.routes.connections())
	}
	// At most two such retries; Retry-After above 10 s is final.
	f.routes.setPost(func(w http.ResponseWriter, r *http.Request, n int) bool {
		w.Header().Set("Retry-After", "11")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"v":1,"error":"rate_limited"}`))
		return true
	})
	_, err = Enroll(t.Context(), f.params(t, TransportQUIC))
	if enrollErr, ok := err.(*cuvenenroll.Error); !ok || enrollErr.Code != cuvenenroll.ErrRateLimited || enrollErr.RetryAfter != 11*time.Second {
		t.Fatalf("long Retry-After: %v", err)
	}
	posts := f.routes.posts.Load()
	f.routes.setPost(func(w http.ResponseWriter, r *http.Request, n int) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"v":1,"error":"busy"}`))
		return true
	})
	if _, err := Enroll(t.Context(), f.params(t, TransportQUIC)); errorCode(err) != cuvenenroll.ErrBusy || f.routes.posts.Load()-posts != 3 {
		t.Fatalf("busy: %v after %d POSTs", err, f.routes.posts.Load()-posts)
	}
	// A status that does not match the code is a protocol error.
	f.routes.setPost(func(w http.ResponseWriter, r *http.Request, n int) bool {
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"v":1,"error":"busy"}`))
		return true
	})
	if _, err := Enroll(t.Context(), f.params(t, TransportQUIC)); errorCode(err) != cuvenenroll.ErrProtocol {
		t.Fatalf("mismatched status: %v", err)
	}
}

// A network error after a verified hello is retried once, at once (C A7).
func TestEnrollRetriesNetworkErrorOnce(t *testing.T) {
	f := startRelay(t)
	f.routes.setPost(func(w http.ResponseWriter, r *http.Request, n int) bool {
		if n > 1 {
			return false
		}
		panic(http.ErrAbortHandler)
	})
	result, err := Enroll(t.Context(), f.params(t, TransportQUIC))
	if err != nil || !result.New || f.routes.gets.Load() != 2 || f.routes.connections() != 2 {
		t.Fatalf("%+v, %v, %d hellos", result, err, f.routes.gets.Load())
	}
	posts := f.routes.posts.Load()
	f.routes.setPost(func(w http.ResponseWriter, r *http.Request, n int) bool { panic(http.ErrAbortHandler) })
	if _, err := Enroll(t.Context(), f.params(t, TransportQUIC)); errorCode(err) != cuvenenroll.ErrNetwork || f.routes.posts.Load()-posts != 2 {
		t.Fatalf("second network error: %v after %d POSTs", err, f.routes.posts.Load()-posts)
	}
}

// A pin mismatch ends the registration: no retry and no TCP fallback.
func TestEnrollPinMismatch(t *testing.T) {
	f := startRelay(t)
	for _, transport := range []Transport{TransportAuto, TransportTCP} {
		p := f.params(t, transport)
		p.Pin = make([]byte, 32)
		p.Pin[0] = 1
		tcp := f.routes.tcpConns.Load()
		start := time.Now()
		_, err := Enroll(t.Context(), p)
		if errorCode(err) != cuvenenroll.ErrPinMismatch || time.Since(start) > 3*time.Second {
			t.Fatalf("transport %d: %v after %v", transport, err, time.Since(start))
		}
		want := int32(0) // Auto: no TCP fallback after a pin mismatch over QUIC.
		if transport == TransportTCP {
			want = 1
		}
		if got := f.routes.tcpConns.Load() - tcp; got != want {
			t.Fatalf("transport %d: %d TCP connections, want %d", transport, got, want)
		}
	}
	if f.routes.gets.Load() != 0 {
		t.Fatal("a hello was sent to a relay with the wrong certificate")
	}
}

// Cancelling the context returns cancelled.
func TestEnrollCancel(t *testing.T) {
	f := startRelay(t)
	block := make(chan struct{})
	f.helper.mu.Lock()
	f.helper.block = block
	f.helper.mu.Unlock()
	defer close(block)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		for f.helper.calls.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
	}()
	if _, err := Enroll(ctx, f.params(t, TransportQUIC)); errorCode(err) != cuvenenroll.ErrCancelled {
		t.Fatalf("error %v", err)
	}
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := Enroll(cancelled, f.params(t, TransportAuto)); errorCode(err) != cuvenenroll.ErrCancelled {
		t.Fatalf("cancelled before: %v", err)
	}
}

// A revoked code's hello is final.
func TestEnrollRevokedCode(t *testing.T) {
	f := startRelay(t)
	if err := f.routes.router.Replace(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(t.Context(), f.params(t, TransportQUIC)); errorCode(err) != cuvenenroll.ErrRevoked || f.routes.posts.Load() != 0 {
		t.Fatalf("error %v", err)
	}
}

// Nothing listens: a network error or a timeout, never a hang.
func TestEnrollUnreachable(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	listener.Close()
	f := &relayFixture{helper: newFakeHelper(t), pin: make([]byte, 32), addr: addr}
	if _, err := Enroll(t.Context(), f.params(t, TransportTCP)); errorCode(err) != cuvenenroll.ErrNetwork {
		t.Fatalf("refused: %v", err)
	}
}

func TestValidParams(t *testing.T) {
	f := &relayFixture{helper: newFakeHelper(t), pin: make([]byte, 32), addr: netip.MustParseAddrPort("127.0.0.1:443")}
	if !validParams(f.params(t, TransportAuto)) {
		t.Fatal("valid parameters refused")
	}
	for name, change := range map[string]func(*Params){
		"no host":     func(p *Params) { p.Host = netip.Addr{} },
		"port 0":      func(p *Params) { p.Port = 0 },
		"no sni, pin": func(p *Params) { p.Pin = nil },
		"short pin":   func(p *Params) { p.Pin = p.Pin[:31] },
		"bad sni":     func(p *Params) { p.ServerName = "Relay.Example" },
		"short key":   func(p *Params) { p.ProofKey = p.ProofKey[:31] },
		"zero key":    func(p *Params) { p.SealKey = make([]byte, 32) },
		"top bit":     func(p *Params) { p.DevicePublicKey = append(p.DevicePublicKey[:31:31], 0x80) },
		"model":       func(p *Params) { p.Model = "Android" },
	} {
		p := f.params(t, TransportAuto)
		change(&p)
		if validParams(p) {
			t.Errorf("%s: accepted", name)
		}
		if _, err := Enroll(t.Context(), p); errorCode(err) != cuvenenroll.ErrProtocol {
			t.Errorf("%s: %v", name, err)
		}
	}
}
