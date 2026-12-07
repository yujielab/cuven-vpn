package doh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

var (
	server4 = netip.MustParseAddr("192.0.2.1")
	server6 = netip.MustParseAddr("2001:db8::1")
	dead4   = netip.MustParseAddr("192.0.2.9")
)

type testCert struct {
	pool *x509.CertPool
	cert tls.Certificate
}

var (
	certOnce sync.Once
	certVal  testCert
)

func newCert(t testing.TB) testCert {
	certOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dns.test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			DNSNames: []string{"dns.test"}, IPAddresses: []net.IP{server4.AsSlice(), server6.AsSlice()},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true, IsCA: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		certVal = testCert{pool: pool, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}
	})
	return certVal
}

// dohServer is an RFC 8484 server on the peer, built from net/http (a reference implementation, not ours).
type dohServer struct {
	handler  atomic.Pointer[http.HandlerFunc]
	requests atomic.Int64
	conns    atomic.Int64
	srv      *http.Server
}

// answer turns a query into a distinguishable answer: the QR bit set and the query appended (so sizes vary).
func answer(q []byte) []byte {
	a := append([]byte(nil), q...)
	if len(a) > 2 {
		a[2] |= 0x80
	}
	return a
}

func startServer(t testing.TB, peer *tunneltest.Peer, addrs []netip.Addr, tlsConfig *tls.Config) *dohServer {
	t.Helper()
	s := &dohServer{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" ||
			r.Header.Get("Accept") != "application/dns-message" || r.ProtoMajor != 2 || r.URL.Path != "/dns-query" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answer(body))
	})
	s.handler.Store(&h)
	if tlsConfig == nil {
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{newCert(t).cert}}
	}
	http1Only := len(tlsConfig.NextProtos) == 1 && tlsConfig.NextProtos[0] == "http/1.1"
	if tlsConfig.NextProtos == nil {
		tlsConfig.NextProtos = []string{"h2"}
	}
	s.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.requests.Add(1)
			(*s.handler.Load())(w, r)
		}),
		TLSConfig: tlsConfig,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				s.conns.Add(1)
			}
		},
	}
	if http1Only {
		s.srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	}
	for _, addr := range addrs {
		l := peer.ListenTCP(t, netip.AddrPortFrom(addr, 443))
		go func() { _ = s.srv.ServeTLS(l, "", "") }()
	}
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

func (s *dohServer) set(h http.HandlerFunc) { s.handler.Store(&h) }

func newClient(t testing.TB, bootstrap ...netip.Addr) (*Client, *tunneltest.Peer, *dohServer) {
	t.Helper()
	stack, peer := tunneltest.Pair(t, server4, server6, dead4)
	srv := startServer(t, peer, []netip.Addr{server4, server6}, nil)
	c, err := New(Config{URL: "https://dns.test/dns-query", Bootstrap: bootstrap, Stack: stack, RootCAs: newCert(t).pool})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, peer, srv
}

func query(id uint16, size int) []byte {
	q := make([]byte, max(size, 12))
	q[0], q[1] = byte(id>>8), byte(id)
	for i := 12; i < len(q); i++ {
		q[i] = byte(i)
	}
	return q
}

func TestExchange(t *testing.T) {
	for _, addr := range []netip.Addr{server4, server6} {
		c, peer, _ := newClient(t, addr)
		out := make([]byte, MaxMessage)
		q := query(7, 128)
		a, err := c.Exchange(context.Background(), q, out)
		n := len(a)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if want := answer(q); string(a[:n]) != string(want) {
			t.Fatalf("%s: answer differs", addr)
		}
		if peer.ToDevice.Load() != 0 {
			t.Errorf("%s: %d packets of the server reached the device", addr, peer.ToDevice.Load())
		}
		// F7: the group the connection negotiated (the client prefers the post-quantum hybrid).
		if kx := c.Stats().KeyExchange; kx != "X25519MLKEM768" || c.KeyExchange() != kx {
			t.Errorf("%s: key exchange %q", addr, kx)
		}
	}
}

// TestExchangeConcurrent: 64 queries in flight share one connection, and each gets its own answer.
func TestExchangeConcurrent(t *testing.T) {
	c, _, srv := newClient(t, server4)
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := make([]byte, MaxMessage)
			q := query(uint16(i), 20+i*37)
			a, err := c.Exchange(context.Background(), q, out)
			n := len(a)
			if err != nil || string(out[:n]) != string(answer(q)) {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d exchanges failed", bad.Load())
	}
	if got := srv.conns.Load(); got != 1 {
		t.Errorf("%d connections, want 1", got)
	}
}

// TestExchangeLarge: an answer spanning several DATA frames, and the largest DNS message.
func TestExchangeLarge(t *testing.T) {
	c, _, srv := newClient(t, server4)
	srv.set(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(make([]byte, MaxMessage))
	})
	out := make([]byte, MaxMessage)
	for range 20 { // well past the default connection window
		a, err := c.Exchange(context.Background(), query(1, 40), out)
		if err != nil || len(a) != MaxMessage {
			t.Fatalf("n=%d err=%v", len(a), err)
		}
	}
	srv.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(make([]byte, MaxMessage+1))
	})
	if _, err := c.Exchange(context.Background(), query(1, 40), out); !errors.Is(err, errTooLarge) {
		t.Fatalf("an answer above the limit: %v", err)
	}
	// The session survives a refused answer.
	srv.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write([]byte("ok"))
	})
	if a, err := c.Exchange(context.Background(), query(1, 40), make([]byte, 0, 1)); err != nil || string(a) != "ok" {
		t.Fatalf("after a refused answer: %q %v", a, err)
	}
}

func TestExchangeRefusesNonDNS(t *testing.T) {
	c, _, srv := newClient(t, server4)
	out := make([]byte, MaxMessage)
	srv.set(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) })
	var status *StatusError
	if _, err := c.Exchange(context.Background(), query(1, 30), out); !errors.As(err, &status) || status.Status != 403 {
		t.Fatalf("403: %v", err)
	}
	srv.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>"))
	})
	if _, err := c.Exchange(context.Background(), query(1, 30), out); !errors.As(err, &status) {
		t.Fatalf("wrong content type: %v", err)
	}
}

func TestExchangeTimeout(t *testing.T) {
	stack, peer := tunneltest.Pair(t, server4)
	srv := startServer(t, peer, []netip.Addr{server4}, nil)
	release := make(chan struct{})
	defer close(release)
	srv.set(func(w http.ResponseWriter, r *http.Request) { <-release })
	c, err := New(Config{URL: "https://dns.test/dns-query", Bootstrap: []netip.Addr{server4}, Stack: stack,
		RootCAs: newCert(t).pool, Timeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	if _, err := c.Exchange(context.Background(), query(1, 30), make([]byte, MaxMessage)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("took %v", took)
	}
}

// TestExchangeReconnects: a closed connection is replaced, resuming the TLS session; a dead bootstrap address is
// skipped.
func TestExchangeReconnects(t *testing.T) {
	c, _, srv := newClient(t, dead4, server4)
	out := make([]byte, MaxMessage)
	if _, err := c.Exchange(context.Background(), query(1, 30), out); err != nil {
		t.Fatal(err)
	}
	c.Reset()
	if _, err := c.Exchange(context.Background(), query(2, 30), out); err != nil {
		t.Fatal(err)
	}
	// Server-side close of every connection: the next exchange retries on a new one.
	srv.srv.SetKeepAlivesEnabled(false)
	if _, err := c.Exchange(context.Background(), query(3, 30), out); err != nil {
		t.Fatal(err)
	}
	st := c.Stats()
	if st.Resumed == 0 {
		t.Errorf("no resumption: %+v", st)
	}
	if st.DialFailures == 0 {
		t.Errorf("the dead address was not tried first: %+v", st)
	}
}

func TestClientRefusesWeakServers(t *testing.T) {
	for name, cfg := range map[string]*tls.Config{
		"TLS 1.2 only": {Certificates: []tls.Certificate{newCert(t).cert}, MaxVersion: tls.VersionTLS12},
		"HTTP/1.1":     {Certificates: []tls.Certificate{newCert(t).cert}, NextProtos: []string{"http/1.1"}},
	} {
		stack, peer := tunneltest.Pair(t, server4)
		startServer(t, peer, []netip.Addr{server4}, cfg)
		c, err := New(Config{URL: "https://dns.test/dns-query", Bootstrap: []netip.Addr{server4}, Stack: stack, RootCAs: newCert(t).pool})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exchange(context.Background(), query(1, 30), make([]byte, MaxMessage)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		c.Close()
	}
	// An untrusted certificate (the system store does not hold the test CA).
	stack, peer := tunneltest.Pair(t, server4)
	startServer(t, peer, []netip.Addr{server4}, nil)
	c, err := New(Config{URL: "https://dns.test/dns-query", Bootstrap: []netip.Addr{server4}, Stack: stack})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Exchange(context.Background(), query(1, 30), make([]byte, MaxMessage)); err == nil {
		t.Error("untrusted certificate accepted")
	}
}

func TestParseURL(t *testing.T) {
	good := map[string]Endpoint{
		"https://cloudflare-dns.com/dns-query": {Host: "cloudflare-dns.com", Port: 443, Path: "/dns-query"},
		"https://dns.google":                   {Host: "dns.google", Port: 443, Path: "/dns-query"},
		"https://[2001:db8::1]:8443/q":         {Host: "2001:db8::1", Port: 8443, Path: "/q"},
		"https://DNS.Quad9.net/dns-query":      {Host: "dns.quad9.net", Port: 443, Path: "/dns-query"},
	}
	for raw, want := range good {
		got, err := ParseURL(raw)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", raw, got, err)
		}
	}
	for _, raw := range []string{"http://x/dns-query", "https://u@x/q", "https://x/q?dns=1", "https:///q", "https://x:0/q", "https://x/q{?dns}", "ftp://x"} {
		if _, err := ParseURL(raw); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
	if (Endpoint{Host: "2001:db8::1", Port: 8443}).authority() != "[2001:db8::1]:8443" {
		t.Error("authority of an IPv6 literal")
	}
}

func TestNewRefuses(t *testing.T) {
	stack, _ := tunneltest.Pair(t, server4)
	if _, err := New(Config{URL: "https://dns.test/q", Stack: stack}); err == nil {
		t.Error("no bootstrap accepted")
	}
	if _, err := New(Config{URL: "https://dns.test/q", Bootstrap: []netip.Addr{server4}}); err == nil {
		t.Error("no stack accepted")
	}
	if c, err := New(Config{URL: "https://192.0.2.1/q", Stack: stack}); err != nil {
		t.Errorf("an IP literal host needs no bootstrap: %v", err)
	} else {
		c.Close()
	}
}
