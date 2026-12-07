package romeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// h2Server is a local TLS 1.3 server whose HTTP/2 handler answers CONNECT with 200 and echoes the body.
type h2Server struct {
	addr netip.AddrPort
	pin  []byte
}

func startH2Server(t *testing.T, alpn []string, curves []tls.CurveID) *h2Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay.test"},
		DNSNames: []string{"relay.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(der)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: alpn, CurvePreferences: curves,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				w.(http.Flusher).Flush()
			}
			if err != nil {
				return
			}
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil || tc.ConnectionState().NegotiatedProtocol != "h2" {
					tc.Close()
					return
				}
				(&http2.Server{}).ServeConn(tc, &http2.ServeConnOpts{Handler: handler})
			}()
		}
	}()
	return &h2Server{addr: l.Addr().(*net.TCPAddr).AddrPort(), pin: pin[:]}
}

func (s *h2Server) config(persona bool) *Config {
	return &Config{Link: rome.Link{Hosts: []netip.Addr{s.addr.Addr()}, Port: s.addr.Port(), SNI: "relay.test", Pin: s.pin},
		Persona: persona}
}

func connectRequest() *http.Request {
	target := "198.51.100.7:443"
	return &http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Host: target},
		Header: http.Header{"Authorization": {"test"}}}
}

// TestCarrierTDial: carrier T against a local h2 server, with crypto/tls and with the TLS persona: the CONNECT
// stream carries bytes both ways, the exporter works, datagrams are refused, and Close ends Done.
func TestCarrierTDial(t *testing.T) {
	s := startH2Server(t, []string{"h2", "http/1.1"}, []tls.CurveID{tls.X25519MLKEM768})
	for _, persona := range []bool{false, true} {
		t.Run(map[bool]string{false: "crypto/tls", true: "persona"}[persona], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			c, err := dialCarrier(ctx, s.config(persona), CarrierT, s.addr, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.Kind() != CarrierT || c.ServerName() != "relay.test" || c.Early() || c.ServerH3Settings() != nil {
				t.Fatalf("carrier %v %q early %v", c.Kind(), c.ServerName(), c.Early())
			}
			select {
			case <-c.HandshakeComplete():
			default:
				t.Fatal("handshake not complete")
			}
			if k, err := c.Exporter()("EXPORTER-test", nil, 32); err != nil || len(k) != 32 {
				t.Fatalf("exporter: %v", err)
			}
			str, err := c.Open(ctx, connectRequest())
			if err != nil {
				t.Fatal(err)
			}
			// Optimistic data: written before the response.
			if _, err := str.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			rsp, err := str.Response(ctx)
			if err != nil || rsp.StatusCode != http.StatusOK {
				t.Fatalf("response %v, %v", rsp, err)
			}
			got := make([]byte, 5)
			if _, err := io.ReadFull(str, got); err != nil || string(got) != "hello" {
				t.Fatalf("echo %q, %v", got, err)
			}
			if err := str.SendDatagram([]byte("x")); !errors.Is(err, ErrNoDatagrams) || str.MaxDatagramPayload() != 0 {
				t.Fatalf("datagram: %v", err)
			}
			str.RaiseReceiveWindow(1 << 20)
			if err := str.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(str); err != nil {
				t.Fatalf("read to the end after CloseWrite: %v", err)
			}
			// A reset stream fails its reads at once.
			str2, err := c.Open(ctx, connectRequest())
			if err != nil {
				t.Fatal(err)
			}
			str2.Reset()
			if _, err := str2.Read(make([]byte, 1)); err == nil {
				t.Fatal("read after Reset succeeded")
			}
			_ = c.Close()
			select {
			case <-c.Done():
			case <-time.After(time.Second):
				t.Fatal("Done not closed")
			}
			if _, err := c.Open(ctx, connectRequest()); err == nil {
				t.Fatal("Open after Close succeeded")
			}
		})
	}
}

// TestCarrierTRefuses: a server without X25519MLKEM768, one that speaks only HTTP/1.1, and a certificate that
// does not match the pin are all refused.
func TestCarrierTRefuses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	classic := startH2Server(t, []string{"h2"}, []tls.CurveID{tls.X25519})
	if _, err := dialCarrier(ctx, classic.config(false), CarrierT, classic.addr, nil, nil); err == nil {
		t.Fatal("dialed a server without X25519MLKEM768")
	}
	// The persona's Chrome hello also offers X25519, so the handshake completes: dialT's own check must refuse it
	// (R3: the only guard on this path).
	if _, err := dialCarrier(ctx, classic.config(true), CarrierT, classic.addr, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "X25519MLKEM768") {
		t.Fatalf("persona against an X25519-only server: %v", err)
	}
	h1 := startH2Server(t, []string{"http/1.1"}, []tls.CurveID{tls.X25519MLKEM768})
	if _, err := dialCarrier(ctx, h1.config(false), CarrierT, h1.addr, nil, nil); err == nil {
		t.Fatal("dialed an HTTP/1.1-only server")
	}
	good := startH2Server(t, []string{"h2"}, []tls.CurveID{tls.X25519MLKEM768})
	for _, persona := range []bool{false, true} {
		cfg := good.config(persona)
		cfg.Link.Pin = make([]byte, 32)
		if _, err := dialCarrier(ctx, cfg, CarrierT, good.addr, nil, nil); err == nil {
			t.Fatalf("persona %v: dialed past a wrong pin", persona)
		}
	}
}

// A stream outlives the context it was opened with (agile's regression test for 539c116a): x/net/http2 resets a
// stream when its request's context ends, so before the fix the write or the read got RST_STREAM CANCEL.
func TestCarrierTStreamOutlivesOpenContext(t *testing.T) {
	s := startH2Server(t, []string{"h2"}, []tls.CurveID{tls.X25519MLKEM768})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := dialCarrier(ctx, s.config(false), CarrierT, s.addr, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	openCtx, openCancel := context.WithCancel(ctx)
	str, err := c.Open(openCtx, connectRequest())
	if err != nil {
		t.Fatal(err)
	}
	if rsp, err := str.Response(ctx); err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("response %v, %v", rsp, err)
	}
	openCancel()
	time.Sleep(50 * time.Millisecond)
	if _, err := str.Write([]byte("after")); err != nil {
		t.Fatalf("write after the open's context ended: %v", err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(str, got); err != nil || string(got) != "after" {
		t.Fatalf("echo after the open's context ended: %q, %v", got, err)
	}
}

// Review A/B: Reset never blocks its caller, even on a live stream whose response arrived (closing the response body
// with a live request context waits on the stream in x/net/http2). Flows reset old-connection streams from install
// and end(); a blocked Reset there stalls the session.
func TestCarrierTResetDoesNotBlock(t *testing.T) {
	s := startH2Server(t, []string{"h2"}, []tls.CurveID{tls.X25519MLKEM768})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := dialCarrier(ctx, s.config(false), CarrierT, s.addr, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	str, err := c.Open(ctx, connectRequest())
	if err != nil {
		t.Fatal(err)
	}
	if rsp, err := str.Response(ctx); err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("response %v, %v", rsp, err)
	}
	done := make(chan struct{})
	go func() { str.Reset(); close(done) }()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Reset blocked its caller")
	}
	if _, err := str.Write([]byte("x")); err == nil {
		t.Fatal("a write after Reset succeeded")
	}
}

// keyRecorder is a session cache that records the keys it is asked for.
type keyRecorder struct {
	tls.ClientSessionCache
	mu   sync.Mutex
	keys []string
}

func (k *keyRecorder) Get(key string) (*tls.ClientSessionState, bool) {
	k.mu.Lock()
	k.keys = append(k.keys, key)
	k.mu.Unlock()
	return k.ClientSessionCache.Get(key)
}

// Review P: carrier T keeps its TLS sessions under its own key, so a T session never replaces carrier Q's
// 0-RTT-capable one for the same SNI.
func TestCarrierTSessionKeySeparate(t *testing.T) {
	s := startH2Server(t, []string{"h2"}, []tls.CurveID{tls.X25519MLKEM768})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	rec := &keyRecorder{ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	cfg := s.config(false)
	c, err := dialCarrier(ctx, cfg, CarrierT, s.addr, rec, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.keys) == 0 {
		t.Fatal("carrier T did not consult the session cache")
	}
	for _, k := range rec.keys {
		if k == cfg.Link.SNI || k == strings.ToLower(cfg.Link.SNI) {
			t.Fatalf("carrier T uses carrier Q's session key %q", k)
		}
	}
}
