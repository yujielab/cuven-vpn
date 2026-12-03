//go:build cuvenstageb

package chrometls

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"testing"

	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/third_party/cuventls"
)

func stageBConfig(t *testing.T) *cuventls.Config {
	p, err := persona.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return &cuventls.Config{
		ServerName:         "relay.test",
		InsecureSkipVerify: true,
		MinVersion:         cuventls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
		CurvePreferences:   []cuventls.CurveID{cuventls.X25519MLKEM768, cuventls.X25519, cuventls.CurveP256, cuventls.CurveP384},
		HelloTemplate:      TemplateFor(&p.TCP, cryptoRandom),
	}
}

// TestStageBHelloMatchesHelloChrome133 compares Cuven's own TLS stack
// wearing the built-in persona with uTLS's HelloChrome_133: the same cipher
// suites, extension set and bodies (random parts normalized), GREASE at both
// ends, shuffled order, GREASE-ECH of the same lengths.
func TestStageBHelloMatchesHelloChrome133(t *testing.T) {
	oursECH, chromeECH := map[int]bool{}, map[int]bool{}
	first := map[uint16]bool{}
	for range 60 {
		ours := rawHello(t, func(conn net.Conn) { cuventls.Client(conn, stageBConfig(t)).HandshakeContext(t.Context()) })
		chrome := rawHello(t, func(conn net.Conn) {
			utls.UClient(conn, &utls.Config{ServerName: "relay.test"}, utls.HelloChrome_133).HandshakeContext(t.Context())
		})
		if !slices.Equal(ours.suites, chrome.suites) {
			t.Fatalf("cipher suites %x, HelloChrome_133 %x", ours.suites, chrome.suites)
		}
		if ours.greaseExts != chrome.greaseExts {
			t.Fatalf("GREASE extensions: ours %d, Chrome %d", ours.greaseExts, chrome.greaseExts)
		}
		for kind, data := range chrome.extensions {
			if got, ok := ours.extensions[kind]; !ok || !bytes.Equal(got, data) {
				t.Fatalf("extension %#x: %x, HelloChrome_133 %x", kind, got, data)
			}
		}
		for kind := range ours.extensions {
			if _, ok := chrome.extensions[kind]; !ok {
				t.Fatalf("extension %#x not in HelloChrome_133", kind)
			}
		}
		if !isGrease(ours.order[0]) || !isGrease(ours.order[len(ours.order)-1]) {
			t.Fatalf("GREASE not at both ends: %x", ours.order)
		}
		first[ours.order[1]] = true
		oursECH[ours.echLength] = true
		chromeECH[chrome.echLength] = true
	}
	if len(first) < 5 {
		t.Fatal("extension order not shuffled")
	}
	for l := range oursECH {
		if !chromeECH[l] {
			t.Fatalf("GREASE-ECH length %d not among Chrome's %v", l, chromeECH)
		}
	}
}

// TestStageBHandshake runs the template against crypto/tls: TLS 1.3, ALPN h2,
// the exporter equal on both ends.
func TestStageBHandshake(t *testing.T) {
	config, _, _ := newServerTLS(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveEKM(c)
		}
	}()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg := stageBConfig(t)
	cfg.ClientSessionCache = cuventls.NewLRUClientSessionCache(4)
	c := cuventls.Client(conn, cfg)
	if err := c.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := c.ConnectionState()
	if s.Version != cuventls.VersionTLS13 || s.NegotiatedProtocol != "h2" || s.CurveID != cuventls.X25519MLKEM768 {
		t.Fatalf("state %x %q %v", s.Version, s.NegotiatedProtocol, s.CurveID)
	}
	ekm, err := s.ExportKeyingMaterial(testLabel, nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	theirs := make([]byte, 32)
	if _, err := io.ReadFull(c, theirs); err != nil || !bytes.Equal(ekm, theirs) {
		t.Fatalf("exporter %x, server %x (%v)", ekm, theirs, err)
	}
	c.Close()
	// A second connection resumes with the template (PSK last, binders right).
	conn, err = net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	again := cuventls.Client(conn, cfg)
	if err := again.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if !again.ConnectionState().DidResume {
		t.Fatal("did not resume")
	}
}

func serveEKM(c net.Conn) {
	defer c.Close()
	tc := c.(*tls.Conn)
	if tc.Handshake() != nil {
		return
	}
	state := tc.ConnectionState()
	ekm, _ := state.ExportKeyingMaterial(testLabel, nil, 32)
	tc.Write(ekm)
	io.Copy(io.Discard, tc)
}

// TestStageBClientRandom checks cuventls's ClientRandom with the template:
// fresh and resumed, the hello the server reads carries the hook's random
// over that very hello (random zeroed, before the binders).
func TestStageBClientRandom(t *testing.T) {
	config, _, _ := newServerTLS(t)
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tap := &tapListener{Listener: inner}
	ln := tls.NewListener(tap, config)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveEKM(c)
		}
	}()
	cfg := stageBConfig(t)
	cfg.ClientSessionCache = cuventls.NewLRUClientSessionCache(4)
	var seen [][]byte
	cfg.ClientRandom = func(transcript []byte) ([]byte, error) {
		prime, err := helloPrime(transcript)
		if err != nil {
			return nil, err
		}
		seen = append(seen, prime)
		return tokenOf(prime), nil
	}
	for i, wantResume := range []bool{false, true} {
		conn, err := net.Dial("tcp4", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c := cuventls.Client(conn, cfg)
		if err := c.HandshakeContext(t.Context()); err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
		var b [32]byte
		io.ReadFull(c, b[:])
		if c.ConnectionState().DidResume != wantResume {
			t.Fatalf("handshake %d: resumed %v", i, !wantResume)
		}
		c.Close()
		raw := tap.last()
		transcript, err := truncateBeforeBinders(raw)
		if err != nil {
			t.Fatal(err)
		}
		zeroed := bytes.Clone(transcript)
		clear(zeroed[6:38])
		if !bytes.Equal(zeroed, seen[i]) || !bytes.Equal(raw[6:38], tokenOf(zeroed)) {
			t.Fatalf("handshake %d: the hello does not carry the hook's random over itself", i)
		}
	}
}

// TestClientStageB runs ClientStageB against crypto/tls: the exporter
// matches, the pin refuses a wrong certificate, a session resumes.
func TestClientStageB(t *testing.T) {
	config, _, pin := newServerTLS(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveEKM(c)
		}
	}()
	cache := cuventls.NewLRUClientSessionCache(4)
	for i := range 2 {
		conn, _ := net.Dial("tcp4", ln.Addr().String())
		c, err := ClientStageB(t.Context(), conn, Options{Pin: pin}, cache)
		if err != nil {
			t.Fatal(err)
		}
		ours, _ := SessionStageB(c).ExportKeyingMaterial(testLabel, nil, 32)
		theirs := make([]byte, 32)
		if _, err := io.ReadFull(c, theirs); err != nil || !bytes.Equal(ours, theirs) {
			t.Fatalf("exporter mismatch (%v)", err)
		}
		if i == 1 && !c.ConnectionState().DidResume {
			t.Fatal("did not resume")
		}
		c.Close()
	}
	wrong := bytes.Clone(pin)
	wrong[0] ^= 1
	conn, _ := net.Dial("tcp4", ln.Addr().String())
	if c, err := ClientStageB(t.Context(), conn, Options{Pin: wrong}, nil); err == nil || err != errCertificatePin {
		if c != nil {
			c.Close()
		}
		t.Fatalf("wrong pin: %v", err)
	}
}

// TestStageBHelloRetryRequest: a server that only takes P-256 answers the
// template's first hello with a HelloRetryRequest; the second hello (only the
// requested share, as BoringSSL sends it) completes, fresh and resumed.
func TestStageBHelloRetryRequest(t *testing.T) {
	config, _, _ := newServerTLS(t)
	config.CurvePreferences = []tls.CurveID{tls.CurveP256}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveEKM(c)
		}
	}()
	cfg := stageBConfig(t)
	cfg.ClientSessionCache = cuventls.NewLRUClientSessionCache(4)
	for i, wantResume := range []bool{false, true} {
		conn, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c := cuventls.Client(conn, cfg)
		if err := c.HandshakeContext(t.Context()); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		s := c.ConnectionState()
		if s.CurveID != cuventls.CurveP256 || s.DidResume != wantResume {
			t.Fatalf("connection %d: group %v, resumed %v", i, s.CurveID, s.DidResume)
		}
		theirs := make([]byte, 32)
		ekm, _ := s.ExportKeyingMaterial(testLabel, nil, 32)
		if _, err := io.ReadFull(c, theirs); err != nil || !bytes.Equal(ekm, theirs) {
			t.Fatalf("connection %d: exporter %x, server %x (%v)", i, ekm, theirs, err)
		}
		c.Close()
	}
}

// TestClientStageBRefusesTLS12DuringHandshake (review of 6785864): a server
// that picks TLS 1.2 is refused during the handshake, with or without a pin,
// so no TLS 1.2 session reaches the cache and every attempt fails the same
// way (the second attempt used to fail on the stored 1.2 ticket instead).
func TestClientStageBRefusesTLS12DuringHandshake(t *testing.T) {
	config, roots, pin := newServerTLS(t)
	config.MaxVersion = tls.VersionTLS12
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	for _, p := range [][]byte{pin, nil} {
		cache := &countingCache{ClientSessionCache: cuventls.NewLRUClientSessionCache(4)}
		for i := range 3 {
			conn, err := net.Dial("tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			o := Options{Pin: p}
			if p == nil {
				o.ServerName, o.RootCAs = "relay.test", roots
			}
			if c, err := ClientStageB(t.Context(), conn, o, cache); !errors.Is(err, errNotTLS13) {
				if c != nil {
					c.Close()
				}
				t.Fatalf("pin %v, attempt %d: %v", p != nil, i, err)
			}
		}
		if cache.puts != 0 {
			t.Fatalf("pin %v: %d TLS 1.2 sessions stored", p != nil, cache.puts)
		}
	}
}

type countingCache struct {
	cuventls.ClientSessionCache
	puts int
}

func (c *countingCache) Put(key string, s *cuventls.ClientSessionState) {
	if s != nil {
		c.puts++
	}
	c.ClientSessionCache.Put(key, s)
}
