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
	"encoding/binary"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// qServer is a loopback QUIC listener (crypto/tls, X25519MLKEM768 unless curves say otherwise) that records each
// ClientHello it sees.
type qServer struct {
	addr   netip.AddrPort
	pin    []byte
	mu     sync.Mutex
	hellos [][]byte
}

func startQServer(t *testing.T, curves []tls.CurveID) *qServer {
	return startQServerEarly(t, curves, false)
}

func startQServerEarly(t *testing.T, curves []tls.CurveID, allow0RTT bool) *qServer {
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
	sum := sha256.Sum256(der)
	s := &qServer{pin: sum[:]}
	conf := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}, CurvePreferences: curves,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	tap := func(_ *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		s.mu.Lock()
		s.hellos = append(s.hellos, append([]byte(nil), hello...))
		s.mu.Unlock()
		return quic.ServerHelloDecision{}, nil
	}
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", conf, &quic.Config{EnableDatagrams: true, ServerHelloTap: tap,
		Allow0RTT: allow0RTT})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	s.addr = ln.Addr().(*net.UDPAddr).AddrPort()
	return s
}

func (s *qServer) config(persona bool) *Config {
	return &Config{Link: rome.Link{Hosts: []netip.Addr{s.addr.Addr()}, Port: s.addr.Port(), SNI: "relay.test", Pin: s.pin},
		Persona: persona}
}

// helloHasALPS reports whether a ClientHello handshake message offers ALPS (0x44cd), as Chrome's QUIC hello does and
// crypto/tls's never does.
func helloHasALPS(hello []byte) bool {
	if len(hello) < 4+2+32+1 {
		return false
	}
	p := hello[4+2+32:]
	skip := func(n int) bool {
		if len(p) < n {
			return false
		}
		p = p[n:]
		return true
	}
	if !skip(1+int(p[0])) || len(p) < 2 || !skip(2+int(binary.BigEndian.Uint16(p))) || len(p) < 1 ||
		!skip(1+int(p[0])) || len(p) < 2 {
		return false
	}
	exts := p[2:]
	for len(exts) >= 4 {
		typ, n := binary.BigEndian.Uint16(exts), int(binary.BigEndian.Uint16(exts[2:]))
		if typ == 0x44cd {
			return true
		}
		if len(exts) < 4+n {
			return false
		}
		exts = exts[4+n:]
	}
	return false
}

// Review F and Q: with Config.Persona and the QUIC persona on, carrier Q sends the persona's ClientHello (not
// crypto/tls's), still requires X25519MLKEM768, and its exporter works (with a driver, crypto/tls's would panic).
// Against a real QUIC listener.
func TestCarrierQPersona(t *testing.T) {
	s := startQServer(t, []tls.CurveID{tls.X25519MLKEM768})
	for _, persona := range []bool{false, true} {
		chrometls.SetQUICPersona(persona)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		c, err := dialCarrier(ctx, s.config(persona), CarrierQ, s.addr, nil, nil)
		cancel()
		if err != nil {
			chrometls.SetQUICPersona(false)
			t.Fatalf("persona %v: %v", persona, err)
		}
		<-c.HandshakeComplete()
		if _, err := c.Exporter()("EXPORTER-test", nil, 32); err != nil {
			t.Errorf("persona %v: exporter: %v", persona, err)
		}
		_ = c.Close()
		s.mu.Lock()
		hello := s.hellos[len(s.hellos)-1]
		s.mu.Unlock()
		if got := helloHasALPS(hello); got != persona {
			t.Errorf("persona %v: the ClientHello offers ALPS (Chrome's): %v", persona, got)
		}
	}
	chrometls.SetQUICPersona(false)
}

// Review Q: carrier Q refuses a server that completes the handshake with a classical group.
func TestCarrierQRequiresPQ(t *testing.T) {
	s := startQServer(t, []tls.CurveID{tls.X25519})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if c, err := dialCarrier(ctx, s.config(false), CarrierQ, s.addr, nil, nil); err == nil {
		_ = c.Close()
		t.Fatal("carrier Q accepted a classical key exchange")
	}
}

// Review Q: a 0-RTT dial against a real listener returns before its handshake completes (Handshaking), opens its
// verified gate only after the handshake with X25519MLKEM768, and reports Early once the server accepted it.
func TestCarrierQEarly(t *testing.T) {
	s := startQServerEarly(t, []tls.CurveID{tls.X25519MLKEM768}, true)
	cache := tls.NewLRUClientSessionCache(4)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	first, err := dialCarrier(ctx, s.config(false), CarrierQ, s.addr, cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-first.HandshakeComplete()
	time.Sleep(100 * time.Millisecond) // the session ticket arrives after the handshake
	_ = first.Close()
	c, err := dialCarrier(ctx, s.config(false), CarrierQ, s.addr, cache, &EarlyState{Settings: &http3.Settings{EnableDatagrams: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if h, ok := c.(interface{ Handshaking() bool }); !ok || !h.Handshaking() {
		t.Log("the early dial's handshake had already completed when it returned (loopback is fast)")
	}
	select {
	case <-c.HandshakeComplete():
	case <-time.After(5 * time.Second):
		t.Fatal("the verified gate never opened")
	}
	if !c.Early() {
		t.Fatal("0-RTT was not accepted on a resumed dial")
	}
	if h, ok := c.(interface{ Handshaking() bool }); !ok || h.Handshaking() {
		t.Fatal("Handshaking after the handshake completed")
	}
}
