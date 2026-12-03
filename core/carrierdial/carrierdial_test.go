package carrierdial

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func selfSigned(t *testing.T) (*tls.Config, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(der)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pin[:]
}

// startB runs relay B with a per-key session cap of 2 and the given chain allowance; its "WireGuard" is upstream.
func startB(t *testing.T, aKey []byte, allowance cuventransport.ChainAllowance) (Target, *net.UDPConn) {
	t.Helper()
	conf, pin := selfSigned(t)
	upstream, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	t.Cleanup(func() { upstream.Close() })
	udp, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	cfg := cuventransport.RelayConfig{Key: aKey, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort(),
		MaxSessionsPerKey: 2, MaxPeersPerIP: 64, Negotiation: cuventransport.Negotiation{ChainFrom: allowance}}
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, conf, conf, cfg, cuventransport.HTTPS3Options{})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return Target{Addr: tcp.Addr().(*net.TCPAddr).AddrPort(), Pin: pin, RelayKey: aKey}, upstream
}

func wireGuardData(i byte) []byte {
	frame := bytes.Repeat([]byte{i}, 32)
	copy(frame, []byte{4, 0, 0, 0})
	return frame
}

// sessions opens n carriers from A, sends one frame on each, then a second frame on each, and returns how many
// second frames reached B's WireGuard.
func sessions(t *testing.T, target Target, upstream *net.UDPConn, n int) int {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var conns []*Conn
	for i := range n {
		c, err := Dial(ctx, target)
		if err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
		defer c.Close()
		if _, err := c.Write(wireGuardData(1)); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	drain := func(want int) int {
		got := 0
		buf := make([]byte, 2048)
		for got < want {
			_ = upstream.SetReadDeadline(time.Now().Add(time.Second))
			k, _, err := upstream.ReadFrom(buf)
			if err != nil {
				break
			}
			if bytes.Equal(buf[:k], wireGuardData(2)) {
				got++
			}
		}
		return got
	}
	drain(0)
	time.Sleep(200 * time.Millisecond) // Let evictions, if any, take effect.
	for _, c := range conns {
		_, _ = c.Write(wireGuardData(2))
	}
	return drain(n)
}

// TestChainAllowance: B caps sessions per key at 2; without the allowance A's 40 sessions on one key evict each
// other (and exceed the TCP per-address limit of 32), with it every session keeps working.
func TestChainAllowance(t *testing.T) {
	aKey := bytes.Repeat([]byte{7}, cuventransport.KeySize)
	target, upstream := startB(t, aKey, cuventransport.ChainAllowance{})
	if got := sessions(t, target, upstream, 6); got > 2 {
		t.Fatalf("without the allowance %d of 6 sessions survived a cap of 2", got)
	}
	target, upstream = startB(t, aKey, cuventransport.ChainAllowance{Keys: [][]byte{aKey},
		Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	if got := sessions(t, target, upstream, 40); got != 40 {
		t.Fatalf("with the allowance %d of 40 sessions work", got)
	}
}

// TestDialStopsWithItsContext: a session's end closes its carrier, so a stalled next relay cannot wedge it.
func TestDialStopsWithItsContext(t *testing.T) {
	aKey := bytes.Repeat([]byte{7}, cuventransport.KeySize)
	target, _ := startB(t, aKey, cuventransport.ChainAllowance{})
	ctx, cancel := context.WithCancel(t.Context())
	c, err := Dial(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 2048))
		done <- err
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Read did not end with the context")
	}
}
