package wg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/carrierdial"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestChainMode runs DESIGN15 I13 in process (实验性; no second provider exists): the device's tunnel enters at
// relay A, which carries each session to relay B over its own pinned carrier. Only B reaches WireGuard; A's
// own loopback upstream sees nothing; the client sees hops=2; and with B gone nothing egresses.
func TestChainMode(t *testing.T) {
	// Relay B: an ordinary relay in front of the WireGuard server.
	b := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	bKey := randomSharedKey(t) // A's own key at B.
	bTLS, _, bLeaf := newTLSConfig(t, "")
	bListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	bCtx, stopB := context.WithCancel(context.Background())
	bDone := make(chan error, 1)
	go func() {
		bDone <- cuventransport.ServeHTTPSRelay(bCtx, bUDP, bListener, bTLS, bTLS,
			cuventransport.RelayConfig{Key: bKey, Upstream: b.server.addr, MaxPeersPerIP: 64}, cuventransport.HTTPS3Options{})
	}()
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			stopB()
			<-bDone
		}
	})
	// upstreams are A's carriers to B. "B gone" closes them as well as B's listeners: B's serve returns before every
	// session handler it started has unwound, and under heavy parallel load one of them could still forward a packet
	// that A wrote after the stop (the flake this guards against). A vanished B can do neither.
	var upMu sync.Mutex
	var upstreams []io.Closer
	pin := sha256.Sum256(bLeaf)
	target := carrierdial.Target{Addr: bListener.Addr().(*net.TCPAddr).AddrPort(), Pin: pin[:], RelayKey: bKey}

	// Relay A: the device's relay key and the chain upstream. itestStart gives A a WireGuard server of its own,
	// which must stay silent.
	a := itestStart(t, cuventransport.RelayConfig{
		Negotiation: cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegCH),
			Extras: func(cuventransport.NegSet) cuventransport.RelayExtras { return cuventransport.RelayExtras{Hops: 2} },
			Upstream: func(ctx context.Context) (io.ReadWriteCloser, error) {
				up, err := carrierdial.Dial(ctx, target)
				if err == nil {
					upMu.Lock()
					upstreams = append(upstreams, up)
					upMu.Unlock()
				}
				return up, err
			}},
	}, cuventransport.HTTPS3Options{})
	// The device keeps its WireGuard keys for B's server and its relay key for A.
	cfg := b.cfg
	cfg.Endpoint, cfg.TransportKey, cfg.RootCAs = a.cfg.Endpoint, a.cfg.TransportKey, a.cfg.RootCAs
	cfg.Carriers = []Carrier{CarrierTCP}
	cfg.Negotiate = cuventransport.NegSetOf(cuventransport.NegCH)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, b.server.tun, itestClient, itestServer, 1280)
	if client.RelayGranted() != cuventransport.NegSetOf(cuventransport.NegCH) {
		t.Fatalf("granted %v", client.RelayGranted())
	}
	if ac := client.mgr.current.Load(); ac == nil || ac.conn.relayFeatures().X.Hops != 2 {
		t.Fatal("the client does not see two hops")
	}
	// A's own WireGuard upstream (a.server) never saw a handshake: WireGuard runs device to B.
	if last, err := lastHandshake(a.server.dev); err != nil || last != 0 {
		t.Fatalf("relay A's WireGuard saw a handshake (%d, %v)", last, err)
	}
	// Fail closed: with B gone, nothing reaches any WireGuard.
	stopB()
	<-bDone
	stopped = true
	upMu.Lock()
	for _, up := range upstreams {
		_ = up.Close()
	}
	upMu.Unlock()
	// Only the probe counts: anything the round trip left queued at B's WireGuard is drained first.
	for drained := false; !drained; {
		select {
		case <-b.server.tun.egress:
		default:
			drained = true
		}
	}
	probe := itestNumberedPacket(itestClient, itestServer, 0xc4a1)
	_ = client.WritePacket(probe)
	deadline := time.After(2 * time.Second)
	for waiting := true; waiting; {
		select {
		case got := <-b.server.tun.egress:
			if bytes.Equal(got, probe) {
				t.Fatal("a packet reached WireGuard with the next relay down")
			}
		case <-deadline:
			waiting = false
		}
	}
	if last, err := lastHandshake(a.server.dev); err != nil || last != 0 {
		t.Fatal("relay A fell back to its own WireGuard")
	}
	client.Close()
}
