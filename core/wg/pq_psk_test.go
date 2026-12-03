package wg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// pqServerHelper is the root helper of these tests: it checks the proof with the WireGuard server's key and sets
// the server device's pre-shared key, as cuvenenroll/store.PQ does for the kernel interface.
type pqServerHelper struct {
	server    *testServer
	serverKey *ecdh.PrivateKey
	client    *ecdh.PublicKey
	static    []byte
	refuse    atomic.Bool
	mu        sync.Mutex
	rotations int
	reverts   int
	current   []byte
}

func (h *pqServerHelper) PQ(_ context.Context, body, ekm []byte) ([]byte, error) {
	if h.refuse.Load() {
		return nil, pqpsk.Refusal("proof")
	}
	req, err := pqpsk.ParseRequest(body)
	if err != nil {
		return nil, pqpsk.Refusal("format")
	}
	dh, err := pqpsk.DH(h.serverKey.Bytes(), req.Device[:])
	if err != nil || !bytes.Equal(req.Device[:], h.client.Bytes()) || !req.Verify(dh, ekm) {
		return nil, pqpsk.Refusal("proof")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	psk := h.static
	var ct []byte
	if req.Op == pqpsk.OpRotate {
		if ct, psk, err = pqpsk.Encapsulate(req, h.static, dh); err != nil {
			return nil, pqpsk.Refusal("format")
		}
		h.rotations++
	} else {
		h.reverts++
	}
	h.current = psk
	if err := h.server.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npreshared_key=%s\n",
		hex.EncodeToString(h.client.Bytes()), hex.EncodeToString(psk))); err != nil {
		return nil, err
	}
	return ct, nil
}

func (h *pqServerHelper) counts() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rotations, h.reverts
}

// pqEnv is an HTTPS relay in front of a WireGuard server, with the rotation route when helper is set.
type pqEnv struct {
	cfg    Config
	server *testServer
	helper *pqServerHelper
}

func startPQEnv(t *testing.T, offer bool) *pqEnv {
	t.Helper()
	clientKey, serverKey := newWireGuardKey(t), newWireGuardKey(t)
	psk, relayKey := randomSharedKey(t), randomSharedKey(t)
	env := &pqEnv{server: startWireGuardServer(t, serverKey, clientKey.PublicKey(), psk)}
	env.helper = &pqServerHelper{server: env.server, serverKey: serverKey, client: clientKey.PublicKey(), static: psk}
	serverTLS, roots, _ := newTLSConfig(t, testServerName)
	relayUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	front, listener := itestListenPair(t)
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	itestForward(t, front, relayUDP.LocalAddr().(*net.UDPAddr).AddrPort())
	ring, err := cuventransport.NewKeyRing([][]byte{relayKey})
	if err != nil {
		t.Fatal(err)
	}
	var opts cuventransport.HTTPS3Options
	relay := cuventransport.RelayConfig{KeyRing: ring, Upstream: env.server.addr, MaxPeersPerIP: 64}
	if offer {
		relay.Negotiation.Offer = cuventransport.NegSetOf(cuventransport.NegPQR)
		opts.Routes = cuventransport.NewPQRoutes(ring, env.helper, nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, relayUDP, listener, serverTLS, serverTLS, relay, opts)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	env.cfg = Config{
		Endpoint:      endpoint.String(),
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		PresharedKey:  base64.StdEncoding.EncodeToString(psk),
		TransportKey:  base64.StdEncoding.EncodeToString(relayKey),
		HTTPS3:        true,
		ServerName:    testServerName,
		RootCAs:       roots,
	}
	return env
}

// serverPSK returns the server device's current pre-shared key for its one peer.
func (env *pqEnv) serverPSK(t *testing.T) string {
	t.Helper()
	dump, err := env.server.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(dump, "\n") {
		if value, ok := strings.CutPrefix(line, "preshared_key="); ok {
			return value
		}
	}
	return ""
}

// TestPQPresharedKeyRotation: with the switch on, the tunnel's first handshake already uses a rotated
// pre-shared key that both ends derived, on each carrier.
func TestPQPresharedKeyRotation(t *testing.T) {
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		t.Run(carrier.String(), func(t *testing.T) {
			env := startPQEnv(t, true)
			static := env.serverPSK(t)
			cfg := env.cfg
			cfg.Carriers = []Carrier{carrier}
			cfg.PQPresharedKeyRotation = true
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
			if rotations, _ := env.helper.counts(); rotations != 1 {
				t.Fatalf("%d rotations", rotations)
			}
			if got := env.serverPSK(t); got == static || got == "" {
				t.Fatal("the server still uses the static pre-shared key")
			}
			itestOpenUntilEnd(t, client)
		})
	}
}

// TestPQPresharedKeyRotationFailsClosed: a relay that does not grant pqr, or a helper that refuses, gets no
// tunnel and no WireGuard handshake.
func TestPQPresharedKeyRotationFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name          string
		offer, refuse bool
	}{{"no grant", false, false}, {"refused", true, true}} {
		t.Run(test.name, func(t *testing.T) {
			env := startPQEnv(t, test.offer)
			env.helper.refuse.Store(test.refuse)
			cfg := env.cfg
			cfg.PQPresharedKeyRotation = true
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			tunnel, err := open(ctx, cfg, 1280, itestHealth())
			if err == nil {
				tunnel.Close()
				t.Fatal("the tunnel opened without a rotation")
			}
			if !errors.Is(err, ErrPostQuantumUnavailable) {
				t.Fatalf("Open: %v", err)
			}
			if last, err := lastHandshake(env.server.dev); err != nil || last != 0 {
				t.Fatalf("the server saw a handshake (%d, %v)", last, err)
			}
		})
	}
}

// TestPQPresharedKeyRevert: a client with the switch off, whose relay still holds a rotated key for it (its
// extension restarted, or the switch was turned off), asks for the static key back and connects.
func TestPQPresharedKeyRevert(t *testing.T) {
	env := startPQEnv(t, true)
	stale := bytes.Repeat([]byte{0x5a}, 32)
	if err := env.server.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npreshared_key=%s\n",
		hex.EncodeToString(env.helper.client.Bytes()), hex.EncodeToString(stale))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, env.cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	if _, reverts := env.helper.counts(); reverts != 1 {
		t.Fatalf("%d reverts", reverts)
	}
	itestOpenUntilEnd(t, client)
}
