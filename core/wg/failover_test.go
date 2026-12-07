package wg

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"golang.zx2c4.com/wireguard/device"
)

// failoverOpen opens a tunnel whose health checks stay out of the way.
func failoverOpen(t *testing.T, ctx context.Context, cfg Config) *Tunnel {
	t.Helper()
	health := defaultHealth
	health.minInterval, health.maxInterval = time.Hour, time.Hour
	client, err := open(ctx, cfg, 1280, health)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func failoverWait(t *testing.T, limit time.Duration, what string, condition func() bool) {
	t.Helper()
	waitFor(t, limit, what, condition)
}

// A network change moves the QUIC connection to a new socket: traffic
// continues on the same WireGuard session, without a new handshake.
func TestNetworkChangedMigratesHTTPS3(t *testing.T) {
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, env.cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	before, err := lastHandshake(client.device)
	if err != nil {
		t.Fatal(err)
	}
	carrier := client.mgr.current.Load()

	stop := make(chan struct{})
	transfer := make(chan error, 1)
	go func() {
		// An inner transfer runs while the network changes.
		for {
			select {
			case <-stop:
				transfer <- nil
				return
			default:
			}
			if err := client.WritePacket(makeTestPacket("192.0.2.2", "198.51.100.8", 1000)); err != nil {
				transfer <- err
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if !client.NetworkChanged(netpath.Hint{Available: true, Name: "en0", Index: 0, Type: netpath.InterfaceWiFi}) {
		t.Fatal("NetworkChanged returned false")
	}
	failoverWait(t, 5*time.Second, "the migration", func() bool { return client.Counters().PathMigrations == 1 })
	close(stop)
	if err := <-transfer; err != nil {
		t.Fatal(err)
	}
	eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)
	if client.mgr.current.Load() != carrier {
		t.Fatal("the carrier was replaced instead of migrated")
	}
	after, err := lastHandshake(client.device)
	if err != nil || after != before {
		t.Fatalf("WireGuard handshook again (%d, then %d, %v)", before, after, err)
	}
	if counters := client.Counters(); counters.CarrierReconnects != 0 || counters.CarrierFallbacks != 0 {
		t.Fatalf("counters %+v", counters)
	}
	// Only the cost changed: handled in place, nothing moves.
	if !client.NetworkChanged(netpath.Hint{Available: true, Name: "en0", Index: 0, Type: netpath.InterfaceWiFi, Flags: netpath.FlagExpensive}) {
		t.Fatal("a cost change returned false")
	}
	time.Sleep(300 * time.Millisecond)
	if client.Counters().PathMigrations != 1 {
		t.Fatal("a cost change migrated")
	}
}

// A relay that restarts closes the carrier; the tunnel reconnects in the
// core and the WireGuard session continues.
func TestCarrierReconnectKeepsTunnel(t *testing.T) {
	for _, https3 := range []bool{true, false} {
		t.Run(map[bool]string{true: "HTTPS3", false: "UDP"}[https3], func(t *testing.T) {
			env := newTestEnv(t, https3, 0)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := failoverOpen(t, ctx, env.cfg)
			assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
			before, _ := lastHandshake(client.device)
			first := client.mgr.current.Load()

			env.stopRelay()
			listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(env.relayAddr))
			if err != nil {
				t.Skipf("relay port was reused: %v", err)
			}
			env.startRelay(t, listener)
			if https3 {
				// The old QUIC connection is gone with the relay.
				_ = first.conn.Close()
			}
			failoverWait(t, 15*time.Second, "a working path", func() bool {
				_ = client.WritePacket(makeTestPacket("192.0.2.2", "198.51.100.8", 200))
				return client.Counters().CarrierReconnects >= 1 || client.Counters().PathMigrations >= 1 || !https3
			})
			eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)
			select {
			case <-client.Done():
				t.Fatalf("tunnel closed: %v", client.failed())
			default:
			}
			if https3 {
				if n := client.Counters().CarrierReconnects; n != 1 {
					t.Fatalf("%d carrier reconnects, want 1", n)
				}
				if client.Carrier() != "https3" {
					t.Fatalf("carrier %q", client.Carrier())
				}
			}
			after, _ := lastHandshake(client.device)
			if after != before {
				t.Fatal("the reconnect needed a new WireGuard handshake")
			}
		})
	}
}

// After a swap the tunnel makes WireGuard send at once: a keepalive, or a
// handshake when the keypair expired (C 1.9), so the relay forwards a frame
// within seconds even when the device sends nothing.
func TestSwapWithExpiredKeypair(t *testing.T) {
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, env.cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	public, err := base64.StdEncoding.DecodeString(env.cfg.PeerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var key device.NoisePublicKey
	copy(key[:], public)
	peer := client.device.LookupPeer(key)
	if peer == nil {
		t.Fatal("no WireGuard peer")
	}
	serverBefore, err := lastHandshake(env.server.dev)
	if err != nil {
		t.Fatal(err)
	}
	// The new initiation must not reach the server within its flood and replay limits of the last one: wireguard-go
	// drops an initiation from the same peer within HandshakeInitationRate (20 ms) of the previous one, and TAI64N
	// timestamps are whitened to about 16.8 ms, so a second one inside that window is a replay. The 10 ms this test
	// used to wait left the new initiation 11–17 ms after the server's handshake under load: dropped, and the next one
	// came only with WireGuard's 5 s retransmission (2–5 % of runs on 4 busy CPUs). A real swap is not that close to a
	// fresh handshake with its keys expired.
	if wait := time.Until(time.Unix(0, serverBefore).Add(3 * device.HandshakeInitationRate)); wait > 0 {
		time.Sleep(wait)
	}
	peer.ExpireCurrentKeypairs()
	swapped := time.Now()
	_ = client.mgr.current.Load().conn.Close()
	failoverWait(t, 5*time.Second, "a new handshake at the server", func() bool {
		after, err := lastHandshake(env.server.dev)
		return err == nil && after > serverBefore
	})
	t.Logf("server handshook %v after the swap", time.Since(swapped).Round(time.Millisecond))
	if n := client.Counters().CarrierReconnects; n != 1 {
		t.Fatalf("%d reconnects, want 1", n)
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.9", 1280)
}

func TestNetworkChangedFamilyAndState(t *testing.T) {
	env := newTestEnv(t, false, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, env.cfg)
	if client.NetworkChanged(netpath.Hint{Available: true, Name: "pdp_ip0", Type: netpath.InterfaceCellular, Flags: netpath.FlagIPv6}) {
		t.Fatal("an IPv6-only path accepted an IPv4 relay")
	}
	if !client.NetworkChanged(netpath.Hint{Available: false}) {
		t.Fatal("losing the path returned false")
	}
	if !client.NetworkChanged(netpath.Hint{Available: true, Name: "en0", Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4}) {
		t.Fatal("an IPv4 path returned false")
	}
	failoverWait(t, 3*time.Second, "the socket swap", func() bool { return client.Counters().PathMigrations == 1 })
	eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)
	if !client.CheckConnection() {
		t.Fatal("CheckConnection returned false on an open tunnel")
	}
	if client.Carrier() != "udp" {
		t.Fatalf("carrier %q", client.Carrier())
	}
	client.Close()
	<-client.Done()
	if client.NetworkChanged(netpath.Hint{Available: true}) || client.CheckConnection() {
		t.Fatal("a closed tunnel handled a network change")
	}
}

// A host name resolves to several addresses; when the first is dead the
// next one is used (C T7).
func TestHostNameTriesNextAddress(t *testing.T) {
	env := newTestEnv(t, false, 0)
	restore := lookupNetIP
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1"), env.relayAddr.Addr()}, nil
	}
	t.Cleanup(func() { lookupNetIP = restore })
	cfg := env.cfg
	cfg.Endpoint = net.JoinHostPort("relay.test", strconv.Itoa(int(env.relayAddr.Port())))
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	client.mgr.endpointsMu.Lock()
	endpoint := client.mgr.endpoint
	client.mgr.endpointsMu.Unlock()
	if endpoint != env.relayAddr {
		t.Fatalf("connected through %v", endpoint)
	}
	// A path without IPv6 still reaches the IPv4 address.
	if !client.NetworkChanged(netpath.Hint{Available: true, Name: "en0", Flags: netpath.FlagIPv4}) {
		t.Fatal("an IPv4 path returned false for a host name with an IPv4 address")
	}
}
