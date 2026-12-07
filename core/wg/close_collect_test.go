package wg

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestTunnelCollectedAfterClose: a closed Tunnel, and with it the WireGuard
// device, its queues and the carrier manager, must become garbage. The
// manager used to keep Peer.SendKeepalive after Close, which closed a cycle
// through wireguard-go's queue finalizers (finalizer fn -> device -> bind ->
// manager -> Peer -> the finalizer's own queue): the finalizers never ran and
// no closed tunnel was ever freed, about 50–250 KB per open and close.
//
// A stopped wireguard-go peer timer can stay in the runtime's timer heap as a
// zombie until its original deadline and keep its own tunnel reachable for a
// while, so the test asks for most tunnels, not every one. Before the fix none
// was collected.
func TestTunnelCollectedAfterClose(t *testing.T) {
	for _, mode := range []string{"https3", "udp"} {
		t.Run(mode, func(t *testing.T) {
			var (
				cfg    Config
				server *memoryTUN
			)
			if mode == "udp" {
				env := newTestEnv(t, false, 0)
				cfg, server = env.cfg, env.server.tun
			} else {
				env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
				cfg, server = env.cfg, env.server.tun
				cfg.Carriers = []Carrier{CarrierHTTPS3}
			}
			const cycles = 6
			var collected atomic.Int32
			for range cycles {
				openRoundTripClose(t, cfg, server, &collected)
				spaceOpens() // the WireGuard server's flood protection
			}
			for range 10 {
				runtime.GC()
				if collected.Load() == cycles {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if got := collected.Load(); got < cycles/2 {
				t.Fatalf("%d of %d closed tunnels were collected; a closed Tunnel is still reachable", got, cycles)
			}
		})
	}
}

// openRoundTripClose opens a tunnel, completes one packet round trip, watches
// the Tunnel's collection and closes it. The tunnel is not referenced after it
// returns.
func openRoundTripClose(t *testing.T, cfg Config, server *memoryTUN, collected *atomic.Int32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tunnel, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	roundTripOnce(t, ctx, tunnel, server)
	runtime.AddCleanup(tunnel, func(c *atomic.Int32) { c.Add(1) }, collected)
	if err := tunnel.Close(); err != nil {
		t.Fatal(err)
	}
}

func roundTripOnce(t *testing.T, ctx context.Context, client *Tunnel, server *memoryTUN) {
	t.Helper()
	for attempt := byte(0); attempt < 10; attempt++ {
		up := makeTestPacket(itestClient, itestServer, 1280)
		up[len(up)-1] = attempt
		if err := client.WritePacket(up); err != nil {
			t.Fatal(err)
		}
		if !receiveMatching(ctx, server.egress, up, time.Second) {
			continue
		}
		down := makeTestPacket(itestServer, itestClient, 1280)
		down[len(down)-1] = attempt
		if err := server.inject(down); err != nil {
			t.Fatal(err)
		}
		if receiveMatching(ctx, client.tun.egress, down, time.Second) {
			return
		}
	}
	t.Fatal("no packet round trip completed")
}
