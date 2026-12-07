package wg

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestTunnelCollectedAfterClose: a closed Tunnel, its WireGuard device (with
// the device's queues) and its carrier manager must become garbage. The
// manager used to keep Peer.SendKeepalive after Close, which closed a cycle
// through wireguard-go's queue finalizers (finalizer fn -> device -> bind ->
// manager -> Peer -> the finalizer's own queue): the finalizers never ran and
// no closed tunnel was ever freed, about 50–250 KB per open and close.
//
// A stopped wireguard-go peer timer stays in the runtime's timer heap until its
// original deadline (up to an hour for a timer that was never armed, since
// Peer.NewTimer starts with time.AfterFunc(time.Hour)) unless the runtime sweeps
// it first, and it keeps its own tunnel reachable meanwhile. So the test asks
// for most tunnels, not every one. Before the fix none was collected.
func TestTunnelCollectedAfterClose(t *testing.T) {
	for _, mode := range []string{"https3", "tcp", "udp"} {
		t.Run(mode, func(t *testing.T) {
			var (
				cfg    Config
				server *memoryTUN
			)
			switch mode {
			case "udp":
				env := newTestEnv(t, false, 0)
				cfg, server = env.cfg, env.server.tun
			case "tcp":
				env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
				cfg, server = env.cfg, env.server.tun
				cfg.Carriers = []Carrier{CarrierTCP}
			default:
				env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
				cfg, server = env.cfg, env.server.tun
				cfg.Carriers = []Carrier{CarrierHTTPS3}
			}
			const cycles = 6
			var collected collectedParts
			for range cycles {
				openRoundTripClose(t, cfg, server, &collected)
				spaceOpens() // the WireGuard server's flood protection
			}
			// A queue's finalizer runs in the finalizer goroutine after one GC,
			// and only a later GC frees what it pinned; cleanups run
			// asynchronously too. Keep collecting until the bound below is met
			// or 10 s have passed, so a loaded runner (-race) does not undercount.
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
				runtime.GC()
				if collected.min() >= cycles/2 {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			tunnels, devices, managers := collected.tunnel.Load(), collected.device.Load(), collected.manager.Load()
			if tunnels < cycles/2 || devices < cycles/2 || managers < cycles/2 {
				t.Fatalf("of %d closed tunnels, %d Tunnels, %d devices and %d carrier managers were collected; "+
					"a closed tunnel is still reachable", cycles, tunnels, devices, managers)
			}
		})
	}
}

// collectedParts counts the collected Tunnels, WireGuard devices and carrier
// managers. The device and the manager are watched separately: if the manager
// ever stopped referring to the Tunnel, a leaked device would no longer keep
// the Tunnel alive and watching the Tunnel alone would miss it.
type collectedParts struct {
	tunnel, device, manager atomic.Int32
}

func (c *collectedParts) min() int32 {
	return min(c.tunnel.Load(), c.device.Load(), c.manager.Load())
}

// openRoundTripClose opens a tunnel, completes one packet round trip, watches
// the collection of its parts and closes it. Nothing refers to the tunnel
// after it returns.
func openRoundTripClose(t *testing.T, cfg Config, server *memoryTUN, collected *collectedParts) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tunnel, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	eventuallyRoundTrip(t, ctx, tunnel, server, 1280)
	count := func(c *atomic.Int32) { c.Add(1) }
	runtime.AddCleanup(tunnel, count, &collected.tunnel)
	runtime.AddCleanup(tunnel.device, count, &collected.device)
	runtime.AddCleanup(tunnel.mgr, count, &collected.manager)
	if err := tunnel.Close(); err != nil {
		t.Fatal(err)
	}
}
