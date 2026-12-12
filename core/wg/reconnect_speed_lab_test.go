package wg

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"golang.zx2c4.com/wireguard/device"
)

// TestReconnectSpeedLab measures reconnect-to-first-data on HTTPS/3 over loopback: the time from the event to the
// first inner packet the WireGuard server's TUN receives, with an app pushing one packet every 10 ms. Each run uses a
// fresh relay, WireGuard server and tunnel. Cases:
//
//   - netchange: the old flow dies (a cut proxy drops it, as Wi-Fi going away) and NetworkChanged reports another
//     interface (cellular stand-in);
//   - wake: the old flow died during a sleep longer than the idle timeout; Wake with the redial;
//   - restart: the relay process stops and starts again on the same port (no session survives);
//   - *-rekey: the same with WireGuard's keypairs expired at the event (a sleep or outage past 3 minutes), so the
//     first data waits for a WireGuard handshake through the new carrier.
//
// CUVEN_PERF=1; CUVEN_PERF_RUNS sets n (20 by default here); CUVEN_INIT_RESEND=0 or 1 sets the initiation resend
// (initiation_guard.go) for an A/B.
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestReconnectSpeedLab$' -count=1 -v
func TestReconnectSpeedLab(t *testing.T) {
	perfRequire(t)
	if v := os.Getenv("CUVEN_INIT_RESEND"); v != "" {
		was := initiationResend.Load()
		EnableInitiationResend(v == "1")
		t.Cleanup(func() { EnableInitiationResend(was) })
	}
	n := 20
	if os.Getenv(perfRunsEnv) != "" {
		n = perfRuns()
	}
	var table strings.Builder
	table.WriteString("| case | n | p50 ms | p95 ms | max ms | >2 s |\n|---|---|---|---|---|---|\n")
	cases := []string{"netchange", "wake", "restart", "netchange-rekey", "wake-rekey", "restart-rekey"}
	if v := os.Getenv("CUVEN_RECONNECT_CASES"); v != "" {
		cases = strings.Split(v, ",")
	}
	for _, c := range cases {
		var samples []time.Duration
		for run := range n {
			t.Run(fmt.Sprintf("%s/run%d", c, run+1), func(t *testing.T) {
				samples = append(samples, reconnectSpeedCase(t, c, false))
			})
		}
		p50, p95, worst, slow := reconnectQuantiles(samples)
		fmt.Fprintf(&table, "| %s | %d | %.0f | %.0f | %.0f | %d |\n", c, len(samples), ms(p50), ms(p95), ms(worst), slow)
		t.Logf("%s samples (ms): %v", c, reconnectMillis(samples))
	}
	t.Log("\n" + table.String())
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func reconnectMillis(samples []time.Duration) []int64 {
	out := make([]int64, len(samples))
	for i, s := range samples {
		out[i] = s.Milliseconds()
	}
	return out
}

func reconnectQuantiles(samples []time.Duration) (p50, p95, worst time.Duration, slow int) {
	if len(samples) == 0 {
		return
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	at := func(q float64) time.Duration { return sorted[min(len(sorted)-1, int(q*float64(len(sorted))))] }
	for _, s := range sorted {
		if s > 2*time.Second {
			slow++
		}
	}
	return at(0.5), at(0.95), sorted[len(sorted)-1], slow
}

// reconnectSpeedCase runs one case and returns the time from the event to the first inner packet at the server.
// The lab includes any dial started while the relay was down. The handshake
// regression test can instead isolate the rekey with a stable restart endpoint.
func reconnectSpeedCase(t *testing.T, c string, stableRestart bool) time.Duration {
	env := newTestEnv(t, true, 0)
	cfg := env.cfg
	rekey := strings.HasSuffix(c, "-rekey")
	c = strings.TrimSuffix(c, "-rekey")
	var proxy *cutProxy
	if c != "restart" {
		proxy = startCutProxy(t, env.cfg.Endpoint)
		cfg.Endpoint = proxy.addr
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	// Some traffic, as a page in use, then quiet.
	for range 5 {
		assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 600)
	}
	var peer *device.Peer
	if rekey {
		public, err := base64.StdEncoding.DecodeString(env.cfg.PeerPublicKey)
		if err != nil {
			t.Fatal(err)
		}
		var key device.NoisePublicKey
		copy(key[:], public)
		if peer = client.device.LookupPeer(key); peer == nil {
			t.Fatal("no WireGuard peer")
		}
		// Clear of the server's initiation flood and replay limits of the opening handshake (as in
		// TestSwapWithExpiredKeypair).
		time.Sleep(3 * device.HandshakeInitationRate)
	}
	var start time.Time
	switch c {
	case "netchange":
		proxy.cut()
		start = time.Now()
		client.NetworkChanged(netpath.Hint{Available: true, Name: "pdp_ip0", Type: netpath.InterfaceCellular})
	case "wake":
		client.Sleep()
		proxy.cut()
		client.mgr.idle.sleptAt.Add(-int64(client.mgr.health.relayIdle) - int64(time.Second))
		client.mgr.freshAt.Store(client.mgr.idle.sleptAt.Load() - 1)
		start = time.Now()
		client.Wake(true)
	case "restart":
		func() {
			if stableRestart {
				// Shutdown can wake the supervisor before the port is rebound.
				// A QUIC dial to the dying listener can then spend phaseOneTimeout
				// waiting for SETTINGS before the WireGuard guard has a carrier.
				// Hold endpoint selection only until the socket returns. The dial
				// and rekey both remain inside the measured window.
				client.mgr.endpointsMu.Lock()
				defer client.mgr.endpointsMu.Unlock()
			}
			env.stopRelay()
			listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(env.relayAddr))
			if err != nil {
				t.Skipf("relay port was reused: %v", err)
			}
			env.startRelay(t, listener)
			start = time.Now()
		}()
	}
	if rekey {
		peer.ExpireCurrentKeypairs()
	}
	took := reconnectSpeedFirstData(t, ctx, client, env, start)
	t.Logf("%s: %v reconnects %d migrations %d resent %d carrier %s", c, took, client.mgr.reconnects.Load(),
		client.mgr.migrations.Load(), client.mgr.initGuard.resent.Load(), client.Carrier())
	return took
}

// reconnectSpeedFirstData pushes an inner packet every 10 ms until one reaches the server and returns the time from
// start (the event).
func reconnectSpeedFirstData(t *testing.T, ctx context.Context, client *Tunnel, env *testEnv, start time.Time) time.Duration {
	t.Helper()
	drainEgress(env)
	reconnectSequence++
	sequence := reconnectSequence
	packet := itestNumberedPacket(itestClient, itestServer, sequence)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	if err := client.WritePacket(packet); err != nil {
		t.Logf("first write: %v", err)
	}
	for {
		select {
		case got := <-env.server.tun.egress:
			if len(got) >= itestNumbered && binary.BigEndian.Uint64(got[itestNumbered-8:]) == sequence {
				return time.Since(start)
			}
		case <-tick.C:
			_ = client.WritePacket(packet)
		case <-ctx.Done():
			t.Fatal("no inner packet reached the server")
		}
	}
}

// reconnectSequence numbers the measured packets, so an earlier packet (a late duplicate) never counts.
var reconnectSequence uint64 = 1 << 32

func drainEgress(env *testEnv) {
	for {
		select {
		case <-env.server.tun.egress:
		default:
			return
		}
	}
}
