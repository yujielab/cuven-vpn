package wg

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// TestRekeyFirstPacketLab (R18 efficiency, found while testing hibernation): on a live, quiet tunnel WireGuard's
// keypairs expire (as after 3 minutes without traffic), then the app writes ONE inner packet and nothing else. The
// packet must reach the server: it rides the handshake WireGuard starts for it. Reports how many of n runs
// (CUVEN_PERF_RUNS, default 20) delivered it within 4 s (before WireGuard's own 5 s retransmission could help) and
// the delays. CUVEN_REKEY_CARRIER=https3 (default) or udp for the plain UDP carrier as a control.
func TestRekeyFirstPacketLab(t *testing.T) {
	perfRequire(t)
	n := 20
	if os.Getenv(perfRunsEnv) != "" {
		n = perfRuns()
	}
	https3 := os.Getenv("CUVEN_REKEY_CARRIER") != "udp"
	var delivered int
	var delays []int64
	for run := range n {
		t.Run(fmt.Sprintf("run%d", run+1), func(t *testing.T) {
			env := newTestEnv(t, https3, 0)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			client, err := Open(ctx, env.cfg, 1280)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
			time.Sleep(500 * time.Millisecond) // quiet
			public, _ := base64.StdEncoding.DecodeString(env.cfg.PeerPublicKey)
			var key device.NoisePublicKey
			copy(key[:], public)
			client.device.LookupPeer(key).ExpireCurrentKeypairs()
			drainEgress(env)
			reconnectSequence++
			seq := reconnectSequence
			start := time.Now()
			perfPush(client.tun, itestNumberedPacket(itestClient, itestServer, seq), ctx.Done())
			deadline := time.After(4 * time.Second)
			for {
				select {
				case got := <-env.server.tun.egress:
					if len(got) >= itestNumbered && binary.BigEndian.Uint64(got[itestNumbered-8:]) == seq {
						delivered++
						delays = append(delays, time.Since(start).Milliseconds())
						return
					}
				case <-deadline:
					t.Logf("run %d: the packet did not arrive within 4 s", run+1)
					return
				}
			}
		})
	}
	t.Logf("carrier https3=%v: delivered %d of %d single packets after a keypair expiry; delays (ms): %v", https3, delivered, n, delays)
}
