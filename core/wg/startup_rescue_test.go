package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestStartupRescue (#16 (c)): UDP that lets the QUIC carrier come up and then drops the flow, before the first
// WireGuard handshake. Open used to wait out startupTimeout (16 s) and fail; the rescue finds the dead carrier and
// connects over TCP within a few seconds, with a fresh initiation rather than wireguard-go's 5 s retransmission.
func TestStartupRescue(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	afterFirstInstall = func() { env.quic.blocked.Store(true) }
	t.Cleanup(func() { afterFirstInstall = nil })
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	start := time.Now()
	client, err := open(ctx, env.cfg, 1280, itestHealth())
	took := time.Since(start)
	if err != nil {
		t.Fatalf("open: %v after %v", err, took)
	}
	defer client.Close()
	t.Logf("up after %v on %s, %d rescues", took.Round(10*time.Millisecond), client.Carrier(), client.mgr.rescues.Load())
	if client.Carrier() != "tcp" || client.mgr.rescues.Load() != 1 {
		t.Fatalf("carrier %s after %d rescues", client.Carrier(), client.mgr.rescues.Load())
	}
	if limit := rescueMinWait + rescueMinProbe + 2*time.Second; took > limit {
		t.Fatalf("up after %v, want under %v", took, limit)
	}
	eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)
}
