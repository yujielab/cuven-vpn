package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

// TestTunnelUplinkBBR3: with agile's BBRv3 (not a stand-in), the HTTPS/3 carrier uploads with it, it stays in
// effect through traffic, and patch 19's guard never replaces it (CCFallbacks 0).
func TestTunnelUplinkBBR3(t *testing.T) {
	tunnel, env := openCCTunnel(t, TunnelCCBBR3, nil, bbr3.NewQUIC)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for range 200 {
		assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	}
	st, ok := tunnel.UplinkCC()
	if !ok || st.InEffect != TunnelCCBBR3 || st.BBR3Unavailable || st.CCFallbacks != 0 || st.Err != nil {
		t.Fatalf("%+v (ok %v)", st, ok)
	}
}
