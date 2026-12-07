package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

// TestTunnelUplinkBBR3: the shipped client asks for BBRv3 only once bbr3.GatePassed; until then 「BBRv3（实验性）」
// uploads with NewReno and says so. With agile's BBRv3 installed (as the E6 lab does), the HTTPS/3 carrier uploads
// with it, it stays in effect through traffic, and patch 19's guard never replaces it (CCFallbacks 0).
func TestTunnelUplinkBBR3(t *testing.T) {
	t.Run("shipped", func(t *testing.T) {
		tunnel, _ := openCCTunnel(t, TunnelCCBBR3, nil, newBBR3)
		st, ok := tunnel.UplinkCC()
		// Conn numbers the carrier connection (decide's), whatever it is.
		want := UplinkCCStatus{Requested: TunnelCCBBR3, InEffect: TunnelCCNewReno, BBR3Unavailable: true, Conn: st.Conn}
		if bbr3.GatePassed {
			want.InEffect, want.BBR3Unavailable = TunnelCCBBR3, false
		}
		if !ok || st != want {
			t.Fatalf("GatePassed %v: %+v (ok %v), want %+v", bbr3.GatePassed, st, ok, want)
		}
	})
	t.Run("experimental", func(t *testing.T) {
		// EnableExperimentalBBR3: the shipped client (no newBBR3 from the gate) uploads with BBRv3 before the gate.
		EnableExperimentalBBR3(true)
		t.Cleanup(func() { EnableExperimentalBBR3(false) })
		tunnel, _ := openCCTunnel(t, TunnelCCBBR3, nil, nil)
		st, ok := tunnel.UplinkCC()
		if !ok || st.InEffect != TunnelCCBBR3 || st.BBR3Unavailable || st.Err != nil {
			t.Fatalf("%+v (ok %v)", st, ok)
		}
	})
	t.Run("lab", func(t *testing.T) {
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
	})
}
