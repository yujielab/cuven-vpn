package wg

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// openCCTunnel opens a tunnel on the HTTPS/3 carrier with cfg's controller
// settings, newBBR3 standing in for agile's BBRv3.
func openCCTunnel(t *testing.T, cc TunnelCC, chooser func() TunnelCC, bbr3 func() congestion.Controller) (*Tunnel, *testEnv) {
	t.Helper()
	saved := newBBR3
	newBBR3 = bbr3
	t.Cleanup(func() { newBBR3 = saved })
	env := newTestEnv(t, true, 0)
	cfg := env.cfg
	cfg.TunnelCC, cfg.CCChooser = cc, chooser
	// The tunnel lives as long as Open's context: until the test ends.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	tunnel, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	if tunnel.Carrier() != "https3" {
		t.Fatalf("carrier %s", tunnel.Carrier())
	}
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	return tunnel, env
}

// DESIGN17 E4/E7: 自动 is resolved once per carrier connection, the upload
// controller follows it after authorization (BBRv3 here), SetUplinkCC
// switches it within patch 19's 10 s rule, and 断路器 is in effect only
// where the relay granted tcc. Packets flow throughout.
func TestTunnelUplinkCC(t *testing.T) {
	var asked atomic.Int64
	chooser := func() TunnelCC { asked.Add(1); return TunnelCCBBR3 }
	tunnel, env := openCCTunnel(t, TunnelCCAuto, chooser, congestion.BBRv1)
	// Once per carrier connection, so the NEG bits and the upload controller
	// follow the same answer.
	if n := asked.Load(); n != 1 {
		t.Fatalf("自动 asked its chooser %d times for one carrier connection", n)
	}
	st, ok := tunnel.UplinkCC()
	if !ok || st.Requested != TunnelCCBBR3 || st.InEffect != TunnelCCBBR3 || st.BBR3Unavailable || st.CCFallbacks != 0 {
		t.Fatalf("after connecting: %+v (ok %v)", st, ok)
	}
	if err := tunnel.SetUplinkCC(TunnelCCNewReno); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
		t.Fatalf("a switch within 10 s: %v", err)
	}
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCBBR3 {
		t.Fatalf("a refused switch changed the controller: %+v", st)
	}
	interval := quic.CongestionControlInterval
	quic.CongestionControlInterval = 0
	t.Cleanup(func() { quic.CongestionControlInterval = interval })
	if err := tunnel.SetUplinkCC(TunnelCCNewReno); err != nil {
		t.Fatalf("%v (carrier %s)", err, tunnel.Carrier())
	}
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCNewReno || st.Requested != TunnelCCNewReno {
		t.Fatalf("after switching to NewReno: %+v", st)
	}
	if err := tunnel.SetUplinkCC(TunnelCCBreaker); err != nil {
		t.Fatal(err)
	}
	granted := tunnel.RelayGranted().Has(cuventransport.NegTCC)
	if st, _ := tunnel.UplinkCC(); st.Requested != TunnelCCBreaker || (st.InEffect == TunnelCCBreaker) != granted {
		t.Fatalf("断路器 (tcc granted %v): %+v", granted, st)
	}
	if err := tunnel.SetUplinkCC(TunnelCCAuto); err == nil {
		t.Fatal("SetUplinkCC took 自动 itself")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
}

// Until agile's BBRv3 lands, BBRv3 uploads with NewReno and says so.
func TestTunnelUplinkCCWithoutBBR3(t *testing.T) {
	tunnel, _ := openCCTunnel(t, TunnelCCBBR3, nil, nil)
	st, ok := tunnel.UplinkCC()
	if !ok || st.Requested != TunnelCCBBR3 || st.InEffect != TunnelCCNewReno || !st.BBR3Unavailable {
		t.Fatalf("%+v (ok %v)", st, ok)
	}
}
