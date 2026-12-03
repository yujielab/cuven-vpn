package wg

import (
	"context"
	"errors"
	"net"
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
	return openCCTunnelOffering(t, 0, cc, chooser, bbr3)
}

// openCCTunnelOffering is openCCTunnel against a relay whose WP-NEG offer is
// offer.
func openCCTunnelOffering(t *testing.T, offer cuventransport.NegSet, cc TunnelCC, chooser func() TunnelCC, bbr3 func() congestion.Controller) (*Tunnel, *testEnv) {
	t.Helper()
	saved := newBBR3
	newBBR3 = bbr3
	t.Cleanup(func() { newBBR3 = saved })
	env := newTestEnv(t, true, 0)
	if offer != 0 {
		// The relay grants a downlink controller only where it can switch it
		// (edge's DownlinkSwitch): here through patch 19, BBRv1 standing in for BBRv3.
		savedSwitch := cuventransport.DownlinkSwitch
		cuventransport.DownlinkSwitch = func(conn *quic.Conn, controller cuventransport.NegBit) error {
			if controller == cuventransport.NegBB3 {
				return conn.SetCongestionControl(congestion.BBRv1())
			}
			return conn.SetCongestionControl(congestion.NewReno())
		}
		t.Cleanup(func() { cuventransport.DownlinkSwitch = savedSwitch })
		restartRelayOffering(t, env, offer)
	}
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
	// This relay grants nothing: 断路器 cannot take effect, and says so.
	if tunnel.RelayGranted().Has(cuventransport.NegTCC) {
		t.Fatal("the test relay granted tcc")
	}
	if err := tunnel.SetUplinkCC(TunnelCCBreaker); !errors.Is(err, ErrBreakerNotGranted) {
		t.Fatalf("断路器 without tcc: %v", err)
	}
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCNewReno || !errors.Is(st.Err, ErrBreakerNotGranted) {
		t.Fatalf("after a refused 断路器: %+v", st)
	}
	if err := tunnel.SetUplinkCC(TunnelCCAuto); err == nil {
		t.Fatal("SetUplinkCC took 自动 itself")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
}

// 断路器 asked for without the relay's tcc grant while BBRv3 is installed falls
// to NewReno (moving away from BBRv3 was asked), reporting why; packets flow.
// Within patch 19's 10 s, that change is refused and BBRv3 honestly stays.
func TestTunnelUplinkCCBreakerNotGrantedFallsToNewReno(t *testing.T) {
	tunnel, env := openCCTunnel(t, TunnelCCBBR3, nil, congestion.BBRv1)
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCBBR3 {
		t.Fatalf("after connecting: %+v", st)
	}
	if err := tunnel.SetUplinkCC(TunnelCCBreaker); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
		t.Fatalf("断路器 without tcc within 10 s: %v", err)
	}
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCBBR3 || !errors.Is(st.Err, quic.ErrCongestionControlTooSoon) {
		t.Fatalf("a refused fall to NewReno: %+v", st)
	}
	interval := quic.CongestionControlInterval
	quic.CongestionControlInterval = 0
	t.Cleanup(func() { quic.CongestionControlInterval = interval })
	if err := tunnel.SetUplinkCC(TunnelCCBreaker); !errors.Is(err, ErrBreakerNotGranted) {
		t.Fatalf("断路器 without tcc: %v", err)
	}
	st, _ := tunnel.UplinkCC()
	if st.Requested != TunnelCCBreaker || st.InEffect != TunnelCCNewReno || !errors.Is(st.Err, ErrBreakerNotGranted) {
		t.Fatalf("after 断路器 without tcc: %+v", st)
	}
	// Back to BBRv3 works: the state says NewReno is installed.
	if err := tunnel.SetUplinkCC(TunnelCCBBR3); err != nil {
		t.Fatal(err)
	}
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCBBR3 || st.Err != nil {
		t.Fatalf("back to BBRv3: %+v", st)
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

// restartRelayOffering replaces env's relay with one on the same address
// whose WP-NEG offer is offer.
func restartRelayOffering(t *testing.T, env *testEnv, offer cuventransport.NegSet) {
	t.Helper()
	env.stopRelay()
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(env.relayAddr))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	cfg := cuventransport.RelayConfig{
		Key: env.relayKey, Upstream: env.server.addr, Version: env.version, MaxPeersPerIP: 64,
		Negotiation: cuventransport.Negotiation{Offer: offer},
	}
	go func() {
		done <- cuventransport.ServeHTTPS3Relay(ctx, listener, env.tlsConfig, cfg, cuventransport.HTTPS3Options{})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("relay: %v", err)
		}
	})
}

// 断路器 where the relay grants tcc: in effect (patch 15 on) after
// connecting; a switch to BBRv3 turns the bypass off; a refused switch away
// from 断路器 leaves it, and its report, as it was.
func TestTunnelUplinkCCBreaker(t *testing.T) {
	tunnel, env := openCCTunnelOffering(t, cuventransport.NegSetOf(cuventransport.NegTCC, cuventransport.NegBB3), TunnelCCBreaker, nil, congestion.BBRv1)
	if !tunnel.RelayGranted().Has(cuventransport.NegTCC) {
		t.Fatal("the relay did not grant tcc")
	}
	h3 := tunnel.mgr.current.Load().conn.(*https3Carrier)
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCBreaker || !h3.bypassing() {
		t.Fatalf("after connecting with 断路器: %+v (bypassing %v)", st, h3.bypassing())
	}
	if err := tunnel.SetUplinkCC(TunnelCCBBR3); err != nil {
		t.Fatal(err)
	}
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCBBR3 || h3.bypassing() {
		t.Fatalf("after switching to BBRv3: %+v (bypassing %v)", st, h3.bypassing())
	}
	interval := quic.CongestionControlInterval
	t.Cleanup(func() { quic.CongestionControlInterval = interval })
	quic.CongestionControlInterval = 0
	if err := tunnel.SetUplinkCC(TunnelCCBreaker); err != nil {
		t.Fatal(err)
	}
	quic.CongestionControlInterval = time.Hour
	if err := tunnel.SetUplinkCC(TunnelCCBBR3); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
		t.Fatalf("a switch within the interval: %v", err)
	}
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCBreaker || st.Requested != TunnelCCBBR3 || !h3.bypassing() || st.Err == nil {
		t.Fatalf("after a refused switch away from 断路器: %+v (bypassing %v)", st, h3.bypassing())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
}

// zeroWindow starts cleanly, then reports a zero window once it has sent a
// packet: the fork's guard replaces it with NewReno.
type zeroWindow struct {
	congestion.Controller
	sent atomic.Bool
}

func (z *zeroWindow) OnPacketSent(p congestion.SentPacket) {
	z.sent.Store(true)
	z.Controller.OnPacketSent(p)
}

func (z *zeroWindow) Window() int {
	if z.sent.Load() {
		return 0
	}
	return z.Controller.Window()
}

// waitFallbacks waits until the connection counts n fallbacks.
func waitFallbacks(t *testing.T, tunnel *Tunnel, n uint64) UplinkCCStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, _ := tunnel.UplinkCC()
		if st.CCFallbacks >= n || time.Now().After(deadline) {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// After the guard replaced BBRv3 with NewReno, NewReno is what UplinkCC
// reports in effect.
func TestTunnelUplinkCCAfterFallback(t *testing.T) {
	tunnel, _ := openCCTunnel(t, TunnelCCBBR3, nil, func() congestion.Controller { return &zeroWindow{Controller: congestion.BBRv1()} })
	st := waitFallbacks(t, tunnel, 1)
	if st.CCFallbacks != 1 || st.InEffect != TunnelCCNewReno || st.Requested != TunnelCCBBR3 {
		t.Fatalf("%+v", st)
	}
}

// A client that reads the relay's answer before it has confirmed the
// handshake (HANDSHAKE_DONE lost) cannot install BBRv3 yet: it retries until
// it can, instead of uploading with NewReno for the connection's life.
func TestTunnelUplinkCCRetriesUntilConfirmed(t *testing.T) {
	saved := setCongestionControl
	var refusals atomic.Int64
	setCongestionControl = func(c *quic.Conn, ctrl congestion.Controller) error {
		if refusals.Add(1) <= 3 {
			return quic.ErrHandshakeNotConfirmed
		}
		return c.SetCongestionControl(ctrl)
	}
	t.Cleanup(func() { setCongestionControl = saved })
	tunnel, _ := openCCTunnel(t, TunnelCCBBR3, nil, congestion.BBRv1)
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, _ := tunnel.UplinkCC()
		if st.InEffect == TunnelCCBBR3 && st.Err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("BBRv3 never installed after the handshake was confirmed: %+v (%d attempts)", st, refusals.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A healthy BBRv3 installed after an earlier fallback on the same connection
// is reported in effect: only fallbacks since its install count.
func TestTunnelUplinkCCAfterEarlierFallback(t *testing.T) {
	var bad atomic.Bool
	bad.Store(true)
	tunnel, _ := openCCTunnel(t, TunnelCCBBR3, nil, func() congestion.Controller {
		if bad.Load() {
			return &zeroWindow{Controller: congestion.BBRv1()}
		}
		return congestion.BBRv1()
	})
	if st := waitFallbacks(t, tunnel, 1); st.CCFallbacks != 1 || st.InEffect != TunnelCCNewReno {
		t.Fatalf("after the first, failing BBRv3: %+v", st)
	}
	interval := quic.CongestionControlInterval
	quic.CongestionControlInterval = 0
	t.Cleanup(func() { quic.CongestionControlInterval = interval })
	bad.Store(false)
	if err := tunnel.SetUplinkCC(TunnelCCNewReno); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.SetUplinkCC(TunnelCCBBR3); err != nil {
		t.Fatal(err)
	}
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCBBR3 || st.CCFallbacks != 1 {
		t.Fatalf("a healthy BBRv3 after an earlier fallback: %+v", st)
	}
}

// startFails is a BBRv3 stand-in that fails its Start.
type startFails struct{ congestion.Controller }

func (startFails) Start(congestion.State) { panic("start") }

// A BBRv3 that fails its Start is not installed (patch 19 is all or
// nothing): NewReno keeps sending, Err says why, no fallback is counted.
func TestTunnelUplinkCCStartFails(t *testing.T) {
	tunnel, _ := openCCTunnel(t, TunnelCCBBR3, nil, func() congestion.Controller { return startFails{congestion.BBRv1()} })
	st, _ := tunnel.UplinkCC()
	if st.InEffect != TunnelCCNewReno || !errors.Is(st.Err, quic.ErrCongestionControlStart) || st.CCFallbacks != 0 {
		t.Fatalf("%+v", st)
	}
}
