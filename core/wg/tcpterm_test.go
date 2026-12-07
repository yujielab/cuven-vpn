package wg

import (
	"context"
	"errors"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// R1 item 4: trm is asked for only when TCPTermination is on and the effective mode is 标准; 智能, 高安全 and an
// unset mode never ask, and leaving 标准 stops asking (and splitting) at once.
func TestTCPTermModeGate(t *testing.T) {
	for _, c := range []struct {
		on   bool
		mode Mode
		want bool
	}{
		{true, ModeStandard, true},
		{true, ModeSmart, false},
		{true, ModeHighSecurity, false},
		{true, ModeUnset, false},
		{false, ModeStandard, false},
	} {
		term := newTCPTerm(Config{TCPTermination: c.on, Mode: c.mode}, &carrierManager{}, newMemoryTUN(1280), nil, 1280)
		got := term.features(cuventransport.ClientFeatures{}).Bits.Has(cuventransport.NegTrm)
		if got != c.want {
			t.Errorf("TCPTermination %v, mode %d: asks trm %v, want %v", c.on, c.mode, got, c.want)
		}
	}
	term := newTCPTerm(Config{TCPTermination: true, Mode: ModeStandard}, &carrierManager{}, newMemoryTUN(1280), nil, 1280)
	for _, m := range []Mode{ModeSmart, ModeHighSecurity, ModeUnset} {
		term.setMode(m)
		if term.features(cuventransport.ClientFeatures{}).Bits.Has(cuventransport.NegTrm) || term.route(tcpPacket4(0x02)) {
			t.Fatalf("mode %d: still asking for trm or splitting", m)
		}
		term.setMode(ModeStandard)
	}
}

// A tunnel without TCP-TERM has a nil tcpTerm: every method is a no-op (Tunnel.Close calls reset).
func TestTCPTermNilSafe(t *testing.T) {
	var term *tcpTerm
	term.reset()
	term.setMode(ModeStandard)
	if term.wanted() || term.route(tcpPacket4(0x02)) || term.features(cuventransport.ClientFeatures{}).Bits.Has(cuventransport.NegTrm) {
		t.Fatal("a nil tcpTerm acted")
	}
}

// R1: a terminated connection that lives longer than tcpTermLinger keeps its routing while its stream is open: a
// sweep at a later SYN (2 min + 1 s on) leaves it, and its next segment still goes to the netstack. Once the stream
// ends, the linger starts and a later sweep forgets it.
func TestTCPTermLongLivedFlow(t *testing.T) {
	clock := time.Now()
	term := newTCPTerm(Config{TCPTermination: true, Mode: ModeStandard}, &carrierManager{}, newMemoryTUN(1280), nil, 1280)
	term.now = func() time.Time { return clock }
	t.Cleanup(term.reset)
	a, _, _ := parseTCP(tcpPacket4(0x02))
	term.flows[a] = &tcpTermFlow{until: clock.Add(tcpTermLinger)}
	term.opened(a)
	clock = clock.Add(tcpTermLinger + time.Second)
	term.mu.Lock()
	term.sweep(clock) // as a new SYN B would
	term.mu.Unlock()
	if !term.route(tcpPacket4(0x10)) {
		t.Fatal("the long-lived connection's next segment left the netstack")
	}
	term.linger(a)
	clock = clock.Add(tcpTermLinger + time.Second)
	term.mu.Lock()
	term.sweep(clock)
	_, kept := term.flows[a]
	term.mu.Unlock()
	if kept {
		t.Fatal("a finished flow outlived its linger")
	}
}

func tcpPacket4(flags byte) []byte {
	p := make([]byte, 40)
	p[0], p[9] = 0x45, 6
	copy(p[12:16], []byte{10, 0, 0, 2})
	copy(p[16:20], []byte{192, 0, 2, 7})
	p[20], p[21], p[22], p[23] = 0xc3, 0x50, 0x01, 0xbb // 50000 → 443
	p[33] = flags
	return p
}

// parseTCP finds the 4-tuple and a connection's first SYN; fragments and non-TCP packets are not parsed.
func TestParseTCP(t *testing.T) {
	key, syn, ok := parseTCP(tcpPacket4(0x02))
	want := tcpTermKey{netip.MustParseAddrPort("10.0.0.2:50000"), netip.MustParseAddrPort("192.0.2.7:443")}
	if !ok || !syn || key != want {
		t.Fatalf("SYN: %v %v %v", key, syn, ok)
	}
	if _, syn, ok := parseTCP(tcpPacket4(0x12)); !ok || syn {
		t.Fatal("a SYN-ACK is not a first SYN")
	}
	frag := tcpPacket4(0x02)
	frag[6] = 0x20 // more fragments
	if _, _, ok := parseTCP(frag); ok {
		t.Fatal("parsed a fragment")
	}
	udp := tcpPacket4(0x02)
	udp[9] = 17
	if _, _, ok := parseTCP(udp); ok {
		t.Fatal("parsed UDP")
	}
	v6 := make([]byte, 60)
	v6[0], v6[6] = 0x60, 6
	v6[23], v6[39] = 1, 2
	v6[40], v6[41], v6[42], v6[43] = 0xc3, 0x50, 0x01, 0xbb
	v6[53] = 0x02
	if key, syn, ok := parseTCP(v6); !ok || !syn || key.dst.Port() != 443 || !key.src.Addr().Is6() {
		t.Fatalf("IPv6 SYN: %v %v %v", key, syn, ok)
	}
}

// openTermCCTunnel opens an HTTPS/3 tunnel with TCP-TERM on and mode, against a relay offering offer.
func openTermCCTunnel(t *testing.T, offer cuventransport.NegSet, mode Mode) *Tunnel {
	t.Helper()
	env := newTestEnv(t, true, 0)
	restartRelayOffering(t, env, offer)
	cfg := env.cfg
	cfg.TCPTermination, cfg.Mode = true, mode
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	tunnel, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	return tunnel
}

func waitUplinkCC(t *testing.T, tunnel *Tunnel, want TunnelCC, within time.Duration) UplinkCCStatus {
	t.Helper()
	var st UplinkCCStatus
	for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if st, _ = tunnel.UplinkCC(); st.InEffect == want {
			return st
		}
	}
	t.Fatalf("upload controller %+v, want %d", st, want)
	return st
}

// Lead decision (DECISIONS #7): with trm granted in 标准 the carrier uploads with a loss-tolerant controller (BBRv1
// until BBRv3 installs), Stats say so, and SetUplinkCC is refused; in 智能, or without the relay's grant, it stays
// NewReno; leaving 标准 returns to NewReno (past patch 19's 10 s rule).
func TestTCPTermLossTolerantUplink(t *testing.T) {
	trm := cuventransport.NegSetOf(cuventransport.NegTrm)
	t.Run("granted in 标准", func(t *testing.T) {
		tunnel := openTermCCTunnel(t, trm, ModeStandard)
		st := waitUplinkCC(t, tunnel, TunnelCCLossTol, 5*time.Second)
		if !st.TCPTermination {
			t.Fatalf("%+v", st)
		}
		if err := tunnel.SetUplinkCC(TunnelCCNewReno); !errors.Is(err, ErrUplinkCCPinned) {
			t.Fatalf("SetUplinkCC while pinned: %v", err)
		}
		tunnel.SetMode(ModeSmart)
		if st := waitUplinkCC(t, tunnel, TunnelCCNewReno, 15*time.Second); st.TCPTermination {
			t.Fatalf("after leaving 标准: %+v", st)
		}
	})
	t.Run("智能", func(t *testing.T) {
		tunnel := openTermCCTunnel(t, trm, ModeSmart)
		time.Sleep(200 * time.Millisecond)
		if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCNewReno || st.TCPTermination {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("not granted", func(t *testing.T) {
		tunnel := openTermCCTunnel(t, 0, ModeStandard)
		time.Sleep(200 * time.Millisecond)
		if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCNewReno || st.TCPTermination {
			t.Fatalf("%+v", st)
		}
	})
}

// R1: SetMode leaving 标准 while the loss-tolerant controller still waits for handshake confirmation ends on
// NewReno: the retry re-checks the mode under the controller lock and installs nothing.
func TestTCPTermLeaveStandardBeforeConfirmation(t *testing.T) {
	saved := setCongestionControl
	var confirmed atomic.Bool
	setCongestionControl = func(c *quic.Conn, ctrl congestion.Controller) error {
		if !confirmed.Load() {
			return quic.ErrHandshakeNotConfirmed
		}
		return c.SetCongestionControl(ctrl)
	}
	t.Cleanup(func() { setCongestionControl = saved })
	tunnel := openTermCCTunnel(t, cuventransport.NegSetOf(cuventransport.NegTrm), ModeStandard)
	tunnel.SetMode(ModeSmart)
	confirmed.Store(true)
	time.Sleep(300 * time.Millisecond) // well past the 20 ms retries
	if st, _ := tunnel.UplinkCC(); st.InEffect != TunnelCCNewReno || st.TCPTermination {
		t.Fatalf("after leaving 标准 before confirmation: %+v", st)
	}
}

// R1 minor: leaving 标准 reapplies the requested controller even when patch 19 first refuses it: the drop is
// retried until the requested controller is in.
func TestTCPTermDropReappliesRequested(t *testing.T) {
	tunnel := openTermCCTunnel(t, cuventransport.NegSetOf(cuventransport.NegTrm), ModeStandard)
	waitUplinkCC(t, tunnel, TunnelCCLossTol, 5*time.Second)
	h3 := tunnel.mgr.current.Load().conn.(*https3Carrier)
	newBBR3 = func() congestion.Controller { return congestion.BBRv1() } // restored by openTermCCTunnel's cleanup
	h3.cc.mu.Lock()
	h3.cc.requested = TunnelCCBBR3 // as 隧道拥塞控制 asked
	h3.cc.mu.Unlock()
	saved := setCongestionControl
	var calls atomic.Int64
	setCongestionControl = func(*quic.Conn, congestion.Controller) error {
		if calls.Add(1) == 2 { // NewReno goes in; the requested BBRv3's first apply is refused
			return errors.New("patch 19: changed within 10 s")
		}
		return nil
	}
	t.Cleanup(func() { setCongestionControl = saved })
	if err := h3.dropTCPTermCC(); err == nil {
		t.Fatal("the refused reapply was not reported")
	}
	if err := h3.dropTCPTermCC(); err != nil {
		t.Fatalf("second drop: %v", err)
	}
	h3.cc.mu.Lock()
	reapply, bbr3 := h3.cc.reapply, h3.cc.bbr3
	h3.cc.mu.Unlock()
	if reapply || !bbr3 {
		t.Fatalf("requested controller not reapplied: reapply %v, bbr3 %v", reapply, bbr3)
	}
}

// Batch 15 review: TCP-TERM never touches the process-wide BBRv3 gate, and its uplink is BBRv1 even where BBRv3
// installs (隧道拥塞控制 BBRv3 with the gate open); the lab knob alone gives the trm carrier BBRv3.
func TestTCPTermUplinkBBR1NeverTheGate(t *testing.T) {
	EnableExperimentalBBR3(false)
	if BBR3Installable() {
		t.Skip("BBRv3 installable before the test (gate passed in this build)")
	}
	tunnel := openTermCCTunnel(t, cuventransport.NegSetOf(cuventransport.NegTrm), ModeStandard)
	if st := waitUplinkCC(t, tunnel, TunnelCCLossTol, 5*time.Second); !st.TCPTermination {
		t.Fatalf("%+v", st)
	}
	if BBR3Installable() {
		t.Fatal("TCP-TERM opened the process-wide BBRv3 gate")
	}
	saved := newBBR3
	newBBR3 = bbr3.NewQUIC // the gate open: the trm carrier still gets the loss-tolerant controller
	t.Cleanup(func() { newBBR3 = saved; LabTCPTermUplinkBBR3(false); LossTolerantCC(true) })
	if _, cc := lossTolerant(); cc != TunnelCCLossTol {
		t.Fatalf("gate open: %v, want the loss-tolerant controller", cc)
	}
	LossTolerantCC(false)
	if _, cc := lossTolerant(); cc != TunnelCCBBR1 {
		t.Fatalf("LossTolerantCC off: %v, want BBRv1", cc)
	}
	LossTolerantCC(true)
	newBBR3 = nil
	LabTCPTermUplinkBBR3(true)
	if _, cc := lossTolerant(); cc != TunnelCCBBR3 || BBR3Installable() {
		t.Fatalf("lab knob: %v (gate %v), want BBRv3 without the gate", cc, BBR3Installable())
	}
}

// Batch 15 review: a finished flow's routing (its destination) is deleted when its linger ends, by a timer, not
// kept until a later SYN sweeps it; a flow whose stream is open is never deleted.
func TestTCPTermFlowExpiresAtLingerEnd(t *testing.T) {
	clock := time.Now()
	term := newTCPTerm(Config{TCPTermination: true, Mode: ModeStandard}, &carrierManager{}, newMemoryTUN(1280), nil, 1280)
	term.now = func() time.Time { return clock }
	var timers []func()
	term.after = func(_ time.Duration, f func()) *time.Timer { timers = append(timers, f); return nil }
	t.Cleanup(term.reset)
	key, _, _ := parseTCP(tcpPacket4(0x02))
	term.flows[key] = &tcpTermFlow{until: clock.Add(tcpTermLinger)}
	term.opened(key)
	term.linger(key) // the stream ended
	if len(timers) != 1 {
		t.Fatalf("%d timers after the stream ended", len(timers))
	}
	clock = clock.Add(tcpTermLinger + time.Second)
	timers[0]()
	if _, ok := term.flows[key]; ok {
		t.Fatal("the flow outlived its linger")
	}
	// An open stream's flow survives a stale timer.
	term.flows[key] = &tcpTermFlow{until: clock}
	term.linger(key)
	term.opened(key)
	clock = clock.Add(tcpTermLinger + time.Second)
	timers[len(timers)-1]()
	if _, ok := term.flows[key]; !ok {
		t.Fatal("an open flow was deleted")
	}
}
