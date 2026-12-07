package wg

import (
	"net/netip"
	"testing"
	"time"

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
		got := term.features(cuventransport.ClientFeatures{}).Bits.Has(negTrm)
		if got != c.want {
			t.Errorf("TCPTermination %v, mode %d: asks trm %v, want %v", c.on, c.mode, got, c.want)
		}
	}
	term := newTCPTerm(Config{TCPTermination: true, Mode: ModeStandard}, &carrierManager{}, newMemoryTUN(1280), nil, 1280)
	for _, m := range []Mode{ModeSmart, ModeHighSecurity, ModeUnset} {
		term.setMode(m)
		if term.features(cuventransport.ClientFeatures{}).Bits.Has(negTrm) || term.route(tcpPacket4(0x02)) {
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
	if term.wanted() || term.route(tcpPacket4(0x02)) || term.features(cuventransport.ClientFeatures{}).Bits.Has(negTrm) {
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
