package cuventransport

import (
	"bytes"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// TestDatagramCapsuleRoundTrip: what a reliable sender writes is what every Solomon peer's capsule reader returns.
func TestDatagramCapsuleRoundTrip(t *testing.T) {
	var wire []byte
	envelopes := [][]byte{{1}, bytes.Repeat([]byte{0xab}, 1200), bytes.Repeat([]byte{7}, MaxDatagramSize)}
	for _, e := range envelopes {
		wire = AppendDatagramCapsule(wire, e)
	}
	parser := http3.NewCapsuleParser(bytes.NewReader(wire))
	var scratch [MaxDatagramSize]byte
	for i, want := range envelopes {
		got, err := ReadConnectUDPCapsule(parser, scratch[:])
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("capsule %d: %d bytes, err %v; want %d bytes", i, len(got), err, len(want))
		}
	}
}

type fakeReliableStream struct {
	mu      sync.Mutex
	unsent  int
	blocked int // TryWriteAll calls answered ErrWouldBlock (flow control)
	written [][]byte
}

func (f *fakeReliableStream) TryWriteAll(b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.blocked > 0 {
		f.blocked--
		return quic.ErrWouldBlock
	}
	f.written = append(f.written, bytes.Clone(b))
	f.unsent += len(b)
	return nil
}

func (f *fakeReliableStream) UnsentBytes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unsent
}

// TestSendReliableNeverDrops: over the backlog bound, or with the peer's window closed, the sender waits and then
// writes; it gives up only when done closes. (The DATAGRAM path's capsule fallback drops in both cases.)
func TestSendReliableNeverDrops(t *testing.T) {
	s := &fakeReliableStream{unsent: 100 << 10, blocked: 3}
	backlog := func() int { return 16 << 10 }
	go func() {
		time.Sleep(20 * time.Millisecond)
		s.mu.Lock()
		s.unsent = 0
		s.mu.Unlock()
	}()
	var scratch []byte
	start := time.Now()
	if !SendReliable(s, []byte("envelope"), backlog, nil, &scratch) {
		t.Fatal("SendReliable gave up")
	}
	if time.Since(start) < 15*time.Millisecond {
		t.Fatal("SendReliable wrote past the backlog bound")
	}
	if len(s.written) != 1 || !bytes.Equal(s.written[0], AppendDatagramCapsule(nil, []byte("envelope"))) {
		t.Fatalf("written %x", s.written)
	}
	s.mu.Lock()
	s.unsent = 1 << 20
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { time.Sleep(10 * time.Millisecond); close(done) }()
	if SendReliable(s, []byte("late"), backlog, done, &scratch) {
		t.Fatal("SendReliable wrote after done")
	}
}

// TestReliableBacklog: the bound follows the connection's rate and never falls under the floor.
func TestReliableBacklog(t *testing.T) {
	if got := ReliableBacklog(0, 0); got != reliableMinBacklog {
		t.Fatalf("no RTT: %d", got)
	}
	if got := ReliableBacklog(200_000, 80*time.Millisecond); got != reliableMinBacklog { // 20 Mbit/s: 12.5 KB per 5 ms
		t.Fatalf("20 Mbit/s: %d", got)
	}
	if got := ReliableBacklog(2_000_000, 80*time.Millisecond); got != 125_000 { // 200 Mbit/s
		t.Fatalf("200 Mbit/s: %d", got)
	}
}

// TestRelayGrantsReliableCarriage: rc is granted only where the relay offers it, only on HTTPS/3, only to a client
// that asks, and a session granted it gets no fec, spl or dup (nothing of its goes as a DATAGRAM).
func TestRelayGrantsReliableCarriage(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	ask := ClientFeatures{SessionID: [SessionIDSize]byte{1}, CoverLevel: 1, Bits: NegSetOf(NegRC, NegFEC, NegSpl, NegDup)}.Header()
	plain := ClientFeatures{SessionID: [SessionIDSize]byte{2}, CoverLevel: 1, Bits: NegSetOf(NegFEC, NegSpl)}.Header()
	for _, test := range []struct {
		name           string
		offer          NegSet
		features       string
		wantH3, wantH2 NegSet
	}{
		{"offered and asked", NegSetOf(NegRC, NegFEC, NegSpl, NegDup), ask, NegSetOf(NegRC), NegSetOf(NegDup)},
		{"not offered", NegSetOf(NegFEC, NegSpl, NegDup), ask, NegSetOf(NegFEC, NegSpl, NegDup), NegSetOf(NegDup)},
		{"not asked", NegSetOf(NegRC, NegFEC, NegSpl), plain, NegSetOf(NegFEC, NegSpl), 0},
	} {
		f := tcpStartRelay(t, RelayConfig{Key: key, Negotiation: Negotiation{Offer: test.offer}}, HTTPS3Options{MaxCoverLevel: 2})
		stream := f.dialTCP(t).open(t, key, test.features)
		_, response := tcpConnectUDP(t, newH3Client(t, f.h3().mustDial(t)), key, test.features)
		for carrier, c := range map[string]struct {
			h    http.Header
			want NegSet
		}{"h2": {stream.response.Header, test.wantH2}, "h3": {response.Header, test.wantH3}} {
			if got, want := c.h.Get(RelayXHeader), (RelayExtras{Granted: c.want}).Header(); got != want {
				t.Errorf("%s over %s: Cuven-Relay-X %q, want %q", test.name, carrier, got, want)
			}
		}
	}
}

// TestReliableDownlinkIsPlainBBRv1 pins 高安全's download controller (lead, SGT 12/9; docs/research/solomon-loss2.md
// §1): an rc session gets police.Wrap(solcc.BBRv1()), never the loss-compensating controller, also on a relay running
// -trm-cc losstol; the lab arm SetReliableKeepController leaves the connection's controller alone.
func TestReliableDownlinkIsPlainBBRv1(t *testing.T) {
	oldSwitch, oldLT := trmSwitch, TrmLossTolerant
	t.Cleanup(func() { trmSwitch, TrmLossTolerant = oldSwitch, oldLT; SetReliableKeepController(false) })
	var installed congestion.Controller
	trmSwitch = func(_ *quic.Conn, c congestion.Controller) error { installed = c; return nil }
	conn := &quic.Conn{}
	for _, lossTol := range []bool{false, true} {
		TrmLossTolerant = func() bool { return lossTol }
		installed = nil
		h := &relayHub{counters: &RelayCounters{}}
		if !h.applyReliableDownlink(conn, grant{bits: NegSetOf(NegRC)}) {
			t.Fatalf("losstol relay %v: rc downlink not installed", lossTol)
		}
		inner := installed
		if g, ok := installed.(interface{ Inner() congestion.Controller }); ok {
			inner = g.Inner()
		}
		if _, lt := inner.(losstol.AmbientLossSetter); lt {
			t.Errorf("losstol relay %v: rc downlink is the loss-compensating controller %T", lossTol, inner)
		}
		if got, want := fmt.Sprintf("%T", inner), fmt.Sprintf("%T", congestion.BBRv1()); got != want {
			t.Errorf("losstol relay %v: rc downlink %s, want BBRv1 %s", lossTol, got, want)
		}
		if h.counters.CarrierCCBBR1.Load() != 1 {
			t.Errorf("losstol relay %v: CarrierCCBBR1 %d, want 1", lossTol, h.counters.CarrierCCBBR1.Load())
		}
	}
	SetReliableKeepController(true)
	installed = nil
	if (&relayHub{counters: &RelayCounters{}}).applyReliableDownlink(conn, grant{bits: NegSetOf(NegRC)}) || installed != nil {
		t.Error("SetReliableKeepController: the controller was changed")
	}
}
