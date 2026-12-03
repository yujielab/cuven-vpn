//go:build advlab

package emulate

import (
	"math"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

var t0 = time.Unix(1000, 0)

func flow(clientPort, serverPort uint16, server string) Flow {
	return Flow{Proto: UDP, Client: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), clientPort),
		Server: netip.AddrPortFrom(netip.MustParseAddr(server), serverPort)}
}

// send offers n packets of size bytes every gap and returns the delivered count and the last arrival.
func send(l *Link, f Flow, n, size int, gap time.Duration, start time.Time) (int, time.Time) {
	delivered, last := 0, time.Time{}
	for i := range n {
		at, reason := l.Process(start.Add(time.Duration(i)*gap), Packet{Size: size, Flow: f})
		if reason == Delivered {
			delivered++
			last = at
		}
	}
	return delivered, last
}

func TestRateAndQueue(t *testing.T) {
	// 10 Mbit/s: 1250-byte packets take 1 ms each. 100 packets offered at once queue up to 64 KiB (52 packets).
	l := NewLink(Config{RateBps: 10_000_000, Delay: 20 * time.Millisecond}, 1)
	delivered, last := send(l, flow(1, 443, "198.51.100.1"), 100, 1250, 0, t0)
	if delivered != 52 || l.Stats().Queue != 48 {
		t.Fatalf("%d delivered, stats %+v", delivered, l.Stats())
	}
	if got, want := last.Sub(t0), 52*time.Millisecond+20*time.Millisecond; got != want {
		t.Fatalf("last arrival %v, want %v", got, want)
	}
	// Paced at the rate, nothing is dropped and the throughput is the rate.
	l = NewLink(Config{RateBps: 10_000_000}, 1)
	delivered, last = send(l, flow(1, 443, "198.51.100.1"), 1000, 1250, time.Millisecond, t0)
	if delivered != 1000 {
		t.Fatalf("%d delivered", delivered)
	}
	if bps := float64(1000*1250*8) / last.Sub(t0).Seconds(); math.Abs(bps-10e6)/10e6 > 0.01 {
		t.Fatalf("throughput %.0f bit/s", bps)
	}
}

func TestLossModels(t *testing.T) {
	l := NewLink(Config{Loss: 0.1}, 7)
	delivered, _ := send(l, flow(1, 443, "198.51.100.1"), 100000, 100, time.Microsecond, t0)
	if rate := 1 - float64(delivered)/100000; math.Abs(rate-0.1) > 0.005 {
		t.Fatalf("Bernoulli loss %.4f", rate)
	}
	// Gilbert-Elliott: stationary bad share p/(p+r) = 0.01/(0.01+0.1) ≈ 0.0909; loss ≈ that × 0.5.
	ge := &GilbertElliott{PGoodToBad: 0.01, PBadToGood: 0.1, LossBad: 0.5}
	l = NewLink(Config{GE: ge}, 7)
	delivered, _ = send(l, flow(1, 443, "198.51.100.1"), 200000, 100, time.Microsecond, t0)
	if rate, want := 1-float64(delivered)/200000, 0.5*0.01/0.11; math.Abs(rate-want) > 0.005 {
		t.Fatalf("Gilbert-Elliott loss %.4f, want %.4f", rate, want)
	}
	// One seed, one outcome.
	a, _ := send(NewLink(Config{Loss: 0.3}, 9), flow(1, 443, "198.51.100.1"), 1000, 100, 0, t0)
	b, _ := send(NewLink(Config{Loss: 0.3}, 9), flow(1, 443, "198.51.100.1"), 1000, 100, 0, t0)
	if a != b {
		t.Fatal("same seed, different outcome")
	}
}

// TestPolicerScopes is the mechanism matrix the hop emulator needs: which change of endpoint escapes which
// throttle.
func TestPolicerScopes(t *testing.T) {
	base := flow(5000, 443, "198.51.100.1")
	for _, c := range []struct {
		scope Scope
		other Flow
		fresh bool // whether other gets a fresh bucket
	}{
		{ScopeFlow, flow(5001, 443, "198.51.100.1"), true},
		{ScopePort, flow(5001, 443, "198.51.100.1"), false},
		{ScopePort, flow(5000, 8443, "198.51.100.1"), true},
		{ScopeAddress, flow(5000, 8443, "198.51.100.1"), false},
		{ScopeAddress, flow(5000, 443, "198.51.100.2"), true},
		{ScopeClient, flow(5001, 8443, "198.51.100.2"), false},
		{ScopeLink, flow(5001, 8443, "198.51.100.2"), false},
	} {
		l := NewLink(Config{Policers: []Policer{{Scope: c.scope, Bps: 8000, Burst: 10_000}}}, 1)
		if d, _ := send(l, base, 20, 1000, 0, t0); d != 10 {
			t.Fatalf("scope %d: %d of the burst delivered", c.scope, d)
		}
		d, _ := send(l, c.other, 1, 1000, 0, t0)
		if (d == 1) != c.fresh {
			t.Fatalf("scope %d, other flow %+v: delivered %d", c.scope, c.other, d)
		}
	}
	// A QUIC-only throttle spares TCP.
	l := NewLink(Config{Policers: []Policer{{Match: MatchQUIC, Bps: 8000, Burst: 1000}}}, 1)
	if _, r := l.Process(t0, Packet{Size: 1000, Flow: base, QUIC: true}); r != Delivered {
		t.Fatal("first QUIC packet dropped")
	}
	if _, r := l.Process(t0, Packet{Size: 1000, Flow: base, QUIC: true}); r != DroppedPolicer {
		t.Fatal("QUIC over the burst passed")
	}
	tcp := base
	tcp.Proto = TCP
	if _, r := l.Process(t0, Packet{Size: 1000, Flow: tcp}); r != Delivered {
		t.Fatal("TCP was throttled by a QUIC-only policer")
	}
}

func TestBlackoutBlockJitter(t *testing.T) {
	l := NewLink(Config{Blackouts: []Window{{From: time.Second, To: 2 * time.Second}}}, 1)
	f := flow(1, 443, "198.51.100.1")
	for _, c := range []struct {
		at   time.Duration
		want Reason
	}{{0, Delivered}, {time.Second, DroppedBlackout}, {1999 * time.Millisecond, DroppedBlackout}, {2 * time.Second, Delivered}} {
		if _, r := l.Process(t0.Add(c.at), Packet{Size: 100, Flow: f}); r != c.want {
			t.Fatalf("at %v: %d", c.at, r)
		}
	}
	l = NewLink(Config{Block: MatchQUICLong, BlockOn: true}, 1)
	if _, r := l.Process(t0, Packet{Size: 1200, Flow: f, QUIC: true, QUICLong: true}); r != DroppedBlocked {
		t.Fatal("long header not blocked")
	}
	if _, r := l.Process(t0, Packet{Size: 1200, Flow: f, QUIC: true}); r != Delivered {
		t.Fatal("short header blocked")
	}
	// Jitter never reorders.
	l = NewLink(Config{Delay: 10 * time.Millisecond, Jitter: 50 * time.Millisecond}, 3)
	var last time.Time
	for i := range 1000 {
		at, _ := l.Process(t0.Add(time.Duration(i)*time.Millisecond), Packet{Size: 100, Flow: f})
		if at.Before(last) {
			t.Fatalf("packet %d reordered", i)
		}
		last = at
	}
}

func TestApply(t *testing.T) {
	tr := &trace.Trace{Meta: trace.Meta{Name: "x", Source: trace.SourceSynthetic}}
	for i := range 100 {
		dir := trace.Up
		if i%2 == 1 {
			dir = trace.Down
		}
		tr.Records = append(tr.Records, trace.Record{T: time.Duration(i) * time.Millisecond, Dir: dir, Size: 1000,
			Class: trace.ClassQUICShort})
	}
	out, up, down := Apply(tr, Config{Delay: 5 * time.Millisecond}, Config{Loss: 0.5}, 11)
	if err := out.Validate(); err != nil {
		t.Fatal(err)
	}
	if up.Delivered != 50 || down.Delivered+down.Loss != 50 || len(out.Records) != int(up.Delivered+down.Delivered) {
		t.Fatalf("up %+v down %+v, %d records", up, down, len(out.Records))
	}
}

// TestPacketConn delays and drops real datagrams.
func TestPacketConn(t *testing.T) {
	a, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	conn := &PacketConn{PacketConn: a, Link: NewLink(Config{Delay: 50 * time.Millisecond,
		Blackouts: []Window{{From: 10 * time.Millisecond, To: time.Hour}}}, 1), Classify: QUICClassifier}
	start := time.Now()
	if _, err := conn.WriteTo([]byte{0x40, 1}, b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := b.ReadFrom(buf); err != nil || time.Since(start) < 45*time.Millisecond {
		t.Fatalf("read after %v: %v", time.Since(start), err)
	}
	time.Sleep(15 * time.Millisecond)
	_, _ = conn.WriteTo([]byte{0x40, 2}, b.LocalAddr())
	_ = b.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, _, err := b.ReadFrom(buf); err == nil {
		t.Fatal("a datagram crossed the blackout")
	}
}

// TestPolicersChargeOnlyWhatPasses: a packet a later policer drops costs the earlier ones nothing; a zero burst
// gets the default; a shared epoch aligns blackouts.
func TestPolicersChargeOnlyWhatPasses(t *testing.T) {
	f := flow(1, 443, "198.51.100.1")
	l := NewLink(Config{Policers: []Policer{{Bps: 8, Burst: 1000}, {Bps: 8, Burst: 100}}}, 1)
	if _, r := l.Process(t0, Packet{Size: 500, Flow: f}); r != DroppedPolicer {
		t.Fatal("second policer did not drop")
	}
	if _, r := l.Process(t0, Packet{Size: 100, Flow: f}); r != Delivered {
		t.Fatal("the dropped packet was charged to the first policer")
	}
	if _, r := NewLink(Config{Policers: []Policer{{Bps: 1e9}}}, 1).Process(t0, Packet{Size: 1200, Flow: f}); r != Delivered {
		t.Fatal("zero burst drops everything")
	}
	epoch := t0
	cfg := Config{Epoch: epoch, Blackouts: []Window{{From: 0, To: time.Second}}}
	if _, r := NewLink(cfg, 1).Process(t0.Add(500*time.Millisecond), Packet{Size: 1, Flow: f}); r != DroppedBlackout {
		t.Fatal("blackout not measured from the epoch")
	}
}

// TestPacketConnOrder: datagrams arrive in the order the link releases them.
func TestPacketConnOrder(t *testing.T) {
	a, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	b, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer b.Close()
	conn := &PacketConn{PacketConn: a, Link: NewLink(Config{Delay: 5 * time.Millisecond}, 1)}
	const n = 2000
	go func() {
		for i := range n {
			_, _ = conn.WriteTo([]byte{byte(i >> 8), byte(i)}, b.LocalAddr())
		}
	}()
	buf := make([]byte, 4)
	prev := -1
	for range n {
		_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := b.ReadFrom(buf); err != nil {
			break
		}
		i := int(buf[0])<<8 | int(buf[1])
		if i < prev {
			t.Fatalf("datagram %d after %d", i, prev)
		}
		prev = i
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteTo([]byte{1}, b.LocalAddr()); err != net.ErrClosed {
		t.Fatalf("write after close: %v", err)
	}
}

// TestLossWindows: the extra loss applies only inside its window, at about its rate.
func TestLossWindows(t *testing.T) {
	l := NewLink(Config{LossWindows: []LossWindow{{Window: Window{From: time.Second, To: 2 * time.Second}, Loss: 0.2}}}, 5)
	f := flow(1, 443, "198.51.100.1")
	lost := [3]int{}
	for i := range 30000 {
		at := time.Duration(i) * 100 * time.Microsecond
		if _, r := l.Process(t0.Add(at), Packet{Size: 100, Flow: f}); r == DroppedLoss {
			lost[at/time.Second]++
		}
	}
	if lost[0] != 0 || lost[2] != 0 || lost[1] < 1800 || lost[1] > 2200 {
		t.Fatalf("losses per second %v, want 0, about 2000, 0", lost)
	}
}
