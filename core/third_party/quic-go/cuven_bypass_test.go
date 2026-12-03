package quic

import (
	"errors"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/handshake"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/udp"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 15's pacing is max(1.25 × delivery rate, 2 Mbit/s) and
// never a fixed or configured rate.
func TestBypassPacing(t *testing.T) {
	b := ccBypass{enabled: true}
	now := monotime.Now()
	if r := b.pacingRate(); r != bypassMinRate {
		t.Fatalf("rate without samples %v, want the floor %v", r, bypassMinRate)
	}
	// 10 MB/s delivered over one RTT.
	b.sampleDelivery(now, 50*time.Millisecond, 50*time.Millisecond, 0)
	b.sampleDelivery(now.Add(50*time.Millisecond), 50*time.Millisecond, 50*time.Millisecond, 500_000)
	if r := b.pacingRate(); r != 1.25*10_000_000 {
		t.Fatalf("rate %v, want 1.25 × 10 MB/s", r)
	}
	// The EWMA moves by 1/8 towards a new sample.
	b.sampleDelivery(now.Add(100*time.Millisecond), 50*time.Millisecond, 50*time.Millisecond, 500_000)
	if r := b.rate; r != 10_000_000*7/8 {
		t.Fatalf("rate after an idle RTT %v", r)
	}
	// The budget holds a few packets and refills at the pacing rate.
	ok, _ := b.canSend(now, 1200)
	if !ok {
		t.Fatal("the first packet waits")
	}
	for range bypassBurst {
		b.sent(1200)
	}
	if ok, at := b.canSend(now, 1200); ok || !at.After(now) {
		t.Fatalf("an empty budget sends (%v, %v)", ok, at)
	}
}

// The circuit breaker: ≥ 10 % loss in 3 consecutive intervals turns the
// bypass off for BypassBreakerOff; a second trip within BypassBreakerWindow
// turns it off for the connection.
func TestBypassBreaker(t *testing.T) {
	b := ccBypass{enabled: true}
	now := monotime.Now()
	b.active(now)
	// Each interval's sends happen while the bypass is consulted (active),
	// which closes the intervals that ended.
	interval := func(sent, lost int) {
		b.active(now)
		for range sent {
			b.sent(0)
		}
		for range lost {
			bypassFrameHandler{&b}.OnLost(nil)
		}
		now = now.Add(BypassBreakerInterval)
	}
	interval(100, 10)
	interval(100, 10)
	interval(100, 9) // below 10 %: the run restarts
	interval(100, 20)
	interval(100, 20)
	if !b.active(now) {
		t.Fatal("off after two lossy intervals")
	}
	interval(100, 20)
	if b.active(now) || b.trips.Load() != 1 {
		t.Fatalf("not tripped after three (trips %d)", b.trips.Load())
	}
	now = now.Add(BypassBreakerOff)
	if !b.active(now) {
		t.Fatal("still off after BypassBreakerOff")
	}
	for range 3 {
		interval(100, 50)
	}
	if b.active(now) || !b.dead {
		t.Fatal("a second trip within the window did not turn the bypass off for good")
	}
	if b.active(now.Add(time.Hour)) {
		t.Fatal("a dead bypass came back")
	}
	if (&ccBypass{}).active(now) {
		t.Fatal("a bypass that was never enabled is active")
	}
}

type bypassSealer struct{}

func (bypassSealer) Seal(dst, src []byte, _ protocol.PacketNumber, _ []byte) []byte {
	return append(append(dst, src...), make([]byte, 16)...)
}
func (bypassSealer) EncryptHeader([]byte, *byte, []byte) {}
func (bypassSealer) Overhead() int                       { return 16 }
func (bypassSealer) KeyPhase() protocol.KeyPhaseBit      { return protocol.KeyPhaseZero }

type bypassSealing struct{}

func (bypassSealing) GetInitialSealer() (handshake.LongHeaderSealer, error) {
	return nil, errors.New("no")
}
func (bypassSealing) GetHandshakeSealer() (handshake.LongHeaderSealer, error) {
	return nil, errors.New("no")
}
func (bypassSealing) Get0RTTSealer() (handshake.LongHeaderSealer, error) {
	return nil, errors.New("no")
}
func (bypassSealing) Get1RTTSealer() (handshake.ShortHeaderSealer, error) { return bypassSealer{}, nil }

type bypassPNs struct{ next protocol.PacketNumber }

func (p *bypassPNs) PeekPacketNumber(protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	return p.next, protocol.PacketNumberLen2
}
func (p *bypassPNs) PopPacketNumber(protocol.PacketNumberSpace) protocol.PacketNumber {
	p.next++
	return p.next - 1
}

// bypassAcks hands out one ACK with many ranges, once, like the real tracker
// (taking it clears it).
type bypassAcks struct{ ack *wire.AckFrame }

func (a *bypassAcks) GetAckFrame(protocol.EncryptionLevel, monotime.Time, bool) *wire.AckFrame {
	ack := a.ack
	a.ack = nil
	return ack
}

func bigAck() *wire.AckFrame {
	ack := &wire.AckFrame{}
	for i := 20; i > 0; i-- {
		pn := protocol.PacketNumber(i * 1000)
		ack.AckRanges = append(ack.AckRanges, wire.AckRange{Smallest: pn, Largest: pn + 10})
	}
	return ack
}

// Cuven: AppendBypassPacket never takes an ACK it then drops: when the head
// datagram leaves no room for one, the ACK stays queued for an ACK-only
// packet, and a datagram that fits only without its length field still goes.
func TestAppendBypassPacketKeepsTheACK(t *testing.T) {
	const maxSize = 1280
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	for _, tc := range []struct {
		name    string
		payload int
		withAck bool
	}{
		{"small datagram: the ACK rides along", 200, true},
		{"datagram near the maximum: the ACK stays queued", int(estimateMaxPayloadSize(maxSize)) - 3, false},
	} {
		dq := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
		acks := &bypassAcks{ack: bigAck()}
		p := newPacketPacker(protocol.ConnectionID{}, func() protocol.ConnectionID { return connID }, nil, &bypassPNs{},
			nil, bypassSealing{}, nil, acks, dq, protocol.PerspectiveClient, nil)
		p.SetMaxDatagramFrameSize(protocol.MaxByteCount)
		if err := dq.Add(&wire.DatagramFrame{DataLenPresent: true, Data: make([]byte, tc.payload), Bypass: true}); err != nil {
			t.Fatal(err)
		}
		buf := udp.GetPacketBuffer()
		packet, err := p.AppendBypassPacket(buf, maxSize, nil, monotime.Now(), protocol.Version1)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (packet.Ack != nil) != tc.withAck {
			t.Fatalf("%s: ACK in the packet %v", tc.name, packet.Ack != nil)
		}
		if !tc.withAck && acks.ack == nil {
			t.Fatalf("%s: the ACK was taken and dropped", tc.name)
		}
		if dq.Peek() != nil {
			t.Fatalf("%s: the datagram was not sent", tc.name)
		}
	}
}

// Cuven: patch 15 (agile's 3b). The bypass paces at 1.0 × the delivery rate
// while the path shows queueing (srtt ≥ minRTT + max(minRTT/4, 20 ms)) and
// at 1.25 × otherwise.
func TestBypassPacingUnderQueueing(t *testing.T) {
	b := ccBypass{enabled: true, rate: 10_000_000}
	for _, c := range []struct {
		srtt, minRTT time.Duration
		gain         float64
	}{
		{50 * time.Millisecond, 50 * time.Millisecond, 1.25},
		{69 * time.Millisecond, 50 * time.Millisecond, 1.25}, // below minRTT + 20 ms
		{70 * time.Millisecond, 50 * time.Millisecond, 1.0},
		{240 * time.Millisecond, 200 * time.Millisecond, 1.25}, // below minRTT + minRTT/4
		{250 * time.Millisecond, 200 * time.Millisecond, 1.0},
	} {
		b.srtt, b.minRTT = c.srtt, c.minRTT
		if r := b.pacingRate(); r != c.gain*b.rate {
			t.Fatalf("srtt %v, minRTT %v: rate %v, want %v × the delivery rate", c.srtt, c.minRTT, r, c.gain)
		}
	}
}

// Queueing delay (srtt − minRTT) ≥ BypassBreakerQueueing in 3 consecutive
// intervals with bypass packets trips the breaker; an interval without
// bypass packets is clean (agile's 4).
func TestBypassBreakerQueueing(t *testing.T) {
	b := ccBypass{enabled: true}
	now := monotime.Now()
	b.active(now)
	interval := func(sent int, queueing time.Duration) {
		b.active(now)
		b.sampleDelivery(now, 50*time.Millisecond+queueing, 50*time.Millisecond, 0)
		for range sent {
			b.sent(0)
		}
		now = now.Add(BypassBreakerInterval)
	}
	interval(100, 300*time.Millisecond)
	interval(100, 300*time.Millisecond)
	interval(0, 300*time.Millisecond) // quiet: clean
	interval(100, 300*time.Millisecond)
	interval(100, 300*time.Millisecond)
	if !b.active(now) || b.trips.Load() != 0 {
		t.Fatal("tripped across a quiet interval")
	}
	interval(100, 300*time.Millisecond)
	if b.active(now) || b.trips.Load() != 1 {
		t.Fatalf("not tripped after three queueing intervals (trips %d)", b.trips.Load())
	}
}

// Cuven: patch 15 (agile's 2). Bypass datagrams wait in their own queue: a
// full non-bypass queue neither blocks nor hides them, and order inside each
// queue is kept.
func TestDatagramQueueBypassSeparate(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	for i := range maxDatagramSendQueueLen {
		if err := q.Add(&wire.DatagramFrame{Data: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		for i := range 3 {
			if err := q.Add(&wire.DatagramFrame{Data: []byte{100 + byte(i)}, Bypass: true}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("a full non-bypass queue blocked SendDatagramBypass")
	}
	for i := range 3 {
		f := q.PeekBypass()
		if f == nil || f.Data[0] != 100+byte(i) {
			t.Fatalf("bypass head %v, want %d", f, 100+i)
		}
		q.PopFrom(true)
	}
	if f, bypass := q.PeekAny(); f == nil || bypass || f.Data[0] != 0 {
		t.Fatalf("non-bypass head %v (bypass %v)", f, bypass)
	}
}
