package losstol

import (
	"testing"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go/congestion"
)

// R3 final audit P2: the per-connection ring is bounded (maxRing entries of 48 bytes) however many packets are in
// flight, and packets sent past the bound still count, exactly, in delivered and in the loss model.
func TestRingBoundedLossAccountingExact(t *testing.T) {
	if size := unsafe.Sizeof(pkt{}); size > 48 {
		t.Fatalf("pkt is %d bytes, want ≤ 48", size)
	}
	c := New(Config{})
	rtt := &simRTT{latest: 80 * time.Millisecond, min: 80 * time.Millisecond, smoothed: 80 * time.Millisecond}
	now := time.Unix(1000, 0)
	c.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: 1200})
	const n = 40_000 // far past maxRing
	for pn := range int64(n) {
		c.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: 1200, PriorInFlight: int(pn) * 1200,
			AckEliciting: true})
	}
	if len(c.ring) > maxRing || maxRing > 1<<14 {
		t.Fatalf("ring %d entries (maxRing %d) with %d packets in flight", len(c.ring), maxRing, n)
	}
	if c.untracked == 0 {
		t.Fatal("no packet left untracked past the bound")
	}
	c.nextRoundDelivered = 1 << 62 // keep the whole event in one round, to read its totals
	ev := congestion.AckEvent{Time: now.Add(80 * time.Millisecond), PriorInFlight: n * 1200}
	var acked, lost int
	for pn := range int64(n) {
		if pn%10 == 3 {
			ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: pn, Bytes: 1200})
			lost += 1200
		} else {
			ev.Acked = append(ev.Acked, congestion.AckedPacket{PacketNumber: pn, Bytes: 1200})
			acked += 1200
		}
	}
	c.OnAckEvent(ev)
	if c.delivered != int64(acked) || c.roundAcked != acked || c.roundLost != lost {
		t.Fatalf("delivered %d, round acked %d lost %d; want %d, %d, %d", c.delivered, c.roundAcked, c.roundLost,
			acked, acked, lost)
	}
	for _, p := range c.ring {
		if p.pn >= 0 {
			t.Fatalf("packet %d still tracked after every packet was resolved", p.pn)
		}
	}
}
