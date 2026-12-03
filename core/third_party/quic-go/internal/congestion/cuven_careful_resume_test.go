package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// Cuven: patch 12's safe retreat falls to PipeSize/2 (draft §3.3): PipeSize
// is the flight at the jump plus the bytes actually acknowledged of packets
// sent after it, not a per-packet estimate, and acknowledgements of packets
// sent before the jump do not count twice.
func TestCarefulResumeSafeRetreat(t *testing.T) {
	const rtt = 50 * time.Millisecond
	const mtu = 1252
	rs := utils.NewRTTStats()
	rs.UpdateRTT(rtt, 0)
	c := newRenoSender(rs, mtu, 32*mtu, nil)
	c.SetCarefulResume(4<<20, rtt)
	now := monotime.Now()
	pn := protocol.PacketNumber(0)
	send := func(bytes protocol.ByteCount) protocol.PacketNumber {
		pn++
		c.OnPacketSent(now, pn, bytes, true)
		return pn
	}
	ack := func(n protocol.PacketNumber, bytes, inFlight protocol.ByteCount) {
		c.CarefulResumeAcked(n, bytes)
		c.OnPacketAcked(n, inFlight)
	}
	first := send(mtu)
	before := send(mtu)     // in flight at the jump
	ack(first, mtu, 10*mtu) // the first sample: the path matches, jump with 10 packets in flight
	ack(before, mtu, 9*mtu) // sent before the jump: already in PipeSize
	if w := c.GetCongestionWindow(); w != 2<<20 {
		t.Fatalf("jumped window %d", w)
	}
	// 50 small packets of the unvalidated flight arrive, then one is lost.
	var sent []protocol.PacketNumber
	for range 100 {
		sent = append(sent, send(300))
	}
	for _, n := range sent[:50] {
		ack(n, 300, 0)
	}
	c.OnCongestionEvent(sent[60])
	if w, want := c.GetCongestionWindow(), protocol.ByteCount((10*mtu+50*300)/2); w != want {
		t.Fatalf("window after the retreat %d, want %d (PipeSize %d / 2)", w, want, 10*mtu+50*300)
	}
}

// A safe retreat right after the jump, with nothing delivered since, falls to
// half the flight at the jump, not to the jumped window.
func TestCarefulResumeRetreatWithoutDelivery(t *testing.T) {
	const rtt = 50 * time.Millisecond
	rs := utils.NewRTTStats()
	rs.UpdateRTT(rtt, 0)
	c := newRenoSender(rs, 1252, 32*1252, nil)
	c.SetCarefulResume(4<<20, rtt)
	now := monotime.Now()
	c.OnPacketSent(now, 1, 1252, true)
	c.CarefulResumeAcked(1, 1252)
	c.OnPacketAcked(1, 20*1252)
	c.OnPacketSent(now, 2, 1252, true)
	c.OnCongestionEvent(2)
	if w, want := c.GetCongestionWindow(), protocol.ByteCount(10*1252); w != want {
		t.Fatalf("window %d, want half the flight at the jump %d", w, want)
	}
}
