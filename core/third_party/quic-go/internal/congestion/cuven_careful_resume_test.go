package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// Cuven: patch 12's safe retreat falls to half of the bytes actually
// delivered after the jump (the draft's PipeSize/2), not to a per-packet
// estimate and never to the jumped window itself.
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
	ack := func(n protocol.PacketNumber, bytes protocol.ByteCount) {
		c.CarefulResumeAcked(n, bytes)
		c.OnPacketAcked(n, 0)
	}
	first := send(mtu)
	ack(first, mtu) // the first sample: the path matches, jump
	if w := c.GetCongestionWindow(); w != 2<<20 {
		t.Fatalf("jumped window %d", w)
	}
	// 50 small packets of the unvalidated flight arrive, then one is lost.
	var sent []protocol.PacketNumber
	for range 100 {
		sent = append(sent, send(300))
	}
	for _, n := range sent[:50] {
		ack(n, 300)
	}
	c.OnCongestionEvent(sent[60])
	if w, want := c.GetCongestionWindow(), protocol.ByteCount(50*300/2); w != want {
		t.Fatalf("window after the retreat %d, want %d (half the %d bytes delivered)", w, want, 50*300)
	}
}

// A safe retreat right after the jump, with nothing delivered, falls to the
// minimum window, not to the jumped one.
func TestCarefulResumeRetreatWithoutDelivery(t *testing.T) {
	const rtt = 50 * time.Millisecond
	rs := utils.NewRTTStats()
	rs.UpdateRTT(rtt, 0)
	c := newRenoSender(rs, 1252, 32*1252, nil)
	c.SetCarefulResume(4<<20, rtt)
	now := monotime.Now()
	c.OnPacketSent(now, 1, 1252, true)
	c.CarefulResumeAcked(1, 1252)
	c.OnPacketAcked(1, 0)
	c.OnPacketSent(now, 2, 1252, true)
	c.OnCongestionEvent(2)
	if w := c.GetCongestionWindow(); w != c.minCongestionWindow() {
		t.Fatalf("window %d, want the minimum %d", w, c.minCongestionWindow())
	}
}
