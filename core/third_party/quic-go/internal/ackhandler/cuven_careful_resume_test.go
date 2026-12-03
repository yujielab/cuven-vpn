package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 12. A loss declared before the handshake is confirmed (here a
// Handshake packet, by packet threshold) means the path is not the one
// measured: careful resume is never armed.
func TestCarefulResumeNotArmedAfterHandshakeLoss(t *testing.T) {
	for _, lose := range []bool{false, true} {
		var stats utils.ConnectionStats
		h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, false, false,
			func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, false).(*sentPacketHandler)
		h.SetCarefulResume(4<<20, 50*time.Millisecond)
		now := monotime.Now()
		for pn := protocol.PacketNumber(0); pn < 5; pn++ {
			h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
				protocol.EncryptionHandshake, protocol.ECNNon, 1200, false, false)
		}
		smallest := protocol.PacketNumber(0)
		if lose {
			smallest = 1 // packet 0 is three below the largest acknowledged: lost
		}
		ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: smallest, Largest: 4}}}
		if _, err := h.ReceivedAck(ack, protocol.EncryptionHandshake, now.Add(50*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if h.resumeCongested != lose {
			t.Fatalf("lose %v: congestion noted %v", lose, h.resumeCongested)
		}
		h.DropPackets(protocol.EncryptionHandshake, now.Add(60*time.Millisecond)) // handshake confirmed: arm
		if armed := h.resumeRTT == 0 && !h.resumeCongested; armed == lose {
			t.Fatalf("lose %v: careful resume armed %v", lose, armed)
		}
	}
}
