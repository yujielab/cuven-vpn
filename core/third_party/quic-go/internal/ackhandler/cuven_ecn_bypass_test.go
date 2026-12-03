package ackhandler

import (
	"testing"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// Cuven: patch 15 sends bypass packets Not-ECT on a path that does ECN. When
// they are acknowledged, ECN validation must not count them as ECT(0), or it
// fails and turns ECN off for the whole connection.
func TestECNValidationWithNotECTBypassPackets(t *testing.T) {
	e := newECNTracker(utils.DefaultLogger, nil)
	e.Mode() // starts testing
	now := monotime.Now()
	var packets []packetWithPacketNumber
	ect := int64(0)
	for pn := protocol.PacketNumber(0); pn < 6; pn++ {
		mark := e.Mode()
		if pn%2 == 1 {
			mark = protocol.ECNNon // a bypass packet
		} else {
			ect++
		}
		e.SentPacket(now, pn, mark)
		packets = append(packets, packetWithPacketNumber{PacketNumber: pn, packet: &packet{}})
	}
	e.HandleNewlyAcked(packets, ect, 0, 0)
	if e.state == ecnStateFailed || e.Mode() != protocol.ECT0 {
		t.Fatalf("ECN validation failed (state %v) after acknowledged Not-ECT bypass packets", e.state)
	}
	// A lost bypass packet is not a lost testing packet.
	e.SentPacket(now, 6, protocol.ECNNon)
	before := e.numLostTesting
	e.LostPacket(6)
	if e.numLostTesting != before {
		t.Fatal("a lost bypass packet counted as a lost testing packet")
	}
}
