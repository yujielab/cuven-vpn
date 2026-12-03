package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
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

type testBypassHandler struct{}

func (testBypassHandler) OnAcked(wire.Frame) {}
func (testBypassHandler) OnLost(wire.Frame)  {}
func (testBypassHandler) CuvenBypass()       {}

// Cuven: patch 15 (agile's 3a). Bypass packets count in bytes in flight but
// not against the congestion window that admits other packets: however many
// are in flight, stream and control frames may still be sent; ordinary
// packets still fill the window, and acknowledged bypass bytes leave the
// bypass share.
func TestBypassInFlightDoesNotShutOutOtherPackets(t *testing.T) {
	var stats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, false, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, false).(*sentPacketHandler)
	now := monotime.Now()
	pn := protocol.PacketNumber(0)
	send := func(bypass bool) {
		f := Frame{Frame: &wire.PingFrame{}}
		if bypass {
			f = Frame{Frame: &wire.DatagramFrame{}, Handler: testBypassHandler{}}
		}
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{f}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		pn++
	}
	cwnd := h.congestion.GetCongestionWindow()
	for protocol.ByteCount(pn)*1200 < 3*cwnd {
		send(true)
	}
	if m := h.SendMode(now); h.bypassInFlight != h.bytesInFlight || m == SendAck || m == SendNone {
		t.Fatalf("bypass in flight %d of %d (cwnd %d): mode %v", h.bypassInFlight, h.bytesInFlight, cwnd, h.SendMode(now))
	}
	bypassPackets := pn
	for protocol.ByteCount(pn-bypassPackets)*1200 < cwnd {
		send(false)
	}
	if m := h.SendMode(now); m != SendAck {
		t.Fatalf("ordinary packets filled the window, mode %v", m)
	}
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: bypassPackets - 1}}}
	if _, err := h.ReceivedAck(ack, protocol.Encryption1RTT, now.Add(50*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if h.bypassInFlight != 0 {
		t.Fatalf("bypass in flight %d after every bypass packet was acknowledged", h.bypassInFlight)
	}
}
