package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// ecnCongested is an ECN tracker that reports CE on the first 1-RTT ACK only
// (a later CE would cancel the jump in the controller itself).
type ecnCongested struct {
	ecnHandler
	reported bool
}

func (e *ecnCongested) HandleNewlyAcked([]packetWithPacketNumber, int64, int64, int64) bool {
	first := !e.reported
	e.reported = true
	return first
}
func (*ecnCongested) SentPacket(monotime.Time, protocol.PacketNumber, protocol.ECN) {}
func (*ecnCongested) LostPacket(protocol.PacketNumber)                              {}

// carefulResumeJumps runs a handshake with careful resume set (4 MiB saved,
// 50 ms), lets congest act before the handshake is confirmed, confirms it,
// then sends and acknowledges one 1-RTT packet at the saved RTT, and reports
// whether the NewReno controller jumped: behaviour, not the handler's flags.
func carefulResumeJumps(t *testing.T, congest func(h *sentPacketHandler, now monotime.Time) monotime.Time) bool {
	t.Helper()
	var stats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, false, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, false).(*sentPacketHandler)
	const saved = 4 << 20
	h.SetCarefulResume(saved, 50*time.Millisecond)
	now := monotime.Now()
	h.DropPackets(protocol.EncryptionInitial, now)
	var hs []protocol.PacketNumber
	for range 5 {
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceHandshake)
		hs = append(hs, pn)
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
			protocol.EncryptionHandshake, protocol.ECNNon, 1200, false, false)
	}
	if congest != nil {
		now = congest(h, now)
	} else {
		ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: hs[0], Largest: hs[4]}}}
		if _, err := h.ReceivedAck(ack, protocol.EncryptionHandshake, now.Add(50*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		now = now.Add(50 * time.Millisecond)
	}
	now = now.Add(10 * time.Millisecond)
	h.DropPackets(protocol.EncryptionHandshake, now) // confirmed: careful resume arms, or not
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}
	if _, err := h.ReceivedAck(ack, protocol.Encryption1RTT, now.Add(50*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	return h.congestion.GetCongestionWindow() >= 1<<20
}

// Cuven: patch 12. Careful resume jumps when the handshake was clean, and
// never after congestion before confirmation: a lost Handshake packet, a PTO,
// or an ECN CE mark on a 1-RTT ACK.
func TestCarefulResumeNotArmedAfterHandshakeCongestion(t *testing.T) {
	if !carefulResumeJumps(t, nil) {
		t.Fatal("no jump after a clean handshake")
	}
	ackHandshake := func(h *sentPacketHandler, smallest, largest protocol.PacketNumber, at monotime.Time) {
		ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: smallest, Largest: largest}}}
		if _, err := h.ReceivedAck(ack, protocol.EncryptionHandshake, at); err != nil {
			t.Fatal(err)
		}
	}
	for name, congest := range map[string]func(*sentPacketHandler, monotime.Time) monotime.Time{
		"handshake loss": func(h *sentPacketHandler, now monotime.Time) monotime.Time {
			first, _ := h.hist.FirstOutstanding(protocol.PacketNumberSpaceHandshake)
			// The first is three below the largest acknowledged: lost.
			ackHandshake(h, first+1, first+4, now.Add(50*time.Millisecond))
			return now.Add(50 * time.Millisecond)
		},
		"PTO": func(h *sentPacketHandler, now monotime.Time) monotime.Time {
			// The first four arrive at 50 ms (the RTT); the PTO fires for the
			// last, which then arrives just after it: no loss, and the RTT
			// stays within a factor of two of the saved one.
			first, _ := h.hist.FirstOutstanding(protocol.PacketNumberSpaceHandshake)
			ackHandshake(h, first, first+3, now.Add(50*time.Millisecond))
			at := h.GetLossDetectionTimeout()
			if err := h.OnLossDetectionTimeout(at); err != nil {
				t.Fatal(err)
			}
			if h.ptoCount == 0 {
				t.Fatal("no PTO")
			}
			ackHandshake(h, first, first+4, at.Add(time.Millisecond))
			return at.Add(time.Millisecond)
		},
		"ECN CE": func(h *sentPacketHandler, now monotime.Time) monotime.Time {
			first, _ := h.hist.FirstOutstanding(protocol.PacketNumberSpaceHandshake)
			ackHandshake(h, first, first+4, now.Add(50*time.Millisecond))
			h.ecnTracker = &ecnCongested{}
			pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
			h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
				protocol.Encryption1RTT, protocol.ECT0, 1200, false, false)
			ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}, ECNCE: 1}
			if _, err := h.ReceivedAck(ack, protocol.Encryption1RTT, now.Add(50*time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			return now.Add(50 * time.Millisecond)
		},
	} {
		if carefulResumeJumps(t, congest) {
			t.Fatalf("%s before confirmation: careful resume jumped", name)
		}
	}
}
