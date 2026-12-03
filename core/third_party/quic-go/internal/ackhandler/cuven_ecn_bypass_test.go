package ackhandler

import (
	qcc "github.com/quic-go/quic-go/congestion"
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
		mark, bypass := e.Mode(), pn%2 == 1
		if bypass {
			mark = protocol.ECNNon
		} else {
			ect++
		}
		e.SentPacket(now, pn, mark)
		packets = append(packets, packetWithPacketNumber{PacketNumber: pn, packet: &packet{isBypass: bypass}})
	}
	e.HandleNewlyAcked(packets, ect, 0, 0)
	if e.state == ecnStateFailed || e.Mode() != protocol.ECT0 {
		t.Fatalf("ECN validation failed (state %v) after acknowledged Not-ECT bypass packets", e.state)
	}
}

// Cuven: patch 15 keeps the Not-ECT mark on the sent packet (freed with it),
// never in the ECN tracker: on the default path, without the bypass, the
// tracker allocates nothing per Not-ECT packet, whatever its state (here
// Unknown, after testing, on a path that bleaches ECN).
func TestECNTrackerNotECTAllocatesNothing(t *testing.T) {
	e := newECNTracker(utils.DefaultLogger, nil)
	now := monotime.Now()
	pn := protocol.PacketNumber(0)
	for e.Mode() == protocol.ECT0 { // the testing packets
		e.SentPacket(now, pn, protocol.ECT0)
		pn++
	}
	if e.state != ecnStateUnknown {
		t.Fatalf("state %v after testing", e.state)
	}
	if a := testing.AllocsPerRun(1000, func() {
		e.SentPacket(now, pn, protocol.ECNNon)
		pn++
	}); a != 0 {
		t.Fatalf("%v allocations per Not-ECT packet", a)
	}
}

// recordingECN records the packets reported lost to the ECN tracker.
type recordingECN struct {
	ecnHandler
	lost []protocol.PacketNumber
}

func (r *recordingECN) LostPacket(pn protocol.PacketNumber) { r.lost = append(r.lost, pn) }
func (r *recordingECN) HandleNewlyAcked([]packetWithPacketNumber, int64, int64, int64) bool {
	return false
}

// A lost bypass packet is not a lost testing packet: the sent packet handler
// never reports it to the ECN tracker.
func TestLostBypassPacketIsNoTestingPacket(t *testing.T) {
	var stats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, false, true,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, false).(*sentPacketHandler)
	rec := &recordingECN{ecnHandler: h.ecnTracker}
	h.ecnTracker = rec
	now := monotime.Now()
	for pn := protocol.PacketNumber(0); pn < 20; pn++ {
		f, ecn := Frame{Frame: &wire.PingFrame{}}, protocol.ECT0
		if pn%2 == 1 {
			f, ecn = Frame{Frame: &wire.DatagramFrame{}, Handler: testBypassHandler{}}, protocol.ECNNon
		}
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{f}, protocol.Encryption1RTT, ecn, 1200, false, false)
	}
	// Packets 0–9 are lost by packet threshold.
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 10, Largest: 19}}}
	if _, err := h.ReceivedAck(ack, protocol.Encryption1RTT, now.Add(10*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if len(rec.lost) != 5 {
		t.Fatalf("lost packets reported to the ECN tracker %v, want the 5 ECT(0) ones", rec.lost)
	}
	for _, pn := range rec.lost {
		if pn%2 == 1 {
			t.Fatalf("bypass packet %d reported lost to the ECN tracker", pn)
		}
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

// Cuven: patch 15. After a PTO, until an ACK arrives, feedback has stopped
// (total loss, a dead return path, a peer withholding ACKs): no bypass.
func TestNoBypassAfterPTO(t *testing.T) {
	var stats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, false, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, false).(*sentPacketHandler)
	h.DropPackets(protocol.EncryptionInitial, monotime.Now())
	h.DropPackets(protocol.EncryptionHandshake, monotime.Now())
	now := monotime.Now()
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.DatagramFrame{}, Handler: testBypassHandler{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	if !h.CanSendBypass(now) {
		t.Fatal("no bypass before a PTO")
	}
	if err := h.OnLossDetectionTimeout(h.GetLossDetectionTimeout()); err != nil {
		t.Fatal(err)
	}
	if h.ptoCount == 0 || h.CanSendBypass(now) {
		t.Fatalf("bypass after a PTO (pto count %d)", h.ptoCount)
	}
	ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}
	if _, err := h.ReceivedAck(ack, protocol.Encryption1RTT, h.GetLossDetectionTimeout()); err != nil {
		t.Fatal(err)
	}
	if !h.CanSendBypass(now) {
		t.Fatal("no bypass after an ACK")
	}
}

// Under BBR, bypass bytes stay in the window check: BBR's samples include
// them, so excluding them would send the bypass on top of a window sized for
// the whole path.
func TestBypassInFlightCountsUnderBBR(t *testing.T) {
	var stats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, false, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, true).(*sentPacketHandler)
	now := monotime.Now()
	cwnd := h.congestion.GetCongestionWindow()
	for pn := protocol.PacketNumber(0); protocol.ByteCount(pn)*1200 < 2*cwnd; pn++ {
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.DatagramFrame{}, Handler: testBypassHandler{}}},
			protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	if m := h.SendMode(now); m != SendAck {
		t.Fatalf("BBR with twice its window of bypass bytes in flight: mode %v", m)
	}
}

// Bypass packets move the PTO deadline, so the PTO alone never says that
// feedback stopped under a bypass flood: the oldest outstanding packet a PTO
// old with nothing acknowledged since does.
func TestNoBypassWhenFeedbackStops(t *testing.T) {
	var stats utils.ConnectionStats
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(40*time.Millisecond, 0)
	h := NewSentPacketHandler(0, 1252, rtt, &stats, false, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, false).(*sentPacketHandler)
	start := monotime.Now()
	pto := rtt.PTO(true)
	for now := start; now.Sub(start) < 2*pto; now = now.Add(5 * time.Millisecond) {
		if !h.CanSendBypass(now) {
			if now.Sub(start) < pto {
				t.Fatalf("bypass stopped after %v, before a PTO (%v)", now.Sub(start), pto)
			}
			return
		}
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.DatagramFrame{}, Handler: testBypassHandler{}}},
			protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	t.Fatalf("bypass still sending two PTOs (%v) without feedback", 2*pto)
}

// Cuven: patches 15 and 19. Whether bypass bytes stay out of the window
// follows the controller in effect, not the connection's configuration:
// BBRv1 installed on a NewReno connection counts them, NewReno installed on a
// BBR connection (「断路器」) leaves them out.
func TestBypassInFlightFollowsInstalledController(t *testing.T) {
	for _, c := range []struct {
		useBBR    bool
		installed qcc.Controller
		excluded  bool
	}{
		{false, qcc.BBRv1(), false},
		{true, qcc.NewReno(), true},
	} {
		var stats utils.ConnectionStats
		h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, false, false,
			func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, c.useBBR).(*sentPacketHandler)
		now := monotime.Now()
		h.DropPackets(protocol.EncryptionInitial, now)
		h.DropPackets(protocol.EncryptionHandshake, now)
		h.SetCongestionControl(c.installed, now)
		cwnd := h.congestion.GetCongestionWindow()
		for pn := protocol.PacketNumber(1); protocol.ByteCount(pn)*1200 < 3*cwnd; pn++ {
			h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.DatagramFrame{}, Handler: testBypassHandler{}}},
				protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		}
		if excluded := h.SendMode(now) != SendAck; excluded != c.excluded {
			t.Fatalf("config BBR %v, installed %T: bypass excluded %v", c.useBBR, c.installed, excluded)
		}
	}
}
