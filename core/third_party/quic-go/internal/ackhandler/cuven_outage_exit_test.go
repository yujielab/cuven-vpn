package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// outageHandler is a client handler with a full window of 1-RTT packets in flight, as at the start of a blackout.
func outageHandler(t *testing.T) (*sentPacketHandler, monotime.Time) {
	t.Helper()
	var stats utils.ConnectionStats
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(80*time.Millisecond, 0)
	h := NewSentPacketHandler(0, 1252, rtt, &stats, false, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, false).(*sentPacketHandler)
	h.handshakeConfirmed = true
	now := monotime.Now()
	for m := h.SendMode(now); m == SendAny || m == SendPacingLimited; m = h.SendMode(now) { // until the window is full
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	return h, now
}

// firePTO expires the loss detection timer n times, sending the probes each expiry asks for.
func firePTO(t *testing.T, h *sentPacketHandler, now monotime.Time, n int) monotime.Time {
	t.Helper()
	for range n {
		now = h.GetLossDetectionTimeout()
		if err := h.OnLossDetectionTimeout(now); err != nil {
			t.Fatal(err)
		}
		for h.SendMode(now) == SendPTOAppData {
			pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
			h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		}
	}
	return now
}

// Without the switch a packet from the peer during PTO backoff changes nothing: the window is full, so the sender
// stays silent until the backed-off timer (upstream's behaviour, and the fork's default).
func TestOutageExitOffIsUpstream(t *testing.T) {
	outageKick, outagePTOCap = false, 0
	h, now := outageHandler(t)
	now = firePTO(t, h, now, 4)
	if m := h.SendMode(now); m != SendAck {
		t.Fatalf("mode %v with a full window after the probes", m)
	}
	h.ReceivedPacket(protocol.Encryption1RTT, now.Add(time.Second))
	if m := h.SendMode(now.Add(time.Second)); m != SendAck {
		t.Fatalf("mode %v after a packet arrived, want SendAck (no kick)", m)
	}
	if wait := h.GetLossDetectionTimeout().Sub(now); wait < 2*time.Second {
		t.Fatalf("next PTO in %v after 4 expiries, want exponential backoff", wait)
	}
}

// With the kick, the first 1-RTT packet that arrives during backoff sends one probe at once, once per PTO level.
func TestOutageExitKick(t *testing.T) {
	outageKick, outagePTOCap = true, 0
	defer func() { outageKick = false }()
	h, now := outageHandler(t)
	now = firePTO(t, h, now, 4)
	back := now.Add(time.Second)
	h.ReceivedPacket(protocol.EncryptionHandshake, back) // not a 1-RTT packet: no kick
	if m := h.SendMode(back); m != SendAck {
		t.Fatalf("mode %v after a Handshake packet", m)
	}
	h.ReceivedPacket(protocol.Encryption1RTT, back)
	if m := h.SendMode(back); m != SendPTOAppData {
		t.Fatalf("mode %v after a 1-RTT packet arrived during backoff, want a probe", m)
	}
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(back, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	h.ReceivedPacket(protocol.Encryption1RTT, back.Add(time.Millisecond))
	if m := h.SendMode(back.Add(time.Millisecond)); m != SendAck {
		t.Fatalf("mode %v: a second packet at the same PTO level kicked again", m)
	}
}

// With a cap the 1-RTT PTO stops doubling at max(cap, the unscaled PTO).
func TestOutageExitCap(t *testing.T) {
	outageKick, outagePTOCap = true, time.Second
	defer func() { outageKick, outagePTOCap = false, 0 }()
	h, now := outageHandler(t)
	now = firePTO(t, h, now, 8)
	if wait := h.GetLossDetectionTimeout().Sub(now); wait > time.Second+time.Millisecond || wait < 900*time.Millisecond {
		t.Fatalf("next PTO in %v after 8 expiries with a 1 s cap", wait)
	}
	// A path slower than the cap keeps its own unscaled PTO as the floor.
	outagePTOCap = 100 * time.Millisecond
	base := h.rttStats.PTO(true)
	if got := h.getScaledPTO(true); got != base {
		t.Fatalf("capped PTO %v on a path whose unscaled PTO is %v", got, base)
	}
}
