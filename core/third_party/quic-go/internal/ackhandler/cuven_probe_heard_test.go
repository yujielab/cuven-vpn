package ackhandler

import (
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 58. With the reactive probe a silent path sees exactly upstream's probes: the same packets at the
// same times, for a short and a long outage.
func TestProbeOnHeardSilentPathIsUpstream(t *testing.T) {
	for _, outage := range []time.Duration{10 * time.Second, 120 * time.Second} {
		_, run, _ := probeOutage(t, nil)
		upstream := run(outage)
		_, run, _ = probeOutage(t, armHeard)
		if got := run(outage); !slices.Equal(got, upstream) {
			t.Fatalf("%v outage: probes at %v, upstream at %v", outage, got, upstream)
		}
		if len(upstream) < 6 {
			t.Fatalf("%v outage: only %d upstream probes; the comparison shows nothing", outage, len(upstream))
		}
	}
}

// Cuven: patch 58. A 1-RTT packet heard while PTOs run sends one probe at once, one per PTO; without the switch
// (upstream) it sends none.
func TestProbeOnHeard(t *testing.T) {
	h, run, start := probeOutage(t, nil)
	run(8 * time.Second)
	now := start.Add(8 * time.Second)
	h.ReceivedPacket(protocol.Encryption1RTT, now)
	if h.SendMode(now) == SendPTOAppData || h.ProbeNow() {
		t.Fatal("upstream (no switch) probed on a packet heard or on ProbeNow")
	}

	h, run, start = probeOutage(t, armHeard)
	run(8 * time.Second)
	now = start.Add(8 * time.Second)
	if next := h.GetLossDetectionTimeout().Sub(now); next < time.Second {
		t.Fatalf("the next probe is due in %v: the test wants a backed-off connection", next)
	}
	h.ReceivedPacket(protocol.EncryptionHandshake, now)
	if h.SendMode(now) == SendPTOAppData {
		t.Fatal("a packet that is not 1-RTT sent a probe")
	}
	h.ReceivedPacket(protocol.Encryption1RTT, now)
	if mode := h.SendMode(now); mode != SendPTOAppData {
		t.Fatalf("send mode %v after a 1-RTT packet from the peer, want a probe", mode)
	}
	h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
	h.ReceivedPacket(protocol.Encryption1RTT, now.Add(time.Millisecond))
	if h.SendMode(now.Add(time.Millisecond)) == SendPTOAppData || h.ProbeNow() {
		t.Fatal("a second probe before the next PTO")
	}
	if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT,
		now.Add(80*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if h.ptoCount != 0 {
		t.Fatalf("PTO count %d after the probe's acknowledgement", h.ptoCount)
	}
}

// Cuven: patch 58. ProbeNow (the application's path event) queues one probe while PTOs run, none on a connection
// that is not in backoff, and one per PTO.
func TestProbeNow(t *testing.T) {
	h, run, start := probeOutage(t, armHeard)
	if h.ProbeNow() {
		t.Fatal("ProbeNow probed before any PTO: a path event on a healthy connection must send nothing")
	}
	run(8 * time.Second)
	now := start.Add(8 * time.Second)
	if !h.ProbeNow() || h.SendMode(now) != SendPTOAppData {
		t.Fatalf("ProbeNow during backoff: send mode %v, want a probe", h.SendMode(now))
	}
	h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
	if h.ProbeNow() {
		t.Fatal("a second ProbeNow before the next PTO probed again")
	}
	// The next PTO clears the mark: a later path event may probe once more.
	at := h.GetLossDetectionTimeout()
	if err := h.OnLossDetectionTimeout(at); err != nil {
		t.Fatal(err)
	}
	for h.SendMode(at) == SendPTOAppData {
		h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.SentPacket(at, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
			protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
	}
	if !h.ProbeNow() {
		t.Fatal("ProbeNow after the next PTO did not probe")
	}
}

// armHeard turns the reactive probe on for a test handler.
func armHeard(h *sentPacketHandler) {
	var on atomic.Bool
	on.Store(true)
	h.SetProbeOnHeard(&on)
}

// Cuven: patch 58. The switch is the connection's and may be armed later (a relay arms it once a session is
// authorized): until then a packet heard and ProbeNow send nothing.
func TestProbeOnHeardArmedLater(t *testing.T) {
	var on atomic.Bool
	h, run, start := probeOutage(t, func(h *sentPacketHandler) { h.SetProbeOnHeard(&on) })
	run(8 * time.Second)
	now := start.Add(8 * time.Second)
	h.ReceivedPacket(protocol.Encryption1RTT, now)
	if h.SendMode(now) == SendPTOAppData || h.ProbeNow() {
		t.Fatal("a probe before the connection armed the switch")
	}
	on.Store(true)
	h.ReceivedPacket(protocol.Encryption1RTT, now)
	if h.SendMode(now) != SendPTOAppData {
		t.Fatal("no probe after the connection armed the switch")
	}
}

// Cuven: patch 58. A reactive probe on a path that is still dead (ProbeNow from a path event that was wrong) adds
// its one packet and moves nothing else: the timer-driven probes that follow leave at upstream's times, in
// upstream's number.
func TestProbeNowLeavesTheTimerAlone(t *testing.T) {
	const outage = 60 * time.Second
	_, run, _ := probeOutage(t, nil)
	upstream := run(outage)

	h, run, start := probeOutage(t, armHeard)
	got := run(4 * time.Second)
	event := start.Add(4*time.Second + 300*time.Millisecond) // between two PTOs
	due := h.GetLossDetectionTimeout()
	if !h.ProbeNow() || h.SendMode(event) != SendPTOAppData {
		t.Fatal("ProbeNow queued no probe")
	}
	h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(event, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
	if h.SendMode(event) == SendPTOAppData {
		t.Fatal("the event sent more than one probe")
	}
	if after := h.GetLossDetectionTimeout(); after != due {
		t.Fatalf("the reactive probe moved the next PTO by %v", after.Sub(due))
	}
	got = append(got, run(outage)...)
	if !slices.Equal(got, upstream) {
		t.Fatalf("timer-driven probes after a reactive probe at %v, upstream at %v", got, upstream)
	}
}

// Cuven: patch 58. An event that falls together with an expiring PTO adds nothing: the expiry sends upstream's
// two packets, not three.
func TestProbeNowWithAnExpiringPTO(t *testing.T) {
	for _, name := range []string{"ProbeNow", "heard"} {
		h, run, _ := probeOutage(t, armHeard)
		run(4 * time.Second)
		at := h.GetLossDetectionTimeout()
		if name == "ProbeNow" { // the run loop applies the event, then the expired timer, in one pass
			if !h.ProbeNow() {
				t.Fatal("ProbeNow queued no probe")
			}
		} else {
			h.ReceivedPacket(protocol.Encryption1RTT, at)
		}
		if err := h.OnLossDetectionTimeout(at); err != nil {
			t.Fatal(err)
		}
		sent := 0
		for h.SendMode(at) == SendPTOAppData {
			h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
			pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
			h.SentPacket(at, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
				protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
			sent++
		}
		if sent != 2 {
			t.Fatalf("%s with an expiring PTO: %d probe packets, upstream sends 2", name, sent)
		}
	}
}
