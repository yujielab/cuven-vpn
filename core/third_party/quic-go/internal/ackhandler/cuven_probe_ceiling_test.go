package ackhandler

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// probeOutage runs a confirmed connection with an 80 ms RTT into an outage: one 1-RTT packet is never acknowledged
// and every PTO's probes are sent and lost. It returns the handler at the outage's start, a function that runs the
// outage until a time and returns when each probe packet left (relative to the start), and the start.
func probeOutage(t *testing.T, arm func(h *sentPacketHandler)) (*sentPacketHandler, func(until time.Duration) []time.Duration, monotime.Time) {
	t.Helper()
	var stats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, true, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, false).(*sentPacketHandler)
	if arm != nil {
		arm(h)
	}
	now := monotime.Now()
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	send := func(at monotime.Time) protocol.PacketNumber {
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.SentPacket(at, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
			protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
		return pn
	}
	for range 8 { // a settled RTT estimate
		pn := send(now)
		now = now.Add(80 * time.Millisecond)
		if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT, now); err != nil {
			t.Fatal(err)
		}
	}
	start := now
	send(start)
	return h, func(until time.Duration) []time.Duration {
		var sent []time.Duration
		for {
			at := h.GetLossDetectionTimeout()
			if at.IsZero() || at.Sub(start) > until {
				return sent
			}
			if err := h.OnLossDetectionTimeout(at); err != nil {
				t.Fatal(err)
			}
			for h.SendMode(at) == SendPTOAppData {
				h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
				send(at)
				sent = append(sent, at.Sub(start))
			}
		}
	}, start
}

// Cuven: patch 37. Without a ceiling the probes of an outage back off exponentially; with one they keep coming at
// the ceiling for the window, one packet each, and back off again after it or without demand.
func TestProbeCeiling(t *testing.T) {
	const ceiling, window = 200 * time.Millisecond, 10 * time.Second
	_, run, _ := probeOutage(t, nil)
	upstream := run(30 * time.Second)
	if n := len(upstream); n < 8 || n > 20 {
		t.Fatalf("upstream: %d probe packets in 30 s: %v", n, upstream)
	}
	if last := upstream[len(upstream)-1] - upstream[len(upstream)-3]; last < 5*time.Second {
		t.Fatalf("upstream's last interval is %v: no exponential backoff? %v", last, upstream)
	}

	var demand atomic.Bool
	demand.Store(true)
	_, run, _ = probeOutage(t, func(h *sentPacketHandler) { h.SetProbeCeiling(ceiling, window, &demand) })
	capped := run(30 * time.Second)
	var inWindow, after []time.Duration
	for _, at := range capped {
		if at < window {
			inWindow = append(inWindow, at)
		} else {
			after = append(after, at)
		}
	}
	// Two packets for the PTOs below the ceiling, then one every 200 ms: about 50 in 10 s.
	if n := len(inWindow); n < 45 || n > 60 {
		t.Fatalf("%d probe packets in the window, want about 50: %v", n, inWindow)
	}
	for i := 4; i < len(inWindow); i++ {
		if gap := inWindow[i] - inWindow[i-1]; gap != ceiling {
			t.Fatalf("probe %d follows the last by %v, want the ceiling: %v", i, gap, inWindow)
		}
	}
	// After the window the interval doubles from the ceiling: 0.4, 0.8, 1.6, 3.2, 6.4 s in the 20 s left.
	if n := len(after); n < 4 || n > 12 {
		t.Fatalf("%d probe packets in the 20 s after the window: %v", n, after)
	}
	if gap := after[len(after)-1] - after[len(after)-3]; gap < 3*time.Second {
		t.Fatalf("no backoff after the window: %v", after)
	}

	// Without demand the ceiling does not hold.
	demand.Store(false)
	_, run, _ = probeOutage(t, func(h *sentPacketHandler) { h.SetProbeCeiling(ceiling, window, &demand) })
	if idle := run(30 * time.Second); len(idle) != len(upstream) {
		t.Fatalf("without demand %d probe packets, upstream sends %d", len(idle), len(upstream))
	}
	// Demand that ends in the window ends the ceiling: the interval grows from there.
	demand.Store(true)
	_, run, _ = probeOutage(t, func(h *sentPacketHandler) { h.SetProbeCeiling(ceiling, window, &demand) })
	first := run(3 * time.Second)
	demand.Store(false)
	rest := run(30 * time.Second)
	if len(first) < 10 || len(rest) > 16 {
		t.Fatalf("%d probe packets in 3 s with demand, then %d in 27 s without: %v", len(first), len(rest), rest)
	}
}

// Cuven: patch 37. The first packet heard from the peer while PTOs run sends one probe at once, and only one per
// PTO; its acknowledgement ends the run.
func TestProbeCeilingHeard(t *testing.T) {
	h, run, start := probeOutage(t, func(h *sentPacketHandler) { h.SetProbeCeiling(200*time.Millisecond, time.Second, nil) })
	run(8 * time.Second) // past the window: the next probe is seconds away
	now := start.Add(8 * time.Second)
	if next := h.GetLossDetectionTimeout().Sub(now); next < time.Second {
		t.Fatalf("the next probe is due in %v: the test wants a backed-off connection", next)
	}
	if mode := h.SendMode(now); mode == SendPTOAppData {
		t.Fatal("a probe is due before any packet was heard")
	}
	h.ReceivedPacket(protocol.Encryption1RTT, now)
	if mode := h.SendMode(now); mode != SendPTOAppData {
		t.Fatalf("send mode %v after a packet from the peer, want a probe", mode)
	}
	h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}},
		protocol.Encryption1RTT, protocol.ECNNon, 100, false, false)
	h.ReceivedPacket(protocol.Encryption1RTT, now.Add(time.Millisecond))
	if mode := h.SendMode(now.Add(time.Millisecond)); mode == SendPTOAppData {
		t.Fatal("a second packet from the peer sent a second probe before the next PTO")
	}
	if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT,
		now.Add(80*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if h.ptoCount != 0 {
		t.Fatalf("PTO count %d after the probe's acknowledgement", h.ptoCount)
	}

	// Without a ceiling a packet from the peer changes nothing (upstream).
	h, run, start = probeOutage(t, nil)
	run(8 * time.Second)
	now = start.Add(8 * time.Second)
	h.ReceivedPacket(protocol.Encryption1RTT, now)
	if mode := h.SendMode(now); mode == SendPTOAppData {
		t.Fatal("upstream sent a probe for a packet from the peer")
	}
}
