package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// acksFor feeds n in-order ack-eliciting 1-RTT packets spaced gap apart and counts the ACK frames the tracker hands
// out as the connection asks for them: after each packet (onlyIfQueued, as when it has nothing else to send), and when
// the ACK alarm fires between packets, as the connection's timer does. A minimum RTT above 0 turns decimation on.
func acksFor(n int, gap, minRTT time.Duration) (first, rest int) {
	h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	if minRTT > 0 {
		h.decimateRTT = func() time.Duration { return minRTT }
	}
	count := func(i int) {
		if i < ackDecimationAfter {
			first++
		} else {
			rest++
		}
	}
	now := monotime.Now()
	for i := range n {
		next := now.Add(gap)
		if alarm := h.GetAlarmTimeout(); !alarm.IsZero() && !alarm.After(next) && h.GetAckFrame(alarm, true) != nil {
			count(i - 1)
		}
		now = next
		if err := h.ReceivedPacket(protocol.PacketNumber(i), protocol.ECNNon, now, true); err != nil {
			panic(err)
		}
		if h.GetAckFrame(now, true) != nil {
			count(i)
		}
	}
	return first, rest
}

// TestAckDecimation (Cuven: patch 22): after the first 100 ack-eliciting packets a decimating receiver acknowledges
// every 10, and before that, or without decimation, every 2.
func TestAckDecimation(t *testing.T) {
	first, rest := acksFor(300, time.Millisecond, 0)
	if first != 50 || rest != 100 {
		t.Fatalf("plain: %d ACKs for the first 100 packets and %d for the next 200, want 50 and 100", first, rest)
	}
	first, rest = acksFor(300, time.Millisecond, 80*time.Millisecond)
	if first != 49 || rest != 20 { // the 100th packet already counts toward the first decimated ACK
		t.Fatalf("decimated: %d ACKs for the first 100 packets and %d for the next 200, want 49 and 20", first, rest)
	}
	// Slow arrivals: the timer, a quarter of the minimum RTT (20 ms), sends the ACK before ten packets arrive.
	_, rest = acksFor(300, 8*time.Millisecond, 80*time.Millisecond)
	if rest < 60 || rest > 70 {
		t.Fatalf("decimated at one packet per 8 ms: %d ACKs for 200 packets, want one per 3 packets (about 66)", rest)
	}
	// A 2 ms path: the delay floors at 1 ms (QUICHE's alarm granularity), not 0.5 ms, so packets 0.6 ms apart are
	// acknowledged in pairs rather than one by one.
	_, rest = acksFor(300, 600*time.Microsecond, 2*time.Millisecond)
	if rest < 90 || rest > 110 {
		t.Fatalf("decimated on a 2 ms path at one packet per 0.6 ms: %d ACKs for 200 packets, want about 100", rest)
	}
}
