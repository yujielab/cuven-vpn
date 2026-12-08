package quic

import (
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 15 (DESIGN15 I14, tunnel congestion control). Datagrams queued with Conn.SendDatagramBypass wait in
// their own queue and may leave in packets that skip the congestion window: a packet qualifies only when every frame
// in it is such a datagram (an ACK may ride along). Those packets are sent Not-ECT, still count in bytes in flight
// for loss detection and RTT, and are paced by their own budget at max(r × delivery rate, 2 Mbit/s), the delivery
// rate being the bytes acknowledged per smoothed RTT (EWMA, gain 1/8) and r 1.0 while the path shows queueing
// (srtt ≥ minRTT + max(minRTT/4, 20 ms)), 1.25 otherwise. Stream and control frames go first whenever the window
// allows a packet. A circuit breaker (RFC 8085 §3.1.10) turns the bypass off on sustained loss or queueing delay. It deviates from RFC 9298 §6 / RFC 9221 §5.4 (inner traffic cannot be shown to be
// congestion controlled): it behaves like plain WireGuard over UDP plus the breaker. Off unless
// Config.DatagramCCBypass.

// Circuit-breaker parameters, variables so tests can shorten them.
var (
	// BypassBreakerInterval is the interval over which the loss ratio of bypass packets is measured.
	BypassBreakerInterval = time.Second
	// BypassBreakerLoss is the loss ratio at or above which an interval counts against the bypass.
	BypassBreakerLoss = 0.10
	// BypassBreakerQueueing is the queueing delay (srtt − minRTT) at or above which an interval counts against the
	// bypass, separately from loss.
	BypassBreakerQueueing = 250 * time.Millisecond
	// BypassBreakerIntervals consecutive such intervals trip the breaker.
	BypassBreakerIntervals = 3
	// BypassBreakerOff is how long a trip turns the bypass off.
	BypassBreakerOff = 30 * time.Second
	// BypassBreakerWindow: a second trip within it turns the bypass off for the connection.
	BypassBreakerWindow = 10 * time.Minute
)

// bypassMinRate is the bypass pacing floor: 2 Mbit/s in bytes per second.
const bypassMinRate = 2_000_000 / 8

// bypassBurst is how many full packets the bypass budget may hold.
const bypassBurst = 4

// ccBypass is a connection's bypass state. Everything but the counters runs on the connection's run loop.
type ccBypass struct {
	enabled bool

	// Delivery rate (bytes per second), sampled once per smoothed RTT.
	rate float64
	// The path's RTTs at the last sample: queueing is srtt − minRTT.
	srtt, minRTT, pto time.Duration
	sampleAt          monotime.Time
	sampleAcks        uint64
	// When the last packet that was not a bypass packet and was ack-eliciting left.
	normalSentAt monotime.Time
	// After a migration, until the first ACK on the new path (acknowledged bytes beyond migratedAcked), stopped
	// feedback says nothing about the path: the RTT estimate was reset, so a path slower than the initial PTO
	// looks silent at first.
	newPath       bool
	migratedAcked uint64

	// Pacing budget, in bytes.
	budget   float64
	refillAt monotime.Time

	// Circuit breaker.
	intervalAt     monotime.Time
	sentIv         uint64
	noFeedbackIv   bool // bypass datagrams waited while the sent packet handler saw feedback stopped
	lostIv         uint64
	queuedIv       bool // queueing delay ≥ BypassBreakerQueueing was seen in the interval
	badIntervals   int
	queueIntervals int
	offUntil       monotime.Time
	lastTrip       monotime.Time
	dead           bool

	packets, lost, trips atomic.Uint64
}

// active reports whether bypass packets may be sent now.
func (b *ccBypass) active(now monotime.Time) bool {
	if !b.enabled || b.dead {
		return false
	}
	b.rollInterval(now)
	return b.offUntil.IsZero() || !now.Before(b.offUntil)
}

// queueing reports whether the path shows a standing queue: srtt ≥ minRTT + max(minRTT/4, 20 ms).
func (b *ccBypass) queueing() bool {
	if r18BypassQueue > 0 { // R18 research prototype: a fixed queueing threshold
		return b.minRTT > 0 && b.srtt >= b.minRTT+r18BypassQueue
	}
	return b.minRTT > 0 && b.srtt >= b.minRTT+max(b.minRTT/4, 20*time.Millisecond)
}

// R18 research prototype (lab only): CUVEN_R18_BYPASS_Q=N replaces the queueing threshold max(minRTT/4, 20 ms) by
// N ms; CUVEN_R18_BYPASS_FREE=1 removes the bypass's own pacing budget (a transparent tunnel: the inner flows'
// congestion control and the path's queue decide, as through WireGuard). The breaker stays.
var (
	r18BypassQueue time.Duration
	r18BypassFree  = os.Getenv("CUVEN_R18_BYPASS_FREE") == "1"
)

func init() {
	if ms, err := strconv.Atoi(os.Getenv("CUVEN_R18_BYPASS_Q")); err == nil && ms > 0 {
		r18BypassQueue = time.Duration(ms) * time.Millisecond
	}
}

// pacingRate is max(r × delivery rate, 2 Mbit/s) in bytes per second, r 1.0 while the path is queueing, else 1.25.
func (b *ccBypass) pacingRate() float64 {
	gain := 1.25
	if b.queueing() {
		gain = 1.0
	}
	return max(gain*b.rate, bypassMinRate)
}

// sampleDelivery updates the delivery rate from the connection's acknowledged bytes once per smoothed RTT, after
// closing the breaker intervals that ended, so the sample counts in the interval it was taken in.
func (b *ccBypass) sampleDelivery(now monotime.Time, srtt, minRTT, pto time.Duration, acked uint64) {
	b.rollInterval(now)
	b.srtt, b.minRTT, b.pto = srtt, minRTT, pto
	if b.newPath && acked > b.migratedAcked {
		b.newPath = false
	}
	if minRTT > 0 && srtt-minRTT >= BypassBreakerQueueing {
		b.queuedIv = true
	}
	if b.sampleAt.IsZero() {
		b.sampleAt, b.sampleAcks = now, acked
		return
	}
	elapsed := now.Sub(b.sampleAt)
	if srtt <= 0 || elapsed < srtt {
		return
	}
	sample := float64(acked-b.sampleAcks) / elapsed.Seconds()
	if b.rate == 0 {
		b.rate = sample
	} else {
		b.rate += (sample - b.rate) / 8
	}
	b.sampleAt, b.sampleAcks = now, acked
}

// refill adds the budget earned since the last refill, up to a few packets.
func (b *ccBypass) refill(now monotime.Time, packetSize protocol.ByteCount) {
	if !b.refillAt.IsZero() {
		b.budget += b.pacingRate() * now.Sub(b.refillAt).Seconds()
	} else {
		b.budget = float64(packetSize)
	}
	b.budget = min(b.budget, float64(bypassBurst*packetSize))
	b.refillAt = now
}

// canSend reports whether the budget covers a packet of size bytes; if not, when it will.
func (b *ccBypass) canSend(now monotime.Time, size protocol.ByteCount) (bool, monotime.Time) {
	if r18BypassFree {
		return true, 0
	}
	b.refill(now, size)
	if b.budget >= float64(size) {
		return true, 0
	}
	wait := time.Duration((float64(size) - b.budget) / b.pacingRate() * float64(time.Second))
	return false, now.Add(max(wait, time.Millisecond))
}

// starving reports whether frames that wait (pending) have had no packet of their own for a PTO: the bypass then
// pauses until one leaves, a hard bound on how long it can hold stream and control frames back.
func (b *ccBypass) starving(now monotime.Time, pending bool) bool {
	return pending && b.pto > 0 && now.Sub(b.normalSentAt) >= b.pto
}

// migrated forgets the old path's rate and budget (client migration, a WP-HOP hop, a server rebinding), keeping the
// breaker's history.
func (b *ccBypass) migrated(acked uint64) {
	b.newPath, b.migratedAcked = true, acked
	b.rate, b.srtt, b.minRTT = 0, 0, 0
	b.sampleAt, b.sampleAcks = 0, 0
	b.budget, b.refillAt = 0, 0
	// The old path's in-flight bypass packets are declared lost at a migration: they say nothing about the new
	// path, so the current interval starts over.
	b.sentIv, b.lostIv, b.queuedIv, b.noFeedbackIv = 0, 0, false, false
}

// sent records a bypass packet.
func (b *ccBypass) sent(now monotime.Time, size protocol.ByteCount) {
	b.budget -= float64(size)
	b.sentIv++
	b.packets.Add(1)
}

// rollInterval closes breaker intervals that have ended and trips the breaker after BypassBreakerIntervals lossy
// ones in a row.
func (b *ccBypass) rollInterval(now monotime.Time) {
	if b.intervalAt.IsZero() {
		b.intervalAt = now
		return
	}
	for end := b.intervalAt.Add(BypassBreakerInterval); !now.Before(end); end = b.intervalAt.Add(BypassBreakerInterval) {
		// An interval without bypass packets is clean, whatever was seen in
		// it, so a quiet connection never trips on a stale interval. An
		// interval in which bypass datagrams waited while the sent packet
		// handler saw feedback stopped (the oldest outstanding packet a PTO
		// old, nothing acknowledged for a PTO, or a PTO without an ACK since)
		// counts as lossy, sent packets or not (RFC 8084): the gate already
		// holds the bypass back, and this ends it if feedback stays away.
		if b.noFeedbackIv || b.sentIv > 0 && float64(b.lostIv) >= BypassBreakerLoss*float64(b.sentIv) {
			b.badIntervals++
		} else {
			b.badIntervals = 0
		}
		if b.sentIv > 0 && b.queuedIv {
			b.queueIntervals++
		} else {
			b.queueIntervals = 0
		}
		b.sentIv, b.lostIv, b.queuedIv, b.noFeedbackIv = 0, 0, false, false
		b.intervalAt = b.intervalAt.Add(BypassBreakerInterval)
		if b.badIntervals >= BypassBreakerIntervals || b.queueIntervals >= BypassBreakerIntervals {
			b.trip(now)
		}
		if now.Sub(b.intervalAt) > BypassBreakerWindow { // a long idle gap: skip ahead
			b.intervalAt = now
		}
	}
}

func (b *ccBypass) trip(now monotime.Time) {
	b.trips.Add(1)
	b.badIntervals, b.queueIntervals = 0, 0
	if !b.lastTrip.IsZero() && now.Sub(b.lastTrip) < BypassBreakerWindow {
		b.dead = true // a second trip within the window: off for the connection
	}
	b.lastTrip = now
	b.offUntil = now.Add(BypassBreakerOff)
}

// carriesWaitingFrames reports whether a packet carried what HasPendingFrames waits on: stream frames or control
// frames. PING (an ACK made ack-eliciting, an MTU probe, a keep-alive) and DATAGRAM frames do not count, so they never
// hold off the starvation bound.
func carriesWaitingFrames(p shortHeaderPacket) bool {
	if len(p.StreamFrames) > 0 {
		return true
	}
	for _, f := range p.Frames {
		switch f.Frame.(type) {
		case *wire.PingFrame, *wire.DatagramFrame:
		default:
			return true
		}
	}
	return false
}

// bypassFrameHandler counts the losses of bypass datagrams for the breaker.
type bypassFrameHandler struct{ b *ccBypass }

func (h bypassFrameHandler) OnAcked(wire.Frame) {}

// CuvenBypass marks a bypass packet for the ack handler (ackhandler.BypassFrameHandler).
func (bypassFrameHandler) CuvenBypass() {}

func (h bypassFrameHandler) OnLost(wire.Frame) {
	h.b.lostIv++
	h.b.lost.Add(1)
}
