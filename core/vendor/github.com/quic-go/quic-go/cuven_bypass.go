package quic

import (
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 15 (DESIGN15 I14, tunnel congestion control). Datagrams queued with Conn.SendDatagramBypass may
// leave in packets that skip the congestion window: a packet qualifies only when every frame in it is such a
// datagram (an ACK may ride along). Those packets are sent Not-ECT, still count in bytes in flight for loss
// detection and RTT, and are paced by their own budget at max(1.25 × delivery rate, 2 Mbit/s), the delivery rate
// being the bytes acknowledged per smoothed RTT (EWMA, gain 1/8). A circuit breaker (RFC 8085 §3.1.10) turns the
// bypass off on sustained loss. It deviates from RFC 9298 §6 / RFC 9221 §5.4 (inner traffic cannot be shown to be
// congestion controlled): it behaves like plain WireGuard over UDP plus the breaker. Off unless
// Config.DatagramCCBypass.

// Circuit-breaker parameters, variables so tests can shorten them.
var (
	// BypassBreakerInterval is the interval over which the loss ratio of bypass packets is measured.
	BypassBreakerInterval = time.Second
	// BypassBreakerLoss is the loss ratio at or above which an interval counts against the bypass.
	BypassBreakerLoss = 0.10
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
	rate       float64
	sampleAt   monotime.Time
	sampleAcks uint64

	// Pacing budget, in bytes.
	budget   float64
	refillAt monotime.Time

	// Circuit breaker.
	intervalAt   monotime.Time
	sentIv       uint64
	lostIv       uint64
	badIntervals int
	offUntil     monotime.Time
	lastTrip     monotime.Time
	dead         bool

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

// pacingRate is max(1.25 × delivery rate, 2 Mbit/s), in bytes per second.
func (b *ccBypass) pacingRate() float64 { return max(1.25*b.rate, bypassMinRate) }

// sampleDelivery updates the delivery rate from the connection's acknowledged bytes once per smoothed RTT.
func (b *ccBypass) sampleDelivery(now monotime.Time, srtt time.Duration, acked uint64) {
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
	b.refill(now, size)
	if b.budget >= float64(size) {
		return true, 0
	}
	wait := time.Duration((float64(size) - b.budget) / b.pacingRate() * float64(time.Second))
	return false, now.Add(max(wait, time.Millisecond))
}

// sent records a bypass packet.
func (b *ccBypass) sent(size protocol.ByteCount) {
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
	for !now.Before(b.intervalAt.Add(BypassBreakerInterval)) {
		if b.sentIv > 0 && float64(b.lostIv) >= BypassBreakerLoss*float64(b.sentIv) {
			b.badIntervals++
		} else {
			b.badIntervals = 0
		}
		b.sentIv, b.lostIv = 0, 0
		b.intervalAt = b.intervalAt.Add(BypassBreakerInterval)
		if b.badIntervals >= BypassBreakerIntervals {
			b.trip(now)
		}
		if now.Sub(b.intervalAt) > BypassBreakerWindow { // a long idle gap: skip ahead
			b.intervalAt = now
		}
	}
}

func (b *ccBypass) trip(now monotime.Time) {
	b.trips.Add(1)
	b.badIntervals = 0
	if !b.lastTrip.IsZero() && now.Sub(b.lastTrip) < BypassBreakerWindow {
		b.dead = true // a second trip within the window: off for the connection
	}
	b.lastTrip = now
	b.offUntil = now.Add(BypassBreakerOff)
}

// bypassFrameHandler counts the losses of bypass datagrams for the breaker.
type bypassFrameHandler struct{ b *ccBypass }

func (h bypassFrameHandler) OnAcked(wire.Frame) {}

func (h bypassFrameHandler) OnLost(wire.Frame) {
	h.b.lostIv++
	h.b.lost.Add(1)
}
