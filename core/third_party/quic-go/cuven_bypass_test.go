package quic

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
)

// Cuven: patch 15's pacing is max(1.25 × delivery rate, 2 Mbit/s) and
// never a fixed or configured rate.
func TestBypassPacing(t *testing.T) {
	b := ccBypass{enabled: true}
	now := monotime.Now()
	if r := b.pacingRate(); r != bypassMinRate {
		t.Fatalf("rate without samples %v, want the floor %v", r, bypassMinRate)
	}
	// 10 MB/s delivered over one RTT.
	b.sampleDelivery(now, 50*time.Millisecond, 0)
	b.sampleDelivery(now.Add(50*time.Millisecond), 50*time.Millisecond, 500_000)
	if r := b.pacingRate(); r != 1.25*10_000_000 {
		t.Fatalf("rate %v, want 1.25 × 10 MB/s", r)
	}
	// The EWMA moves by 1/8 towards a new sample.
	b.sampleDelivery(now.Add(100*time.Millisecond), 50*time.Millisecond, 500_000)
	if r := b.rate; r != 10_000_000*7/8 {
		t.Fatalf("rate after an idle RTT %v", r)
	}
	// The budget holds a few packets and refills at the pacing rate.
	ok, _ := b.canSend(now, 1200)
	if !ok {
		t.Fatal("the first packet waits")
	}
	for range bypassBurst {
		b.sent(1200)
	}
	if ok, at := b.canSend(now, 1200); ok || !at.After(now) {
		t.Fatalf("an empty budget sends (%v, %v)", ok, at)
	}
}

// The circuit breaker: ≥ 10 % loss in 3 consecutive intervals turns the
// bypass off for BypassBreakerOff; a second trip within BypassBreakerWindow
// turns it off for the connection.
func TestBypassBreaker(t *testing.T) {
	b := ccBypass{enabled: true}
	now := monotime.Now()
	b.active(now)
	// Each interval's sends happen while the bypass is consulted (active),
	// which closes the intervals that ended.
	interval := func(sent, lost int) {
		b.active(now)
		for range sent {
			b.sent(0)
		}
		for range lost {
			bypassFrameHandler{&b}.OnLost(nil)
		}
		now = now.Add(BypassBreakerInterval)
	}
	interval(100, 10)
	interval(100, 10)
	interval(100, 9) // below 10 %: the run restarts
	interval(100, 20)
	interval(100, 20)
	if !b.active(now) {
		t.Fatal("off after two lossy intervals")
	}
	interval(100, 20)
	if b.active(now) || b.trips.Load() != 1 {
		t.Fatalf("not tripped after three (trips %d)", b.trips.Load())
	}
	now = now.Add(BypassBreakerOff)
	if !b.active(now) {
		t.Fatal("still off after BypassBreakerOff")
	}
	for range 3 {
		interval(100, 50)
	}
	if b.active(now) || !b.dead {
		t.Fatal("a second trip within the window did not turn the bypass off for good")
	}
	if b.active(now.Add(time.Hour)) {
		t.Fatal("a dead bypass came back")
	}
	if (&ccBypass{}).active(now) {
		t.Fatal("a bypass that was never enabled is active")
	}
}
