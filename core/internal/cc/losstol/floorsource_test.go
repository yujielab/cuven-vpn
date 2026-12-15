package losstol

import (
	"testing"
	"time"
)

// TestFloorSampleHoldClock (the R21 review's G3-1): the policer hold reaches a reader as an age in the sender's
// clock, never as an instant of it. The sender's clock here is far from the wall clock, as quic-go's monotonic
// time is after a device slept: the hold's end published as an instant and compared with time.Now() read as over
// long ago, so "held within 80 s" never held.
func TestFloorSampleHoldClock(t *testing.T) {
	const clear = 80 * time.Second
	sender := time.Unix(1000, 0) // the connection's clock: decades behind time.Now()
	var p floorPub
	sample := func(holdEnd time.Time) FloorSample {
		p.publish(0.03, true, holdEnd, sender)
		return p.sample()
	}
	now := time.Now()
	if s := sample(time.Time{}); s.HasHold || s.HeldWithin(clear, now) {
		t.Fatalf("never held: %+v", s)
	}
	if s := sample(sender.Add(20 * time.Second)); !s.HasHold || s.HoldAge != -20*time.Second || !s.HeldWithin(clear, time.Now()) {
		t.Fatalf("a hold that still runs: %+v", s)
	}
	s := sample(sender.Add(-30 * time.Second))
	if s.HoldAge != 30*time.Second || !s.HeldWithin(clear, time.Now()) {
		t.Fatalf("a hold that ended 30 s ago: %+v", s)
	}
	// The time since the sample counts, in the reader's clock.
	if s.HeldWithin(clear, s.At.Add(49*time.Second)) != true || s.HeldWithin(clear, s.At.Add(51*time.Second)) != false {
		t.Fatalf("30 s old at the sample: held until 50 s after it, got %v at +49 s and %v at +51 s",
			s.HeldWithin(clear, s.At.Add(49*time.Second)), s.HeldWithin(clear, s.At.Add(51*time.Second)))
	}
	if s := sample(sender.Add(-100 * time.Second)); s.HeldWithin(clear, time.Now()) {
		t.Fatalf("a hold that ended 100 s ago: %+v", s)
	}
	if got := p.sample(); got.Rounds != 4 || got.Learned != 4 {
		t.Fatalf("rounds %d learned %d, want 4 and 4", got.Rounds, got.Learned)
	}
	// A sample made by hand (no At) counts from now.
	if !(FloorSample{HasHold: true, HoldAge: time.Second}).HeldWithin(clear, time.Now()) {
		t.Fatal("a hand-made sample one second after its hold is not held")
	}
}
