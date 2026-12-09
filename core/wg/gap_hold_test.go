package wg

import (
	"bytes"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// The carrier-gap hold keeps copies in order, refuses past its bounds and drops what is older than gapHoldAge.
func TestGapHoldBoundsAndAge(t *testing.T) {
	var g gapHold
	now := time.Now()
	buf := []byte("first")
	if !g.hold(buf, sendq.Tag{}, now.Add(-gapHoldAge)) {
		t.Fatal("refused the first")
	}
	copy(buf, "XXXXX") // wireguard-go reuses its buffer: the hold must have copied
	for i := 1; i < gapHoldMax; i++ {
		if !g.hold([]byte{byte(i)}, sendq.Tag{}, now) {
			t.Fatalf("refused message %d", i)
		}
	}
	if g.hold([]byte("over"), sendq.Tag{}, now) {
		t.Fatal("held past gapHoldMax")
	}
	got := g.take(now)
	if len(got) != gapHoldMax-1 || got[0].msg[0] != 1 || got[len(got)-1].msg[0] != gapHoldMax-1 {
		t.Fatalf("take: %d messages", len(got))
	}
	if g.Held.Load() != gapHoldMax || g.Expired.Load() != 2 {
		t.Fatalf("held %d expired %d", g.Held.Load(), g.Expired.Load())
	}
	if len(g.take(now)) != 0 {
		t.Fatal("take left messages behind")
	}
	if !g.hold(bytes.Repeat([]byte{1}, gapHoldBytes), sendq.Tag{}, now) || g.hold([]byte{1}, sendq.Tag{}, now) {
		t.Fatal("byte bound")
	}
}

// Without the switch a manager with no carrier holds nothing (the shipped behaviour); with it, the message waits.
func TestGapHoldSwitch(t *testing.T) {
	EnableGapHold(false)
	m := &carrierManager{closing: make(chan struct{})}
	m.sendDataTagged([]byte("data"), sendq.Tag{})
	if m.gap.Held.Load() != 0 {
		t.Fatal("held with the switch off")
	}
	EnableGapHold(true) // the built-in default (builtin.go)
	m.sendDataTagged([]byte("data"), sendq.Tag{})
	if m.gap.Held.Load() != 1 {
		t.Fatal("not held with the switch on")
	}
}
