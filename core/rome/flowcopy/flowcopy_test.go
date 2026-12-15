package flowcopy

import (
	"testing"
	"time"
)

var t0 = time.Unix(1_700_000_000, 0)

// A connection that never declared a loss arms nothing; a loss opens the window for Window from the flow start that
// notices it; a count that falls (a spurious loss taken back) is no new loss.
func TestWatch(t *testing.T) {
	var w Watch
	for i := range 5 {
		if w.Recent(0, t0.Add(time.Duration(i)*time.Second)) {
			t.Fatal("a clean connection has a recent loss")
		}
	}
	if !w.Recent(3, t0.Add(10*time.Second)) {
		t.Fatal("a declared loss is not recent")
	}
	if !w.Recent(3, t0.Add(10*time.Second+Window)) {
		t.Fatal("the window is shorter than Window")
	}
	if w.Recent(3, t0.Add(11*time.Second+Window)) {
		t.Fatal("the window outlasts Window without a new loss")
	}
	if w.Recent(2, t0.Add(12*time.Second+Window)) {
		t.Fatal("a loss taken back opened the window")
	}
	if !w.Recent(3, t0.Add(13*time.Second+Window)) {
		t.Fatal("a new loss after one was taken back is not recent")
	}
	// A connection whose handshake already lost a packet: its first flow start notices it.
	var lossy Watch
	if !lossy.Recent(1, t0) {
		t.Fatal("a loss before the first flow is not recent")
	}
}

// Arm needs the end's switch and a completed handshake, whatever else holds, and then a recent loss or the lab's
// always; the loss count is read even when the flow is not armed, so a loss during 0-RTT is dated then.
func TestArm(t *testing.T) {
	loss := func() *Watch { w := &Watch{}; w.Recent(0, t0); return w }
	for _, c := range []struct {
		name                 string
		on, complete, always bool
		lost                 uint64
		want                 bool
	}{
		{"clean", true, true, false, 0, false},
		{"loss", true, true, false, 2, true},
		{"loss, switch off", false, true, false, 2, false},
		{"loss, before the handshake completes (0-RTT)", true, false, false, 2, false},
		{"always, before the handshake completes (0-RTT)", true, false, true, 0, false},
		{"always, clean", true, true, true, 0, true},
		{"always, switch off", false, true, true, 0, false},
	} {
		if got := Arm(c.on, c.complete, c.always, loss(), c.lost, t0.Add(time.Second)); got != c.want {
			t.Errorf("%s: armed %v, want %v", c.name, got, c.want)
		}
	}
	w := loss()
	if Arm(true, false, false, w, 4, t0.Add(time.Second)) {
		t.Fatal("armed in 0-RTT")
	}
	if !Arm(true, true, false, w, 4, t0.Add(2*time.Second)) {
		t.Fatal("a loss noticed during 0-RTT does not arm the first flow after the handshake")
	}
}
