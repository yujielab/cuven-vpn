package mobile

import "testing"

// TestDialFirstOffByDefault (DESIGN17 owner decision: 实验性, off by default): a new engine does not dial first, and
// SetDialFirst turns it on and off for the next session.
func TestDialFirstOffByDefault(t *testing.T) {
	e := NewEngine()
	if e.dialFirst.Load() {
		t.Fatal("dial-first is on by default")
	}
	e.SetDialFirst(true)
	if !e.dialFirst.Load() {
		t.Fatal("SetDialFirst(true) did not turn it on")
	}
	e.SetDialFirst(false)
	if e.dialFirst.Load() {
		t.Fatal("SetDialFirst(false) did not turn it off")
	}
	var c bypassConfig
	if c.DialFirst {
		t.Fatal("the 例外网络 layer dials first by default")
	}
}
