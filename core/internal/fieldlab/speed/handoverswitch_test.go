//go:build fieldlab && advlab && linux

package speed

import "testing"

// TestHandoverSwitch (the R21 review's G0-2): a handover row's switch has three states, so an "off" arm is off
// now that ordered retransmission and the stall yield are on by default.
func TestHandoverSwitch(t *testing.T) {
	for _, tc := range []struct {
		v       string
		on, set bool
	}{{"1", true, true}, {"0", false, true}, {"", false, false}, {"yes", false, false}} {
		if on, set := handoverSwitch(tc.v); on != tc.on || set != tc.set {
			t.Errorf("%q: on %v set %v, want %v %v", tc.v, on, set, tc.on, tc.set)
		}
	}
}
