package cuventransport

import (
	"runtime/debug"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// gc-relay: built in at 50; off (or builtin=off) leaves GOGC alone; a value in [10, 100] is set; anything else
// sets 50.
func TestRomeProcessExperiments(t *testing.T) {
	old := debug.SetGCPercent(100)
	t.Cleanup(func() { debug.SetGCPercent(old); exp.Set("") })
	for set, want := range map[string]int{"": 50, "gc-relay=off": -1, "builtin=off": -1, "gc-relay=30": 30, "gc-relay": 50, "gc-relay=500": 50} {
		exp.Set(set)
		if got := RomeProcessExperiments(); got != want {
			t.Errorf("%q: %d, want %d", set, got, want)
		}
		if want > 0 {
			if cur := debug.SetGCPercent(100); cur != want {
				t.Errorf("%q: GOGC %d, want %d", set, cur, want)
			}
		}
	}
}
