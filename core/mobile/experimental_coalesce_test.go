package mobile

import "testing"

// TestCoalesceRefusedInHighSecurity: 高安全模式 never turns 握手合并 on, whatever the app saved or an arm adds
// (R3: the first flight's shape is unmeasured); 智能模式 and the default mode do.
func TestCoalesceRefusedInHighSecurity(t *testing.T) {
	saved, reach := setCoalesce, experimentsReachExtension
	experimentsReachExtension = true
	var on bool
	setCoalesce = func(v bool) { on = v }
	t.Cleanup(func() {
		setCoalesce, experimentsReachExtension = saved, reach
		ExperimentalSet("", "", "")
	})
	for _, c := range []struct {
		saved, arm, conditions string
		want                   bool
	}{
		{experimentCoalesce, "", "cuven,https3", true},
		{experimentCoalesce, "", "cuven,https3,smart", true},
		{experimentCoalesce, "", "cuven,https3,high", false},
		{experimentCoalesce, "", "cuven,https3,smart,high", false},
		{"", experimentCoalesce, "cuven,https3,high", false},
	} {
		on = !c.want
		ExperimentalSet(c.saved, c.arm, c.conditions)
		if on != c.want || experimentOn(experimentCoalesce) != c.want {
			t.Errorf("saved %q arm %q conditions %q: switch %v, on %v, want %v", c.saved, c.arm, c.conditions, on,
				experimentOn(experimentCoalesce), c.want)
		}
	}
}
