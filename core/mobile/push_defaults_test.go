package mobile

import "testing"

// TestPushLossFeatures pins where LOSSY-E's flow-start duplicate (and loss repair) is on by default: 标准 over HTTPS/3
// only. It is the one default-on mechanism (wg's process-wide switch is off by default).
func TestPushLossFeatures(t *testing.T) {
	saved := experimentsSmart.Load()
	t.Cleanup(func() { experimentsSmart.Store(saved) })
	for _, c := range []struct {
		name                string
		https3, high, smart bool
		want                bool
	}{
		{"标准 HTTPS/3", true, false, false, true},
		{"高安全", true, true, false, false},
		{"智能", true, false, true, false},
		{"not HTTPS/3", false, false, false, false},
	} {
		experimentsSmart.Store(c.smart)
		repair, dup := pushLossFeatures(c.https3, c.high)
		if dup != c.want || repair != c.want {
			t.Errorf("%s: repair %v, duplication %v; want %v", c.name, repair, dup, c.want)
		}
	}
}
