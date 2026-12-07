package mobile

import (
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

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

// 握手合并 needs nothing from the relay (the client coalesces to every relay: wg's coalesceFirstContact is true), so the
// row carries no relay bit and the app does not add 「需要服务器支持」 to its ⓘ. It reads wg.CoalescesWithoutGrant(), so if
// agile makes -coalesced-handshake a real switch (the client waits for cw), this test fails until RelayBit 2 (cw) comes
// back in experimental_coalesce.go, in the same batch (docs/roadmap/handoff/app.md says so too).
func TestCoalesceNeedsNoRelayGrant(t *testing.T) {
	for _, e := range experiments {
		if e.ID != experimentCoalesce {
			continue
		}
		// The row needs nothing from the relay exactly while the client coalesces without a cw grant; when agile's
		// real -coalesced-handshake switch makes the client wait for cw, this fails until RelayBit 2 comes back.
		if (e.RelayBit == experimentNoRelayBit) != wg.CoalescesWithoutGrant() {
			t.Errorf("relayBit = %d, but the client coalesces without a grant: %v", e.RelayBit, wg.CoalescesWithoutGrant())
		}
		if wg.CoalescesWithoutGrant() && strings.Contains(e.Info, "需要服务器支持") {
			t.Error("info claims server support")
		}
		if !strings.Contains(e.Info, coalesceRelayOff) {
			t.Error("info does not say a relay can turn it off for later connections")
		}
		return
	}
	t.Fatal("握手合并 not in the catalogue")
}
