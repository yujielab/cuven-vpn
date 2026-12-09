package mobile

import (
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// TestCoalesceInEveryMode: 握手合并 is on by default in every mode, 高安全 and 智能 included (DESIGN19 REL-1a, the
// Solomon push), whether saved, armed or left to its default; a saved "no-coalesce" turns it off (a 对比测试 arm may
// still turn it on for its B half).
func TestCoalesceInEveryMode(t *testing.T) {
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
		{experimentCoalesce, "", "cuven,https3,high", true},
		{experimentCoalesce, "", "cuven,https3,smart,high", true},
		{"", experimentCoalesce, "cuven,https3,high", true},
		{"", "", "cuven,https3,high", true},
		{"no-" + experimentCoalesce, "", "cuven,https3", false},
		{"", "", "hy2", false},
	} {
		on = !c.want
		ExperimentalSet(c.saved, c.arm, c.conditions)
		if on != c.want || experimentOn(experimentCoalesce) != c.want {
			t.Errorf("saved %q arm %q conditions %q: switch %v, on %v, want %v", c.saved, c.arm, c.conditions, on,
				experimentOn(experimentCoalesce), c.want)
		}
	}
}

// TestExperimentDefaultOn: an unsaved DefaultOn row is on wherever its requirements and exclusions allow (快速恢复连接
// stays off in 高安全 and 智能); "no-<id>" turns it off; a row without DefaultOn stays off unless saved or armed.
func TestExperimentDefaultOn(t *testing.T) {
	reach := experimentsReachExtension
	experimentsReachExtension = true
	t.Cleanup(func() { experimentsReachExtension = reach; ExperimentalSet("", "", "") })
	has := func(list, id string) bool {
		for _, x := range strings.Split(list, ",") {
			if x == id {
				return true
			}
		}
		return false
	}
	if on := ExperimentalSet("", "", "cuven,https3"); !has(on, experimentFastResume) || !has(on, experimentCoalesce) {
		t.Errorf("标准 defaults: %q", on)
	}
	if on := ExperimentalSet("", "", "cuven,https3,high"); has(on, experimentFastResume) || !has(on, experimentCoalesce) {
		t.Errorf("高安全 defaults: %q (fast-resume must stay off, coalesce on)", on)
	}
	if on := ExperimentalSet("", "", "cuven,https3,smart"); has(on, experimentFastResume) {
		t.Errorf("智能 defaults: %q (fast-resume must stay off)", on)
	}
	if on := ExperimentalSet("no-"+experimentFastResume, "", "cuven,https3"); has(on, experimentFastResume) {
		t.Errorf("no-fast-resume left it on: %q", on)
	}
	if on := ExperimentalSet("", "", "cuven,https3"); has(on, experimentHibernate) || has(on, experimentOutageRecover) {
		t.Errorf("a held row is on by default: %q", on)
	}
	// Built in (docs/research/solomon-builtin.md): idle keepers in 标准 and 智能, not 高安全; UDP 加速 in 标准 only.
	if on := ExperimentalSet("", "", "cuven,https3"); !has(on, experimentIdleKeepers) || !has(on, experimentUDPTerm) ||
		!has(on, experimentBlockSwitch) {
		t.Errorf("标准 built-ins: %q", on)
	}
	if on := ExperimentalSet("", "", "cuven,https3,high"); has(on, experimentIdleKeepers) || has(on, experimentUDPTerm) ||
		!has(on, experimentBlockSwitch) {
		t.Errorf("高安全 built-ins: %q", on)
	}
}

// withoutExperimentDefaults runs a test of the explicit choice and arm rules with every DefaultOn row left off.
func withoutExperimentDefaults(t *testing.T) {
	t.Helper()
	experimentDefaults.Store(false)
	t.Cleanup(func() { experimentDefaults.Store(true) })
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
		if !strings.Contains(e.Info, "之后（隧道扩展重新启动前）连接该服务器不再合并") || e.Memory != coalesceMemory ||
			!strings.Contains(e.Memory, "已确认支持或不接受的服务器（最多 16 个）") {
			t.Error("info or memory does not say a relay can turn it off until the extension restarts")
		}
		return
	}
	t.Fatal("握手合并 not in the catalogue")
}
