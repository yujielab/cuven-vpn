package mobile

import (
	"slices"
	"strings"
	"testing"
)

// 本机回环（模拟定位）is listed in 隐私, off by default, not part of 对比测试, and available on any Cuven tunnel.
func TestLoopbackReflectExperiment(t *testing.T) {
	var found *experiment
	for i := range experiments {
		if experiments[i].ID == experimentLoopbackReflect {
			found = &experiments[i]
			break
		}
	}
	if found == nil {
		t.Fatal("loopback-reflect not registered")
	}
	if !found.listed() {
		t.Error("loopback-reflect is not listed on the page")
	}
	if found.Section != experimentSectionPrivacy {
		t.Errorf("section = %q, want %q", found.Section, experimentSectionPrivacy)
	}
	if found.DefaultOn {
		t.Error("loopback-reflect must be off by default")
	}
	if found.Comparable {
		t.Error("loopback-reflect must not take part in 对比测试")
	}
	if found.FailsClosed {
		t.Error("loopback-reflect does not block traffic")
	}
	if len(found.Requires) != 0 {
		t.Errorf("requires = %v, want none (works on any Cuven tunnel)", found.Requires)
	}
	if found.engine == nil || found.apply != nil {
		t.Error("loopback-reflect is implemented in the extension: an engine flag, no core seam")
	}
}

// ExperimentalSet returns the id only when the saved list names it, in every carrier, and never on its own.
func TestLoopbackReflectSet(t *testing.T) {
	withoutExperimentDefaults(t)
	on := func(saved, conditions string) bool {
		return slices.Contains(strings.Split(ExperimentalSet(saved, "", conditions), ","), experimentLoopbackReflect)
	}
	if on("", "cuven,https3") {
		t.Error("off when nothing is saved")
	}
	for _, conditions := range []string{"cuven,https3", "cuven,rawudp", "rome", "cuven,smart,https3"} {
		if !on(experimentLoopbackReflect, conditions) {
			t.Errorf("not on with %q saved", conditions)
		}
	}
}
