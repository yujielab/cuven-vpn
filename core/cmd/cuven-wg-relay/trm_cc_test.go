package main

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

// TestTrmBBR3FollowsExperimental: with -trm-cc bbr3, trm sessions get BBRv3 exactly when a bb3 grant could
// (-bbr3-experimental before the gate), BBRv1 otherwise; with -trm-cc losstol (the default) or bbr1, never.
func TestTrmBBR3FollowsExperimental(t *testing.T) {
	t.Cleanup(func() { bbr3.EnableExperimental(false); trmCC = "losstol" })
	bbr3.EnableExperimental(true)
	for _, v := range []string{"losstol", "bbr1"} {
		trmCC = v
		if trmBBR3() {
			t.Fatalf("-trm-cc %s gave trm sessions BBRv3", v)
		}
	}
	trmCC = "bbr3"
	bbr3.EnableExperimental(false)
	if trmBBR3() != (bbr3.GatePassed && bbr3Available) {
		t.Fatal("trm BBRv3 without the gate or -bbr3-experimental")
	}
	bbr3.EnableExperimental(true)
	if trmBBR3() != bbr3Available {
		t.Fatal("-bbr3-experimental did not give trm sessions BBRv3")
	}
}
