package wg

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// TestSolccBuiltinBoundedDrain (R20): the built-in controller setting bounds its drain (drainmax=2), so the sender
// yields only while the queue can be drained (romecc's TestSolBuiltinBoundedDrain simulates why).
func TestSolccBuiltinBoundedDrain(t *testing.T) {
	o := solcc.Parse(SolccBuiltin, "")
	if !o.Drain || !o.Confirm || o.DrainMax != 2 {
		t.Fatalf("built-in %q parses to %+v, want drain, confirm and drainmax 2", SolccBuiltin, o)
	}
}
