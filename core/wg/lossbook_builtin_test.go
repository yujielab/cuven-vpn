package wg

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// TestLossBookBuiltIn holds the default and its opt-out: the loss book is on once the built-ins are applied, and
// CUVEN_LAB_OFF=lossbook builds Solomon's loss-tolerant senders without it.
func TestLossBookBuiltIn(t *testing.T) {
	defer func() { applyBuiltins(""); applyLossBook() }()
	applyBuiltins("")
	applyLossBook()
	if !lossBookOn.Load() || losstol.DefaultConfig().NoLossBook {
		t.Fatal("the loss book is not built in")
	}
	applyBuiltins("lossbook")
	applyLossBook()
	if lossBookOn.Load() || !losstol.DefaultConfig().NoLossBook {
		t.Fatal("CUVEN_LAB_OFF=lossbook left the loss book on")
	}
}
