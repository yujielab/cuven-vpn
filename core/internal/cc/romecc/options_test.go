package romecc

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// NewLossTolerant is the losstol flavour whatever Options say; cc-lt-plain and cc-qcap in the set still apply.
func TestNewLossTolerant(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	for _, o := range []Options{{}, {Drain: true}, {RTTConfirm: true}, {Drain: true, RTTConfirm: true}} {
		if _, ok := NewLossTolerant(o).(*losstol.BBR1); !ok {
			t.Fatalf("%+v: %T", o, NewLossTolerant(o))
		}
	}
	exp.Set("cc-qcap")
	if _, ok := NewLossTolerant(Options{Drain: true}).(*losstol.BBR1); ok {
		t.Fatal("cc-qcap not applied")
	}
}
