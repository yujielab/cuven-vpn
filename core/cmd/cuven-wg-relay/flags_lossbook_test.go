package main

import (
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// TestSolomonLossBookFlag (R21 review G3-3): -solomon-lossbook is on by default (built in) and =false builds
// Solomon's loss-tolerant senders without the loss book, whatever -solomon-cc says.
func TestSolomonLossBookFlag(t *testing.T) {
	t.Cleanup(func() { losstol.SetLossBook(true) })
	apply := func(args ...string) {
		t.Helper()
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := opts.extensions.apply(true); err != nil {
			t.Fatal(err)
		}
	}
	losstol.SetLossBook(false)
	apply("-https3")
	if losstol.DefaultConfig().NoLossBook {
		t.Fatal("-solomon-lossbook is off by default (it is built in)")
	}
	apply("-https3", "-solomon-lossbook=false")
	if !losstol.DefaultConfig().NoLossBook {
		t.Fatal("-solomon-lossbook=false left the loss book on")
	}
	apply("-https3", "-solomon-lossbook=false", "-solomon-cc=off")
	if !losstol.DefaultConfig().NoLossBook {
		t.Fatal("-solomon-cc=off brought the loss book back")
	}
}
