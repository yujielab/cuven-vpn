package main

import (
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestFlowDuplicationFlag: -flow-duplication offers dup, only with -https3; off by default.
func TestFlowDuplicationFlag(t *testing.T) {
	opts, err := parseFlags([]string{"-https3"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := opts.extensions.apply(true); err != nil || n.Offer.Has(cuventransport.NegDup) {
		t.Fatalf("default offer %v, %v", n.Offer, err)
	}
	opts, err = parseFlags([]string{"-https3", "-flow-duplication"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := opts.extensions.apply(true); err != nil || n.Offer&^cuventransport.NegSetOf(cuventransport.NegCW, cuventransport.NegSpl) != cuventransport.NegSetOf(cuventransport.NegDup) {
		t.Fatalf("offer %v, %v", n.Offer, err)
	}
	if _, err := opts.extensions.apply(false); err == nil {
		t.Fatal("-flow-duplication without -https3 was accepted")
	}
}
