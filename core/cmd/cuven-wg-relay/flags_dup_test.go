package main

import (
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestFlowDuplicationFlag: -flow-duplication offers dup (its own position only; other extensions offer theirs), on by
// default with -https3 (the Solomon push); -flow-duplication=false leaves dup out; explicit without -https3 is refused,
// while the default on a relay without HTTPS/3 offers nothing.
func TestFlowDuplicationFlag(t *testing.T) {
	offer := func(https bool, args ...string) (cuventransport.NegSet, error) {
		t.Helper()
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		n, err := opts.extensions.apply(https)
		return n.Offer, err
	}
	if o, err := offer(true, "-https3"); err != nil || !o.Has(cuventransport.NegDup) {
		t.Fatalf("default offer %v, %v", o, err)
	}
	if o, err := offer(true, "-https3", "-flow-duplication=false"); err != nil || o.Has(cuventransport.NegDup) {
		t.Fatalf("-flow-duplication=false offer %v, %v", o, err)
	}
	if o, err := offer(true, "-https3", "-flow-duplication"); err != nil || !o.Has(cuventransport.NegDup) {
		t.Fatalf("offer %v, %v", o, err)
	}
	if _, err := offer(false, "-flow-duplication"); err == nil {
		t.Fatal("-flow-duplication without -https3 was accepted")
	}
	if o, err := offer(false); err != nil || o.Has(cuventransport.NegDup) {
		t.Fatalf("raw UDP default: %v, %v", o, err)
	}
}
