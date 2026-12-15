package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestUDPTerminationFlag: -udp-termination is off by default, needs -https3 and offers utm.
func TestUDPTerminationFlag(t *testing.T) {
	apply := func(https bool, args ...string) (cuventransport.Negotiation, error) {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		set := registerExtensionFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return set.apply(https)
	}
	off, err := apply(true)
	if err != nil || off.Offer.Has(cuventransport.NegUtm) {
		t.Fatalf("default: offer %v, %v", off.Offer, err)
	}
	on, err := apply(true, "-udp-termination")
	if err != nil || on.Offer != off.Offer.With(cuventransport.NegUtm) {
		t.Fatalf("-udp-termination: offer %v (default %v), %v", on.Offer, off.Offer, err)
	}
	if _, err := apply(false, "-udp-termination"); err == nil || !strings.Contains(err.Error(), "requires -https3") {
		t.Fatalf("-udp-termination without -https3: %v", err)
	}
}
