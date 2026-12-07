package main

import (
	"flag"
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestOpenExtension: an HTTPS relay offers cw by default and not with -coalesced-handshake=false; a raw UDP relay
// offers nothing and the default is no error there.
func TestOpenExtension(t *testing.T) {
	parse := func(https bool, args ...string) cuventransport.Negotiation {
		t.Helper()
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Bool("bbr", false, "")
		set := registerExtensionFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		n, err := set.apply(https)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if !parse(true).Offer.Has(cuventransport.NegCW) {
		t.Fatal("cw not offered by default")
	}
	if parse(true, "-coalesced-handshake=false").Offer.Has(cuventransport.NegCW) {
		t.Fatal("cw offered when off")
	}
	if parse(false).Offer != 0 {
		t.Fatal("raw UDP relay offers positions")
	}
}
