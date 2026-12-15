package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func applyAltFlags(t *testing.T, https bool, args ...string) (cuventransport.Negotiation, error) {
	t.Helper()
	var ext relayExtension
	for _, e := range relayExtensions {
		if e.name == "alt" {
			ext = e
		}
	}
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	apply := ext.register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	var n cuventransport.Negotiation
	return n, apply(&n, https)
}

// TestAlternateEndpointFlag: -alternate-endpoint offers alt and puts the addresses in ae; bad values are refused.
func TestAlternateEndpointFlag(t *testing.T) {
	n, err := applyAltFlags(t, true)
	if err != nil || n.Offer.Has(cuventransport.NegAlt) || n.Extras != nil {
		t.Fatalf("no flag: offer %v, extras set %v, err %v", n.Offer, n.Extras != nil, err)
	}
	n, err = applyAltFlags(t, true, "-alternate-endpoint", "198.51.100.7:443", "-alternate-endpoint", "[2001:db8::7]:8443")
	if err != nil || !n.Offer.Has(cuventransport.NegAlt) {
		t.Fatalf("offer %v, err %v", n.Offer, err)
	}
	e := n.Extras(cuventransport.NegSetOf(cuventransport.NegAlt))
	if got := e.AlternateList(); len(got) != 2 || got[0].String() != "198.51.100.7:443" || got[1].String() != "[2001:db8::7]:8443" {
		t.Fatalf("alternates %v", got)
	}
	for _, bad := range [][]string{
		{"198.51.100.7"}, {"relay.example:443"}, {"0.0.0.0:443"}, {"198.51.100.7:0"}, {"[fe80::1]:443"},
		{"[::ffff:198.51.100.7]:443"}, {"198.51.100.7:443", "198.51.100.7:443"},
		{"192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1", "192.0.2.4:1", "192.0.2.5:1"},
	} {
		var args []string
		for _, v := range bad {
			args = append(args, "-alternate-endpoint", v)
		}
		if _, err := applyAltFlags(t, true, args...); err == nil || !strings.Contains(err.Error(), "-alternate-endpoint") {
			t.Errorf("%v: err %v", bad, err)
		}
	}
	if _, err := applyAltFlags(t, false, "-alternate-endpoint", "198.51.100.7:443"); err == nil {
		t.Error("-alternate-endpoint accepted without -https3")
	}
}
