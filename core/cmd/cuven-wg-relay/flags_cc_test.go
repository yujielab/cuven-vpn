package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

func parseCC(t *testing.T, args ...string) (cuventransport.Negotiation, error) {
	t.Helper()
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("bbr", false, "")
	set := registerExtensionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return cuventransport.Negotiation{}, err
	}
	return set.apply(true)
}

// TestCCNeverOffersUngated: whatever -tunnel-cc-allow says, the relay offers bb3 only once bbr3.GatePassed (and
// BBRv3 can be installed), and tcc only once the breaker is wired: until then neither (the fail-safe of E4).
func TestCCNeverOffersUngated(t *testing.T) {
	for _, allow := range []string{"breaker,bbr3", "bbr3", "breaker", "bbr3,breaker", "none"} {
		n, err := parseCC(t, "-tunnel-cc-allow", allow)
		if err != nil {
			t.Fatalf("%s: %v", allow, err)
		}
		if n.Offer.Has(cuventransport.NegBB3) != (strings.Contains(allow, "bbr3") && bbr3.GatePassed && bbr3Available) {
			t.Fatalf("%s: bb3 offered %v with GatePassed %v", allow, n.Offer.Has(cuventransport.NegBB3), bbr3.GatePassed)
		}
		if n.Offer.Has(cuventransport.NegTCC) != (strings.Contains(allow, "breaker") && breakerAvailable) {
			t.Fatalf("%s: tcc offered %v with breakerAvailable %v", allow, n.Offer.Has(cuventransport.NegTCC), breakerAvailable)
		}
	}
	if !bbr3.GatePassed && offer(true, true).Has(cuventransport.NegBB3) {
		t.Fatal("offer adds bb3 before the gate")
	}
	if !breakerAvailable && offer(true, true).Has(cuventransport.NegTCC) {
		t.Fatal("offer adds tcc before the breaker is wired")
	}
}

func TestCCFlags(t *testing.T) {
	defer func() { relayQUICCC = "newreno" }()
	bad := map[string][]string{
		"bad allow":        {"-tunnel-cc-allow", "cubic"},
		"repeated allow":   {"-tunnel-cc-allow", "bbr3,bbr3"},
		"empty allow":      {"-tunnel-cc-allow", ""},
		"bad quic-cc":      {"-quic-cc", "cubic"},
		"bbr3 before gate": {"-quic-cc", "bbr3"},
		"bbr with bbr3":    {"-bbr", "-quic-cc", "bbr3"},
	}
	for name, args := range bad {
		if _, err := parseCC(t, args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "newreno"},
		{[]string{"-quic-cc", "bbr1"}, "bbr1"},
		{[]string{"-bbr"}, "bbr1"},
		{[]string{"-bbr", "-quic-cc", "bbr1"}, "bbr1"},
	} {
		if _, err := parseCC(t, c.args...); err != nil || relayQUICCC != c.want {
			t.Errorf("%v: %q, %v", c.args, relayQUICCC, err)
		}
	}
	// A raw UDP relay offers nothing and refuses a non-default sender; the default allow list is no error there.
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := registerExtensionFlags(fs)
	if err := fs.Parse([]string{"-quic-cc", "bbr1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := set.apply(false); err == nil || !strings.Contains(err.Error(), "requires -https3") {
		t.Fatalf("-quic-cc bbr1 without -https3: %v", err)
	}
	if n, err := (relayExtensionSet{{ext: relayExtension{name: "cc"}, apply: func(n *cuventransport.Negotiation, https bool) error {
		var o ccOptions
		o.quicCC, o.allow = "newreno", "breaker,bbr3"
		return o.apply(flag.NewFlagSet("x", flag.ContinueOnError), n, https)
	}}}).apply(false); err != nil || n.Offer != 0 {
		t.Fatalf("defaults on a raw UDP relay: %v, %v", n.Offer, err)
	}
}
