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
		if n.Offer.Has(cuventransport.NegBB3) != (strings.Contains(allow, "bbr3") && bbr3.Allowed() && bbr3Available) {
			t.Fatalf("%s: bb3 offered %v with GatePassed %v", allow, n.Offer.Has(cuventransport.NegBB3), bbr3.GatePassed)
		}
		if n.Offer.Has(cuventransport.NegTCC) != (strings.Contains(allow, "breaker") && breakerAvailable) {
			t.Fatalf("%s: tcc offered %v with breakerAvailable %v", allow, n.Offer.Has(cuventransport.NegTCC), breakerAvailable)
		}
	}
	// The rule itself: both the gate and the installer, each on its own.
	if bbr3Allowed(false, true) || bbr3Allowed(true, false) || !bbr3Allowed(true, true) {
		t.Fatal("bbr3Allowed does not need both the gate and patch 19")
	}
	if !bbr3.Allowed() && offer(true, true).Has(cuventransport.NegBB3) {
		t.Fatal("offer adds bb3 before the gate")
	}
	if !breakerAvailable && offer(true, true).Has(cuventransport.NegTCC) {
		t.Fatal("offer adds tcc before the breaker is wired")
	}
}

// TestCCExperimentalBBR3: -bbr3-experimental makes the relay offer bb3 to the sessions -tunnel-cc-allow lets ask,
// before the gate; never relay-wide, and never without -https3.
func TestCCExperimentalBBR3(t *testing.T) {
	t.Cleanup(func() { bbr3.EnableExperimental(false); relayQUICCC = "newreno" })
	n, err := parseCC(t, "-bbr3-experimental")
	if err != nil || !n.Offer.Has(cuventransport.NegBB3) {
		t.Fatalf("-bbr3-experimental: offer %v, %v", n.Offer, err)
	}
	if n, err := parseCC(t, "-bbr3-experimental", "-tunnel-cc-allow", "breaker"); err != nil || n.Offer.Has(cuventransport.NegBB3) {
		t.Fatalf("-tunnel-cc-allow breaker: offer %v, %v", n.Offer, err)
	}
	if _, err := parseCC(t, "-bbr3-experimental", "-quic-cc", "bbr3"); err == nil {
		t.Fatal("-quic-cc bbr3 accepted: the relay-wide sender cannot be BBRv3")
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
		"bbr with newreno": {"-bbr", "-quic-cc", "newreno"},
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
	if _, err := set.apply(false); err == nil || !strings.Contains(err.Error(), "require -https3") {
		t.Fatalf("-quic-cc bbr1 without -https3: %v", err)
	}
	// The sender run installs: BBRv1 for -bbr or -quic-cc bbr1, NewReno otherwise.
	for _, c := range []struct {
		args   []string
		legacy bool
		want   bool
	}{{nil, false, false}, {[]string{"-quic-cc", "bbr1"}, false, true}, {[]string{"-bbr"}, true, true}} {
		if _, err := parseCC(t, c.args...); err != nil || relayBBR(c.legacy) != c.want {
			t.Errorf("%v: BBR %v, %v", c.args, relayBBR(c.legacy), err)
		}
	}
	if n, err := (relayExtensionSet{{ext: relayExtension{name: "cc"}, apply: func(n *cuventransport.Negotiation, https bool) error {
		var o ccOptions
		o.quicCC, o.allow = "newreno", "breaker,bbr3"
		return o.apply(flag.NewFlagSet("x", flag.ContinueOnError), n, https)
	}}}).apply(false); err != nil || n.Offer != 0 {
		t.Fatalf("defaults on a raw UDP relay: %v, %v", n.Offer, err)
	}
}
