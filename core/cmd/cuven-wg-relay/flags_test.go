package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// withExtensions replaces the registry for one test.
func withExtensions(t *testing.T, exts ...relayExtension) {
	t.Helper()
	saved := relayExtensions
	relayExtensions = nil
	t.Cleanup(func() { relayExtensions = saved })
	for _, e := range exts {
		registerRelayExtension(e)
	}
}

// boolExtension offers bit when its flag -name is set.
func boolExtension(name string, bit cuventransport.NegBit) relayExtension {
	return relayExtension{name: name, bits: []cuventransport.NegBit{bit},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool(name, false, "test extension")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *on {
					n.Offer = n.Offer.With(bit)
				}
				return nil
			}
		}}
}

func TestRelayExtensionFlags(t *testing.T) {
	withExtensions(t, boolExtension("test-hop", cuventransport.NegHop), boolExtension("test-ch", cuventransport.NegCH))
	opts, err := parseFlags([]string{"-https3", "-test-hop"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	n, err := opts.extensions.apply(true)
	if err != nil || n.Offer != cuventransport.NegSetOf(cuventransport.NegHop) {
		t.Fatalf("offer %v, %v", n.Offer, err)
	}
	// Parsing again starts from fresh values.
	opts, err = parseFlags([]string{"-https3", "-test-ch"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := opts.extensions.apply(true); err != nil || n.Offer != cuventransport.NegSetOf(cuventransport.NegCH) {
		t.Fatalf("offer %v, %v", n.Offer, err)
	}
	// A raw UDP relay cannot negotiate.
	opts, err = parseFlags([]string{"-test-hop"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opts.extensions.apply(false); err == nil || !strings.Contains(err.Error(), "-https3") {
		t.Fatalf("raw UDP negotiation: %v", err)
	}
	// Extension flags are serving flags.
	if _, err := parseFlags([]string{"-generate-key", "-test-hop"}, io.Discard); err == nil {
		t.Fatal("-test-hop accepted with -generate-key")
	}
	// Without extensions the relay offers nothing: today's behaviour.
	withExtensions(t)
	opts, err = parseFlags([]string{"-https3"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := opts.extensions.apply(true); err != nil || !n.IsZero() {
		t.Fatalf("empty registry offers %v, %v", n.Offer, err)
	}
}

func TestRelayExtensionOwnsItsPositions(t *testing.T) {
	thief := relayExtension{name: "thief", bits: []cuventransport.NegBit{cuventransport.NegHop},
		register: func(*flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			return func(n *cuventransport.Negotiation, _ bool) error {
				n.Offer = n.Offer.With(cuventransport.NegPQR)
				return nil
			}
		}}
	withExtensions(t, thief)
	if _, err := registerExtensionFlags(flag.NewFlagSet("t", flag.ContinueOnError)).apply(true); err == nil {
		t.Fatal("an extension offered a position it does not own")
	}
	// Clearing another extension's position is refused too.
	clearer := relayExtension{name: "zz-clearer", bits: []cuventransport.NegBit{cuventransport.NegCH},
		register: func(*flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			return func(n *cuventransport.Negotiation, _ bool) error {
				n.Offer = 0
				return nil
			}
		}}
	withExtensions(t, boolExtension("aa-hop", cuventransport.NegHop), clearer)
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	set := registerExtensionFlags(fs)
	if err := fs.Parse([]string{"-aa-hop"}); err != nil {
		t.Fatal(err)
	}
	if _, err := set.apply(true); err == nil {
		t.Fatal("an extension cleared another's position")
	}
}

func TestRegisterRelayExtensionPanics(t *testing.T) {
	for name, exts := range map[string][]relayExtension{
		"repeated name":     {boolExtension("a", cuventransport.NegHop), boolExtension("a", cuventransport.NegCH)},
		"shared position":   {boolExtension("a", cuventransport.NegHop), boolExtension("b", cuventransport.NegHop)},
		"position 0":        {boolExtension("a", 0)},
		"unassigned":        {boolExtension("a", 40)},
		"out of range":      {boolExtension("a", 64)},
		"no register func":  {{name: "a"}},
		"no extension name": {{register: boolExtension("a", cuventransport.NegHop).register}},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("no panic")
				}
			}()
			withExtensions(t, exts...)
		})
	}
}
