package main

import (
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

// The relay's congestion-control flags (DESIGN17 E4, WP-CC; everything here 实验性):
//
//   - -quic-cc newreno|bbr1|bbr3: the relay-wide sender of the HTTPS/3 carrier for sessions that ask for nothing.
//     newreno is the default; bbr1 is what -bbr has always meant (-bbr stays its alias); bbr3 is refused until
//     patch 19 can install it and bbr3.GatePassed.
//   - -tunnel-cc-allow none|breaker|bbr3|breaker,bbr3 (default breaker,bbr3): the downlink controllers a session may
//     ask for with NEG tcc (断路器, patch 15's breaker) or bb3 (BBRv3). The relay offers a position only when it can
//     honour it: bb3 only once bbr3.GatePassed, tcc only once breakerAvailable. A client asking for both gets
//     neither (relay_hub).
func init() {
	registerRelayExtension(relayExtension{
		name: "cc",
		bits: []cuventransport.NegBit{cuventransport.NegTCC, cuventransport.NegBB3},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			var o ccOptions
			o.register(fs)
			return func(n *cuventransport.Negotiation, https bool) error { return o.apply(fs, n, https) }
		},
	})
}

// breakerAvailable is set in the commit that wires patch 15's breaker for a granted session on the relay (hs's
// patch and edge's hook in https3_relay.go). Until then the relay never offers tcc, whatever -tunnel-cc-allow says.
const breakerAvailable = false

// bbr3Available is set in the commit that installs BBRv3 through patch 19 (relay-wide and per session). It is a
// second switch beside bbr3.GatePassed: flipping GatePassed alone changes nothing here until BBRv3 can be installed,
// and both must hold (bbr3Allowed).
const bbr3Available = false

// bbr3Allowed is the relay's rule for BBRv3, relay-wide or per session: the gate passed and patch 19 installs it.
func bbr3Allowed(gatePassed, available bool) bool { return gatePassed && available }

// relayBBR reports whether the HTTPS/3 sender is BBRv1: -bbr or -quic-cc bbr1. run reads it.
func relayBBR(legacyBBR bool) bool { return legacyBBR || relayQUICCC == "bbr1" }

// relayQUICCC is the parsed -quic-cc, which run reads for the HTTPS/3 sender (bbr1: BBRCongestionControl).
var relayQUICCC = "newreno"

type ccOptions struct {
	quicCC string
	allow  string
}

func (o *ccOptions) register(fs *flag.FlagSet) {
	fs.StringVar(&o.quicCC, "quic-cc", "newreno",
		"with -https3, experimental: the relay-wide QUIC sender for sessions that ask for none: newreno, bbr1 (as -bbr) or bbr3")
	fs.StringVar(&o.allow, "tunnel-cc-allow", "breaker,bbr3",
		"with -https3, experimental: downlink controllers a session may ask for: none, breaker, bbr3 or breaker,bbr3 (offered only where this relay can apply them)")
}

// parseAllow parses -tunnel-cc-allow.
func parseAllow(v string) (breaker, bbr bool, err error) {
	if v == "none" {
		return false, false, nil
	}
	parts := strings.Split(v, ",")
	for _, p := range parts {
		switch p {
		case "breaker":
			breaker = true
		case "bbr3":
			bbr = true
		default:
			return false, false, fmt.Errorf("-tunnel-cc-allow: %q is not none, breaker, bbr3 or breaker,bbr3", v)
		}
	}
	if len(parts) != len(slices.Compact(slices.Sorted(slices.Values(parts)))) {
		return false, false, fmt.Errorf("-tunnel-cc-allow: %q repeats a controller", v)
	}
	return breaker, bbr, nil
}

// offer is the downlink positions the relay offers for the allowed controllers: each only where it can be applied.
func offer(breaker, bbr bool) cuventransport.NegSet {
	var s cuventransport.NegSet
	if breaker && breakerAvailable {
		s = s.With(cuventransport.NegTCC)
	}
	if bbr && bbr3Allowed(bbr3.GatePassed, bbr3Available) {
		s = s.With(cuventransport.NegBB3)
	}
	return s
}

func (o *ccOptions) apply(fs *flag.FlagSet, n *cuventransport.Negotiation, https bool) error {
	breaker, bbr, err := parseAllow(o.allow)
	if err != nil {
		return err
	}
	legacyBBR := false
	if f := fs.Lookup("bbr"); f != nil {
		legacyBBR = f.Value.String() == "true"
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if !https && (explicit["quic-cc"] || explicit["tunnel-cc-allow"]) {
		return errors.New("-quic-cc and -tunnel-cc-allow require -https3")
	}
	switch o.quicCC {
	case "newreno":
	case "bbr1":
	case "bbr3":
		if !bbr3Allowed(bbr3.GatePassed, bbr3Available) {
			return errors.New("-quic-cc bbr3 is not available yet (its gate has not passed)")
		}
	default:
		return fmt.Errorf("-quic-cc: %q is not newreno, bbr1 or bbr3", o.quicCC)
	}
	if legacyBBR && explicit["quic-cc"] && o.quicCC != "bbr1" {
		return fmt.Errorf("-bbr is -quic-cc bbr1; it conflicts with -quic-cc %s", o.quicCC)
	}
	relayQUICCC = o.quicCC
	if legacyBBR {
		relayQUICCC = "bbr1"
	}
	if https {
		n.Offer |= offer(breaker, bbr)
	}
	return nil
}
