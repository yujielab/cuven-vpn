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
//   - -tunnel-cc-allow (default breaker,bbr3,bbr1): the downlink controllers a session may ask for with NEG tcc
//     (断路器, patch 15's breaker), bb3 (BBRv3) or bb1 (BBRv1). The relay offers a position only when it can honour
//     it: bb3 only once bbr3.GatePassed, tcc only once breakerAvailable. A client asking for more than one gets none
//     of them (relay_hub).
func init() {
	registerRelayExtension(relayExtension{
		name: "cc",
		bits: []cuventransport.NegBit{cuventransport.NegTCC, cuventransport.NegBB3, cuventransport.NegBB1},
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

// bbr3Available: BBRv3 can be installed per session through patch 19 (installDownlink, bbr3.NewQUIC). It is a
// second switch beside the gate (bbr3.Allowed: GatePassed, or the operator's -bbr3-experimental); both must hold
// (bbr3Allowed). The relay-wide -quic-cc bbr3 is not installable yet (bbr3RelayWide).
const bbr3Available = true

// bbr3RelayWide: the relay-wide HTTPS/3 sender cannot be BBRv3 yet (quic-go's Config selects only NewReno or BBRv1),
// so -quic-cc bbr3 is refused whatever the gate.
const bbr3RelayWide = false

// bbr3Allowed is the relay's rule for BBRv3, relay-wide or per session: the gate passed and patch 19 installs it.
func bbr3Allowed(gatePassed, available bool) bool { return gatePassed && available }

// relayBBR reports whether the HTTPS/3 sender is BBRv1: -bbr or -quic-cc bbr1. run reads it.
func relayBBR(legacyBBR bool) bool { return legacyBBR || relayQUICCC == "bbr1" }

// relayQUICCC is the parsed -quic-cc, which run reads for the HTTPS/3 sender (bbr1: BBRCongestionControl).
var relayQUICCC = "newreno"

type ccOptions struct {
	quicCC       string
	allow        string
	experimental bool
	trmCC        string
}

func (o *ccOptions) register(fs *flag.FlagSet) {
	fs.StringVar(&o.quicCC, "quic-cc", "newreno",
		"with -https3, experimental: the relay-wide QUIC sender for sessions that ask for none: newreno, bbr1 (as -bbr) or bbr3")
	fs.StringVar(&o.allow, "tunnel-cc-allow", "breaker,bbr3,bbr1",
		"with -https3: downlink controllers a session may ask for, comma-separated: breaker, bbr3, bbr1 (BBRv1, asked on lossy or long paths), or none (offered only where this relay can apply them)")
	fs.BoolVar(&o.experimental, "bbr3-experimental", true, // Solomon push: BBRv3 offered by default

		"with -https3, experimental: offer BBRv3 (NEG bb3) to sessions that ask for it although its gate has not passed (lossy-path labs); "+
			"with -tcp-termination it also moves every trm session's downlink from BBRv1 to BBRv3")
	fs.StringVar(&o.trmCC, "trm-cc", "losstol",
		"with -tcp-termination, experimental: the downlink controller of trm sessions (标准模式): bbr1 (BBRv1, "+
			"whatever -bbr3-experimental says), bbr3 (BBRv3 where -bbr3-experimental or the gate allows it, else "+
			"BBRv1) or losstol (loss-tolerant: learns the path's random loss and does not back off for it)")
}

// parseAllow parses -tunnel-cc-allow.
func parseAllow(v string) (breaker, bbr bool, err error) {
	breaker, bbr, _, err = parseAllowAll(v)
	return breaker, bbr, err
}

// parseAllowAll is parseAllow with bbr1 (Solomon push).
func parseAllowAll(v string) (breaker, bbr, bbr1 bool, err error) {
	if v == "none" {
		return false, false, false, nil
	}
	parts := strings.Split(v, ",")
	for _, p := range parts {
		switch p {
		case "breaker":
			breaker = true
		case "bbr3":
			bbr = true
		case "bbr1":
			bbr1 = true
		default:
			return false, false, false, fmt.Errorf("-tunnel-cc-allow: %q is not none or a list of breaker, bbr3, bbr1", v)
		}
	}
	if len(parts) != len(slices.Compact(slices.Sorted(slices.Values(parts)))) {
		return false, false, false, fmt.Errorf("-tunnel-cc-allow: %q repeats a controller", v)
	}
	return breaker, bbr, bbr1, nil
}

// offer is the downlink positions the relay offers for the allowed controllers: each only where it can be applied.
func offer(breaker, bbr bool) cuventransport.NegSet {
	var s cuventransport.NegSet
	if breaker && breakerAvailable {
		s = s.With(cuventransport.NegTCC)
	}
	if bbr && bbr3Allowed(bbr3.Allowed(), bbr3Available) {
		s = s.With(cuventransport.NegBB3)
	}
	return s
}

func (o *ccOptions) apply(fs *flag.FlagSet, n *cuventransport.Negotiation, https bool) error {
	breaker, bbr, bbr1, err := parseAllowAll(o.allow)
	if err != nil {
		return err
	}
	legacyBBR := false
	if f := fs.Lookup("bbr"); f != nil {
		legacyBBR = f.Value.String() == "true"
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if !https && (explicit["quic-cc"] || explicit["tunnel-cc-allow"] || explicit["bbr3-experimental"]) {
		return errors.New("-quic-cc, -tunnel-cc-allow and -bbr3-experimental require -https3")
	}
	if o.experimental && https {
		bbr3.EnableExperimental(true)
	}
	switch o.quicCC {
	case "newreno":
	case "bbr1":
	case "bbr3":
		if !bbr3RelayWide || !bbr3Allowed(bbr3.Allowed(), bbr3Available) {
			return errors.New("-quic-cc bbr3 is not available yet (per session only: -tunnel-cc-allow bbr3)")
		}
	default:
		return fmt.Errorf("-quic-cc: %q is not newreno, bbr1 or bbr3", o.quicCC)
	}
	if legacyBBR && explicit["quic-cc"] && o.quicCC != "bbr1" {
		return fmt.Errorf("-bbr is -quic-cc bbr1; it conflicts with -quic-cc %s", o.quicCC)
	}
	switch o.trmCC {
	case "", "losstol":
		cuventransport.TrmLossTolerant = func() bool { return true }
	case "bbr1", "bbr3":
		cuventransport.TrmLossTolerant = nil
	default:
		return fmt.Errorf("-trm-cc: %q is not bbr1, bbr3 or losstol", o.trmCC)
	}
	trmCC = o.trmCC
	if trmCC == "" {
		trmCC = "losstol"
	}
	relayQUICCC = o.quicCC
	if legacyBBR {
		relayQUICCC = "bbr1"
	}
	if https {
		n.Offer |= offer(breaker, bbr)
		if bbr1 {
			n.Offer = n.Offer.With(cuventransport.NegBB1) // always installable (installDownlink)
		}
	}
	return nil
}
