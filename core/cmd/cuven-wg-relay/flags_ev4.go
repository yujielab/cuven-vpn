package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// ENVELOPE-V4's relay flag: -envelope-v4 lists the carrier kinds ("h3", "tcp") on which the relay offers NEG ev4
// (and e4c, its ChaCha20-Poly1305 variant): clients that ask get the 21 B version 4 envelope instead of version 3's
// 47 B there. On for both by default (Solomon push, owner 2026-12-07; -envelope-v4= turns it off); only with -https3.
func init() {
	registerRelayExtension(relayExtension{
		name: "envelope-v4",
		bits: []cuventransport.NegBit{cuventransport.NegEV4, cuventransport.NegE4C},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			kinds := fs.String("envelope-v4", "h3,tcp", "with -https3: carrier kinds offering the version 4 envelope "+
				"(21 B instead of 47 B) to clients that ask for it: h3, tcp or h3,tcp; empty offers none")
			return func(n *cuventransport.Negotiation, https bool) error {
				v, err := parseEnvelopeV4(*kinds)
				if err != nil {
					return err
				}
				if !https || (!v.H3 && !v.TCP) {
					return nil
				}
				n.EnvelopeV4 = v
				n.Offer = n.Offer.With(cuventransport.NegEV4).With(cuventransport.NegE4C)
				return nil
			}
		},
	})
}

func parseEnvelopeV4(value string) (cuventransport.EnvelopeV4Kinds, error) {
	var v cuventransport.EnvelopeV4Kinds
	if value == "" {
		return v, nil
	}
	for _, kind := range strings.Split(value, ",") {
		switch strings.TrimSpace(kind) {
		case "h3":
			v.H3 = true
		case "tcp":
			v.TCP = true
		default:
			return v, fmt.Errorf("-envelope-v4: unknown carrier kind %q (h3, tcp)", kind)
		}
	}
	return v, nil
}
