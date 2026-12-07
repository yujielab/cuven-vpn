package main

import (
	"errors"
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 LOSSY-E's relay flag (实验性, on by default since the Solomon push): -flow-duplication offers NEG dup, so a client whose own
// switch asks for it gets one spaced copy of the flow-start messages the relay sends it (relay_dup.go). A client
// that does not ask never gets copies: they would cost its data. HTTPS/3 sessions only.
func init() {
	registerRelayExtension(relayExtension{
		name: "dup",
		bits: []cuventransport.NegBit{cuventransport.NegDup},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("flow-duplication", true, "with -https3, experimental: send one spaced copy of the "+
				"WireGuard messages that start flows to clients that ask for it (NEG dup), within 3 % of the bytes "+
				"sent; installer --flow-duplication")
			return func(n *cuventransport.Negotiation, https bool) error {
				if !*on {
					return nil
				}
				if !https {
					// On by default (the Solomon push): only an explicit -flow-duplication without -https3 is an
					// error; the default simply has nothing to offer on a relay without HTTPS/3.
					explicit := false
					fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "flow-duplication" })
					if explicit {
						return errors.New("-flow-duplication requires -https3")
					}
					return nil
				}
				n.Offer = n.Offer.With(cuventransport.NegDup)
				return nil
			}
		},
	})
}
