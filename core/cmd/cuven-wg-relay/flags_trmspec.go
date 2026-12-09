package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -tcp-termination-speculative (r18 cold connect, built in, on by default; =false turns it off) offers NEG spc: a client granted trm
// last time may send its first TCP-TERM CONNECT streams in the same flight as its CONNECT-UDP request, and the relay
// serves a verified one that arrives before the session exists instead of leaving it to the decoy
// (cuventransport/tcp_term_speculative.go). It only has an effect with -tcp-termination.
func init() {
	registerRelayExtension(relayExtension{
		name: "tcp-termination-speculative",
		bits: []cuventransport.NegBit{cuventransport.NegSpc},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("tcp-termination-speculative", true, "with -tcp-termination: serve TCP-TERM "+
				"CONNECT streams a client sends in the same flight as its CONNECT-UDP request (NEG spc), one round "+
				"trip sooner on a cold connect; such a stream is served only after its key path and exporter-bound "+
				"bearer verify")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *on && https {
					n.Offer = n.Offer.With(cuventransport.NegSpc)
				}
				return nil
			}
		},
	})
}
