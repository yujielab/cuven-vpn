package main

import (
	"flag"
	"fmt"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 LOSSY-1's relay flags: -fec (on by default since the Solomon push; -fec=false turns it off) offers NEG fec, so an HTTPS/3
// client that asks for it sends and receives its WireGuard messages as SeqData envelopes with repairs sized to the
// measured loss (cuventransport/fec_session.go). Only with -https3. -fec-max-sessions bounds the sessions holding the
// codec's memory at once (0: -max-peers/4); a session over it keeps its repairs off.
func init() {
	registerRelayExtension(relayExtension{
		name: "fec",
		bits: []cuventransport.NegBit{cuventransport.NegFEC},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("fec", true, // Solomon push: on by default
				"with -https3: loss repair for clients that ask for it (NEG fec): SeqData "+
					"and Repair envelopes, repairs sized to the measured loss, bounded retransmission")
			sessions := fs.Int("fec-max-sessions", 0, "with -fec: sessions holding loss-repair memory at once "+
				"(about 0.5 MB each at most; 0: a quarter of -max-peers)")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *sessions < 0 {
					return fmt.Errorf("-fec-max-sessions %d: must be 0 or more", *sessions)
				}
				if *on && https {
					n.Offer = n.Offer.With(cuventransport.NegFEC)
					n.FECMaxSessions = *sessions
				}
				return nil
			}
		},
	})
}
