package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 throughput option C's relay flag: -split-envelopes (on by default; -split-envelopes=false turns it off) offers NEG spl, so an HTTPS/3 client
// that asks for it gets a Data envelope too large for the current DATAGRAM room as two Split envelopes instead of a
// capsule on the reliable request stream, and may send its own that way. A client that does not ask never sees one.
// Never granted together with fec (cuventransport negotiateCarrier). Only with -https3; without it the flag is ignored.
func init() {
	registerRelayExtension(relayExtension{
		name: "split",
		bits: []cuventransport.NegBit{cuventransport.NegSpl},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("split-envelopes", true, "with -https3: send and accept a Data envelope too large for the "+
				"QUIC datagram room as two Split envelopes for clients that ask for it (NEG spl), instead of a "+
				"capsule on the request stream")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *on && https {
					n.Offer = n.Offer.With(cuventransport.NegSpl)
				}
				return nil
			}
		},
	})
}
