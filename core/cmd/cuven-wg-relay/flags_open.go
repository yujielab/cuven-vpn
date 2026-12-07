package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The relay flag of 握手合并 (DESIGN15 I2b, DESIGN19 REL-1a; WP-OPEN): -coalesced-handshake (on by default, with
// -https3) offers NEG cw, which tells a client this relay takes the WireGuard initiation in the request flight. The
// relay needs nothing new for it: it reads the request body only after authorizing the request, and forwards a Data
// envelope there as any other, which every relay since caa0d38 does. Off, a client keeps sending the initiation one
// round trip later, as today.
func init() {
	registerRelayExtension(relayExtension{
		name: "open",
		bits: []cuventransport.NegBit{cuventransport.NegCW},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("coalesced-handshake", true,
				"with -https3, offer clients to send the WireGuard handshake in the carrier request (NEG cw)")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *on && https {
					n.Offer = n.Offer.With(cuventransport.NegCW)
				}
				return nil
			}
		},
	})
}
