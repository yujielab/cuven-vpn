package main

import (
	"errors"
	"flag"
	"fmt"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TCP carrier striping (R18 robustness, sub-track tcp-stripe; a PROPOSAL, 实验性, off by default): -tcp-stripe N
// lets a client that asks for it spread one TCP carrier session over up to N TLS connections to the relay's TCP
// port (cuventransport/stripe.go). It offers NEG position stp (41, a PROPOSAL reserved inside the track; the lead
// assigns), which only clients with the switch on ask for. 0, the default, offers nothing and changes nothing.
func init() {
	registerRelayExtension(relayExtension{
		name: "stripe",
		bits: []cuventransport.NegBit{cuventransport.NegStp},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			n := fs.Int("tcp-stripe", 0, "with -https3, experimental: the most TLS connections one TCP carrier "+
				"session may be striped over for clients that ask (2 to 16); 0 is off")
			return func(negotiation *cuventransport.Negotiation, https bool) error {
				if *n < 0 || *n == 1 || *n > cuventransport.StripeMaxMembers {
					return fmt.Errorf("-tcp-stripe must be 0 or 2 to %d", cuventransport.StripeMaxMembers)
				}
				if *n > 1 && !https {
					return errors.New("-tcp-stripe requires -https3")
				}
				cuventransport.TCPStripeMembers.Store(int32(*n))
				if *n > 1 {
					negotiation.Offer = negotiation.Offer.With(cuventransport.NegStp)
				}
				return nil
			}
		},
	})
}
