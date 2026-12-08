package main

import (
	"flag"
	"fmt"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TCP carrier striping (R18 robustness, sub-track tcp-stripe; a PROPOSAL, 实验性, off by default): -tcp-stripe N
// lets a client that asks for it spread one TCP carrier session over up to N TLS connections to the relay's TCP
// port (cuventransport/stripe.go). The prototype negotiates in its own header (Cuven-Stripe), sent only by clients
// with the switch on and answered only by relays with this flag; a product version would take a NEG position (41
// is reserved for it inside the track; the lead assigns). 0, the default, changes nothing.
func init() {
	registerRelayExtension(relayExtension{
		name: "stripe",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			n := fs.Int("tcp-stripe", 0, "with -https3, experimental: the most TLS connections one TCP carrier "+
				"session may be striped over for clients that ask (2 to 16); 0 is off")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				if *n < 0 || *n == 1 || *n > cuventransport.StripeMaxMembers {
					return fmt.Errorf("-tcp-stripe must be 0 or 2 to %d", cuventransport.StripeMaxMembers)
				}
				cuventransport.TCPStripeMembers.Store(int32(*n))
				return nil
			}
		},
	})
}
