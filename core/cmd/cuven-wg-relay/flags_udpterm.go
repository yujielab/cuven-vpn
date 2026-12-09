package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func init() {
	registerRelayExtension(relayExtension{
		name: "udp-termination",
		bits: []cuventransport.NegBit{cuventransport.NegUtm},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("udp-termination", false, "with -https3 and -tcp-termination (实验性): terminate the "+
				"non-DNS UDP flows of 标准模式 clients that ask for it (NEG utm), one CONNECT-UDP request per flow, "+
				"sending from this host; offered only where TCP termination is (docs/design/UDP-TERM.md)")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *on && https {
					n.Offer = n.Offer.With(cuventransport.NegUtm)
				}
				return nil
			}
		},
	})
}
