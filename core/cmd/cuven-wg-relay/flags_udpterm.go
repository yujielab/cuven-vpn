package main

import (
	"errors"
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -udp-termination (实验性, off by default) offers NEG utm: the relay becomes a UDP egress for the 标准模式 sessions
// granted UDP-TERM (docs/design/UDP-TERM.md), sending their datagrams from its own sockets under UDP-TERM's egress
// policy and per-session caps (cuventransport/udp_term_egress.go). It needs -https3, and the relay offers it only
// where it offers trm (-tcp-termination, a loopback -upstream, no chain).
func init() {
	registerRelayExtension(relayExtension{
		name: "udp-termination",
		bits: []cuventransport.NegBit{cuventransport.NegUtm},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("udp-termination", false, "with -https3 (实验性): send the UDP datagrams of 标准模式 "+
				"sessions granted UDP termination (NEG utm) from this host, under the egress policy (no private, loopback, "+
				"link-local or own addresses, no reflection ports) and per-session flow and rate caps; served only "+
				"together with -tcp-termination, under its loopback -upstream condition (docs/design/UDP-TERM.md)")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *on && !https {
					return errors.New("-udp-termination requires -https3")
				}
				if *on {
					// The relay withdraws it unless it serves trm (cuventransport.newRelayHub).
					n.Offer = n.Offer.With(cuventransport.NegUtm)
				}
				return nil
			}
		},
	})
}
