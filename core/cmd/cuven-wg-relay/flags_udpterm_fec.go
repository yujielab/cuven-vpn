package main

import (
	"errors"
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -udp-termination-fec (实验性, off by default) offers NEG ufec: loss repair on UDP-TERM's terminated flows
// (cuventransport/udpterm_fec.go). Plain datagrams on a clean path; FEC on the flow's own context IDs once the
// carrier connection loses packets. It needs -udp-termination; the relay withdraws it wherever it withdraws utm.
func init() {
	registerRelayExtension(relayExtension{
		name: "udp-termination-fec",
		bits: []cuventransport.NegBit{cuventransport.NegUfec},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("udp-termination-fec", false, "with -udp-termination (实验性): loss repair (FEC) on "+
				"terminated UDP flows of sessions granted NEG ufec, only while the carrier connection loses packets")
			return func(n *cuventransport.Negotiation, https bool) error {
				if !*on {
					return nil
				}
				if !n.Offer.Has(cuventransport.NegUtm) {
					return errors.New("-udp-termination-fec requires -udp-termination")
				}
				n.Offer = n.Offer.With(cuventransport.NegUfec)
				cuventransport.UDPTermWrap = cuventransport.UDPTermFECRelayWrap
				return nil
			}
		},
	})
}
