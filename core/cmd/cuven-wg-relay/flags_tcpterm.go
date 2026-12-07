package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func init() {
	registerRelayExtension(relayExtension{
		name: "tcp-termination",
		bits: []cuventransport.NegBit{cuventransport.NegTrm},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("tcp-termination", true, // Solomon push: on by default (still only with a loopback -upstream)
				"with -https3 (实验性): terminate the TCP connections of "+
					"标准模式 clients that ask for it (NEG trm) on CONNECT streams, dialing their destinations from "+
					"this host; offered only when -upstream is a loopback address, so the WireGuard server's host "+
					"sees nothing new (docs/roadmap/TCP-TERM.md)")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *on && https {
					n.Offer = n.Offer.With(cuventransport.NegTrm)
				}
				return nil
			}
		},
	})
}
